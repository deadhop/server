//! The operator tools of the spam shield and the address pool: `get_shield`,
//! `update_shield` and `update_address_pool`. They are tools of their own, not
//! fields of `get_settings` or `get_health`, so a dashboard older than the
//! server keeps working, and a newer one hides the shield on an older server.

use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::db::PoolStats;
use crate::error::{Error, Result};
use crate::service::{Caller, Service, META_SHIELD_SETTINGS};
use crate::shield::{Override, Status};
use crate::shieldsettings::{bounds, ShieldPatch, ShieldSettings, POOL_ACK};

/// Longest an operator may hold the shield up or down.
pub const MAX_HOLD_SECS: u64 = 86_400;

/// The address pool: how big it may grow, and how it is now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PoolView {
    /// Addresses the pool may hold (0: off, every invoice gets a new address).
    pub size: u32,
    #[serde(flatten)]
    pub stats: PoolStats,
}

/// Result of `get_shield` and the changes.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct ShieldView {
    pub status: Status,
    /// The settings in effect.
    pub settings: ShieldSettings,
    /// The environment's settings, which `reset` returns to.
    pub defaults: ShieldSettings,
    pub pool: PoolView,
}

/// Hold the shield up or lowered for a while.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// `true`: keep it up; `false`: keep it lowered.
    pub up: bool,
    /// For how long, 1 to 86400 seconds.
    pub for_secs: u64,
}

/// Arguments of `update_shield`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateShieldParams {
    /// Settings to change.
    #[serde(default)]
    pub settings: Option<ShieldPatch>,
    /// Hold the shield up or lowered for a while (replaces any hold).
    #[serde(default)]
    pub hold: Option<Hold>,
    /// End a hold now.
    #[serde(default)]
    pub release_hold: bool,
    /// Forget the stored changes and use the environment's settings (the pool keeps its size).
    #[serde(default)]
    pub reset: bool,
}

/// Arguments of `update_address_pool`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateAddressPoolParams {
    /// Turn reuse on or off.
    pub enabled: bool,
    /// Addresses in the pool, 5 to 1000 (default 20).
    #[serde(default)]
    pub size: Option<u32>,
    /// Must be exactly `addresses-are-public` to turn the pool on.
    #[serde(default)]
    pub acknowledge: Option<String>,
}

impl Service {
    fn stored_shield_patch(&self) -> ShieldPatch {
        self.db
            .meta_get(META_SHIELD_SETTINGS)
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default()
    }

    fn store_shield_patch(&self, patch: &ShieldPatch) -> Result<ShieldSettings> {
        let next = patch.apply(&self.cfg.shield);
        next.validate()?;
        let json = serde_json::to_string(patch).expect("settings always serialize");
        self.db.meta_set(META_SHIELD_SETTINGS, Some(&json))?;
        self.apply_shield_settings(next.clone());
        Ok(next)
    }

    fn shield_view(&self) -> Result<ShieldView> {
        let now = (self.clock)();
        let settings = self.shield_settings();
        Ok(ShieldView {
            status: self.lock_shield().status(now, settings.mode),
            pool: PoolView {
                size: settings.address_pool,
                stats: self.db.pool_stats()?,
            },
            settings,
            defaults: self.cfg.shield.clone(),
        })
    }

    /// The shield's state, its settings and the address pool (operators only).
    pub fn get_shield(&self, caller: &Caller) -> Result<ShieldView> {
        self.read_only(caller)?;
        self.shield_view()
    }

    /// Change the shield's settings, hold it up or lowered, or reset it.
    pub fn update_shield(&self, caller: &Caller, p: UpdateShieldParams) -> Result<ShieldView> {
        let actor = self.admit_change(caller)?;
        if p.settings.as_ref().is_some_and(|s| s.address_pool.is_some()) {
            return Err(Error::InvalidParams(
                "the address pool is changed with update_address_pool".into(),
            ));
        }
        if let Some(h) = p.hold {
            if !(1..=MAX_HOLD_SECS).contains(&h.for_secs) {
                return Err(Error::InvalidParams(format!(
                    "hold.for_secs must be between 1 and {MAX_HOLD_SECS}"
                )));
            }
        }
        let stored = self.stored_shield_patch();
        if p.reset {
            let keep = ShieldPatch {
                address_pool: stored.address_pool,
                ..Default::default()
            };
            self.store_shield_patch(&keep)?;
            self.record(&actor, "reset_shield", "")?;
        } else if let Some(change) = &p.settings {
            self.store_shield_patch(&stored.merge(change))?;
            let detail = serde_json::to_string(change).expect("settings always serialize");
            self.record(&actor, "update_shield", &detail)?;
        }
        let now = (self.clock)();
        if let Some(h) = p.hold {
            self.lock_shield().set_override(Some(Override {
                up: h.up,
                until: now + h.for_secs,
            }));
            let what = if h.up { "up" } else { "lowered" };
            self.record(&actor, "hold_shield", &format!("{what} for {}s", h.for_secs))?;
        } else if p.release_hold {
            self.lock_shield().set_override(None);
            self.record(&actor, "release_shield_hold", "")?;
        }
        let saved = serde_json::to_string(&self.lock_shield().saved()).expect("shield state always serializes");
        self.db.meta_set(crate::service::META_SHIELD_STATE, Some(&saved))?;
        self.shield_view()
    }

    /// Turn address reuse on (with the acknowledgement) or off.
    pub fn update_address_pool(&self, caller: &Caller, p: UpdateAddressPoolParams) -> Result<ShieldView> {
        let actor = self.admit_change(caller)?;
        let size = if p.enabled {
            if p.acknowledge.as_deref() != Some(POOL_ACK) {
                return Err(Error::InvalidParams(format!(
                    "reusing addresses makes the shop's payments public to everyone who paid one of them; \
                     to turn it on anyway, send acknowledge: \"{POOL_ACK}\""
                )));
            }
            let size = p.size.unwrap_or(20);
            if !(bounds::POOL.0..=bounds::POOL.1).contains(&u64::from(size)) {
                return Err(Error::InvalidParams(format!(
                    "size must be between {} and {}",
                    bounds::POOL.0,
                    bounds::POOL.1
                )));
            }
            size
        } else {
            0
        };
        let stored = self.stored_shield_patch();
        self.store_shield_patch(&ShieldPatch {
            address_pool: Some(size),
            ..stored
        })?;
        let detail = if size == 0 {
            "off".to_string()
        } else {
            format!("on, {size} addresses")
        };
        self.record(&actor, "update_address_pool", &detail)?;
        self.shield_view()
    }
}
