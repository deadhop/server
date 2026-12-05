//! Address recycling. Every invoice takes an address for good, so a flood of
//! unpaid invoices leaves a gap a restored wallet has to look across. An
//! address nobody paid has never appeared on-chain: handing it to a later
//! invoice links nothing public, and keeps the indices in use low.
//!
//! - **Spam addresses** (on by default): invoices made through the public
//!   path while the shield was up, never paid, give their address back once
//!   the late-payment grace is over.
//! - **Every unpaid address** (opt-in, with an acknowledgement): any invoice
//!   nobody paid, after the grace and a quarantine (7 days by default).
//!
//! The poller queues eligible addresses and, each poll, looks up the history
//! of the [`ARM_BATCH`] lowest: one with any history is dropped for good, the
//! others are marked checked. A new invoice takes the lowest address checked
//! in the latest successful look, so the create path never calls the chain
//! and an outage never hands out an unchecked address.

use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::db::{Recycled, Rule};
use crate::error::{Error, Result};
use crate::service::Service;

/// Queued addresses looked up per poll, lowest first.
pub const ARM_BATCH: u32 = 50;
/// The acknowledgement that turns on recycling every unpaid address, in the
/// environment (`DEADHOP_RECYCLE_UNPAID_ACK`) and in `update_address_recycling`.
pub const UNPAID_ACK: &str = "late-payments-may-count-for-later-orders";
/// `meta` key of the stored changes.
pub const META_RECYCLE_SETTINGS: &str = "recycle_settings";
/// Inclusive bounds of the quarantine.
pub const QUARANTINE_SECS: (u64, u64) = (86_400, 90 * 86_400);

/// The recycling settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecycleSettings {
    /// Recycle the addresses of invoices made while the shield was up, never paid.
    pub spam: bool,
    /// Recycle the address of any invoice never paid, after the quarantine.
    pub unpaid: bool,
    /// For `unpaid`: seconds after the late grace before an address goes out again.
    pub quarantine_secs: u64,
}

impl Default for RecycleSettings {
    fn default() -> Self {
        RecycleSettings {
            spam: true,
            unpaid: false,
            quarantine_secs: 7 * 86_400,
        }
    }
}

impl RecycleSettings {
    /// Read the environment's settings. `get` returns trimmed, non-empty values.
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let d = RecycleSettings::default();
        let flag = |k: &str, default: bool| get(k).map_or(Ok(default), |s| crate::config::parse_bool(k, &s));
        let quarantine_secs = match get("DEADHOP_RECYCLE_QUARANTINE_SECS") {
            None => d.quarantine_secs,
            Some(s) => s
                .parse::<u64>()
                .ok()
                .filter(|v| (QUARANTINE_SECS.0..=QUARANTINE_SECS.1).contains(v))
                .ok_or_else(|| {
                    Error::Config(format!(
                        "DEADHOP_RECYCLE_QUARANTINE_SECS: '{s}' must be a number between {} and {}",
                        QUARANTINE_SECS.0, QUARANTINE_SECS.1
                    ))
                })?,
        };
        let unpaid = flag("DEADHOP_RECYCLE_UNPAID", d.unpaid)?;
        if unpaid && get("DEADHOP_RECYCLE_UNPAID_ACK").as_deref() != Some(UNPAID_ACK) {
            return Err(Error::Config(format!(
                "DEADHOP_RECYCLE_UNPAID hands the address of an invoice nobody paid to a later invoice, so a \
                 payment that comes very late counts toward the later one. Read \
                 https://deadhop.run/docs/configuration#address-recycling, then set \
                 DEADHOP_RECYCLE_UNPAID_ACK={UNPAID_ACK} to confirm"
            )));
        }
        Ok(RecycleSettings {
            spam: flag("DEADHOP_RECYCLE_SPAM", d.spam)?,
            unpaid,
            quarantine_secs,
        })
    }
}

/// Stored changes to the recycling settings (the quarantine is the
/// environment's only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecyclePatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spam: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpaid: Option<bool>,
}

impl RecyclePatch {
    /// `base` with this patch's values over it.
    pub fn apply(&self, base: &RecycleSettings) -> RecycleSettings {
        RecycleSettings {
            spam: self.spam.unwrap_or(base.spam),
            unpaid: self.unpaid.unwrap_or(base.unpaid),
            quarantine_secs: base.quarantine_secs,
        }
    }

    /// This patch, then `later` over it.
    pub fn merge(&self, later: &RecyclePatch) -> RecyclePatch {
        RecyclePatch {
            spam: later.spam.or(self.spam),
            unpaid: later.unpaid.or(self.unpaid),
        }
    }
}

impl Service {
    /// The recycling settings in effect.
    pub fn recycle_settings(&self) -> RecycleSettings {
        *self
            .recycle_settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The stored changes (none when unreadable).
    pub(crate) fn stored_recycle_patch(&self) -> RecyclePatch {
        self.db
            .meta_get(META_RECYCLE_SETTINGS)
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default()
    }

    /// Store `patch` and make what it gives the settings in effect.
    pub(crate) fn store_recycle_patch(&self, patch: &RecyclePatch) -> Result<()> {
        let json = serde_json::to_string(patch).expect("settings always serialize");
        self.db.meta_set(META_RECYCLE_SETTINGS, Some(&json))?;
        *self
            .recycle_settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = patch.apply(&self.cfg.recycle);
        Ok(())
    }

    /// When the latest successful look at the queue ran; `None` after a
    /// failed one, so nothing is taken until the next succeeds.
    pub(crate) fn recycle_checked_at(&self) -> Option<u64> {
        *self
            .recycle_fresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_recycle_checked_at(&self, at: Option<u64>) {
        *self
            .recycle_fresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = at;
    }

    /// What a new invoice may take from the queue now.
    pub(crate) fn recycled_take(&self) -> Option<Recycled> {
        let s = self.recycle_settings();
        self.recycle_checked_at().map(|checked_since| Recycled {
            spam: s.spam,
            unpaid: s.unpaid,
            checked_since,
        })
    }

    /// A poll failed: nothing in the queue counts as checked.
    pub(crate) fn recycle_unchecked(&self) {
        self.set_recycle_checked_at(None);
    }

    /// The poller's step: queue what became eligible, then look up the
    /// lowest queued addresses, dropping any with history.
    pub(crate) async fn recycle_step(&self) -> Result<()> {
        self.set_recycle_checked_at(None);
        let now = (self.clock)();
        let s = self.recycle_settings();
        let grace = self.settings().late_grace_secs;
        if s.spam {
            self.db.recycle_enqueue(Rule::Spam, now.saturating_sub(grace), now)?;
        }
        if s.unpaid {
            let cutoff = now.saturating_sub(grace.saturating_add(s.quarantine_secs));
            self.db.recycle_enqueue(Rule::Unpaid, cutoff, now)?;
        }
        let rows = self.db.recycle_candidates(s.spam, s.unpaid, ARM_BATCH)?;
        if rows.is_empty() {
            // Nothing waits: the chain is not asked.
            self.set_recycle_checked_at(Some(now));
            return Ok(());
        }
        let mut scripts = Vec::new();
        for (_, address) in &rows {
            scripts.push(self.wallet.script_for(address)?);
        }
        let snap = self.chain.snapshot(&scripts).await?;
        for ((idx, _), outcome) in rows.iter().zip(&snap.payments) {
            if outcome.as_ref().is_ok_and(Vec::is_empty) {
                self.db.recycle_checked(*idx, now)?;
            } else {
                let from = self.db.recycle_drop(*idx)?;
                tracing::info!(
                    index = idx,
                    "an address waiting to be recycled has a payment; it stays out of use"
                );
                self.record("poller", "recycle_drop", &format!("index {idx}, first given to {from}"))?;
            }
        }
        self.set_recycle_checked_at(Some(now));
        Ok(())
    }
}
