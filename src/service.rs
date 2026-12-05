//! Business logic, independent of the transport that carries requests.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};

use nostr_sdk::Event;
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::challenge::{ChallengeAnswer, Passes, ShieldKey, Token};
use crate::config::{Config, MAX_MONEY_SAT};
use crate::db::{Db, InvoiceRow, NewInvoice, Status};
use crate::electrum::{Chain, Payment, ScriptOutcome};
use crate::error::{Error, Result};
use crate::pow::PowGuard;
use crate::ratelimit::RateLimiter;
use crate::settings::{Settings, SettingsPatch};
use crate::shield::{Inputs, Outcome, Shield};
use crate::shieldsettings::{Mode, ShieldPatch, ShieldSettings};
use crate::wallet::{bip21, Wallet};

/// Longest accepted memo, in characters.
pub const MAX_MEMO_CHARS: usize = 200;
/// Largest page `list_invoices` returns.
pub const MAX_PAGE: u32 = 200;
/// Scripts queried per chain round trip.
const POLL_CHUNK: usize = 50;
/// Request events remembered for replay protection.
/// Window of the per-day invoice cap, in seconds.
pub(crate) const DAY_SECS: u64 = 86_400;
/// `meta` keys.
pub(crate) const META_SETTINGS: &str = "settings";
/// Set once the stored settings are in the shape of proxy groups (#53).
pub(crate) const META_SETTINGS_SHAPE: &str = "settings_shape";
/// The settings as they were stored before proxy groups, kept when converted.
pub(crate) const META_SETTINGS_PRE_GROUPS: &str = "settings_pre_groups";
/// Saved proxy settings that no longer fit the environment, put aside.
pub(crate) const META_SETTINGS_DROPPED_PROXIES: &str = "settings_dropped_proxies";
/// The value of [`META_SETTINGS_SHAPE`] once converted.
const SHAPE_GROUPS: &str = "groups";
pub(crate) const META_PAUSED: &str = "paused";
pub(crate) const META_ONLINE_SINCE: &str = "online_since";
pub(crate) const META_LAST_BACKUP: &str = "last_backup_at";
/// Stored shield setting overrides (a [`ShieldPatch`]).
pub(crate) const META_SHIELD_SETTINGS: &str = "shield_settings";
/// The shield's state, kept across restarts (a [`crate::shield::Saved`]).
pub(crate) const META_SHIELD_STATE: &str = "shield_state";
/// A pool address with this many payments is retired: its history would
/// soon be too long to watch (the backend refuses more than 200 entries).
pub const POOL_MAX_PAYMENTS: usize = 100;

/// Source of the current unix time (injectable for tests).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Wall-clock time.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}

// Who is asking; it lives in the ContextVM crate and keeps its old path.
pub use deadhop_cvm::caller::Caller;

/// Arguments of `create_invoice`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateInvoiceParams {
    /// Amount to request, in satoshis.
    pub amount_sat: u64,
    /// Optional note stored with the invoice (max 200 characters).
    #[serde(default)]
    pub memo: Option<String>,
    /// Optional lifetime in seconds.
    #[serde(default)]
    pub expiry_secs: Option<u64>,
    /// Optional invoice key to book the invoice to. Left out, it is the key the
    /// request came in on. Operators on the administration key may name any
    /// invoice key in use (left out: the original one); on an invoice key only
    /// that key may be named.
    #[serde(default)]
    pub key: Option<String>,
    /// The answer to a check. While the service sees spam, a request without
    /// a pass gets the error `capacity` with `data.challenge` instead of an
    /// invoice. Send the same request again with `challenge`: either the work
    /// route (`token` and `nonce`, where SHA-256 of the decoded token bytes
    /// followed by the nonce as 8 big-endian bytes has `work_bits` leading zero
    /// bits), or the puzzle route (also `answer`, with the puzzle's own
    /// `work_bits`). Passing gives this key a short pass.
    #[serde(default)]
    pub challenge: Option<ChallengeAnswer>,
}

/// Arguments of `get_invoice`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetInvoiceParams {
    /// Invoice id: 32 lowercase hex characters.
    pub id: String,
}

/// Arguments of `list_invoices`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListInvoicesParams {
    /// Only invoices in this state.
    #[serde(default)]
    pub status: Option<Status>,
    /// Pagination cursor: the `next_before` of the previous page.
    #[serde(default)]
    pub before: Option<u32>,
    /// Page size, 1 to 200 (default 50).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Only invoices of this key.
    #[serde(default)]
    pub key: Option<String>,
    /// Add the key each invoice came in on to every row.
    #[serde(default)]
    pub with_key: bool,
}

/// An invoice as seen by whoever holds its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Invoice {
    pub id: String,
    pub address: String,
    pub amount_sat: u64,
    pub memo: String,
    pub status: Status,
    pub received_sat: u64,
    pub confirmed_sat: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub settled_at: Option<u64>,
    pub bip21: String,
    pub confirmations_required: u32,
}

/// An invoice with the fields only the operator may see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AdminInvoice {
    #[serde(flatten)]
    pub invoice: Invoice,
    pub index: u32,
    pub creator: String,
    /// The invoice key it came in on; only when asked for (`with_key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Result of `list_invoices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct InvoiceList {
    pub invoices: Vec<AdminInvoice>,
    /// Pass as `before` to fetch the next page; absent on the last page.
    pub next_before: Option<u32>,
}

/// Result of `get_info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Info {
    pub name: String,
    pub version: String,
    pub network: String,
    pub public_invoicing: bool,
    pub pow_bits: u8,
    pub pow_window_secs: u64,
    pub min_confirmations: u32,
    pub default_expiry_secs: u64,
    /// Longest lifetime this caller may request.
    pub max_expiry_secs: u64,
    pub min_amount_sat: u64,
    pub max_amount_sat: u64,
    /// Whether the caller is an operator.
    pub is_admin: bool,
}

/// Result of `get_stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Stats {
    pub pending: u64,
    pub detected: u64,
    pub confirmed: u64,
    pub expired: u64,
    pub confirmed_sat: u64,
    pub detected_sat: u64,
    pub next_index: u32,
    pub tip_height: Option<u32>,
    pub last_poll_at: Option<u64>,
    pub chain_ok: bool,
    /// Invoices whose payments could not be read in the last poll and need a look.
    pub watch_errors: u64,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct ChainState {
    pub(crate) tip: Option<u32>,
    pub(crate) last_poll_at: Option<u64>,
    pub(crate) chain_ok: bool,
    pub(crate) watch_errors: u64,
}

/// What one poll found.
struct PollReport {
    changed: usize,
    tip: Option<u32>,
    watch_errors: u64,
    failure: Option<Error>,
}

// The state of a relay connection lives with the network runtime; kept at its old path.
pub use crate::netruntime::RelayState;

/// Something that can report relay connections (the live relay pool).
#[async_trait::async_trait]
pub trait RelayProbe: Send + Sync {
    async fn states(&self) -> Vec<RelayState>;
}

/// The payment service.
pub struct Service {
    /// Static configuration. Its runtime-changeable fields are only the
    /// environment defaults; the live values are in `settings`.
    pub(crate) cfg: Config,
    pub(crate) db: Db,
    pub(crate) wallet: Wallet,
    pub(crate) chain: Arc<dyn Chain>,
    pub(crate) pow: PowGuard,
    /// Budget for invoice creation by the public.
    create_limiter: RateLimiter,
    /// Budget for any tool call by the public.
    request_limiter: RateLimiter,
    pub(crate) clock: Clock,
    pub(crate) chain_state: Mutex<ChainState>,
    /// The last look at the next addresses (see [`crate::fresh`]).
    pub(crate) ahead: Mutex<Option<crate::fresh::AheadCheck>>,
    /// When the next addresses were last asked for, whether or not that worked.
    pub(crate) ahead_tried: Mutex<Option<u64>>,
    /// Live settings: environment defaults plus stored overrides.
    settings: RwLock<Settings>,
    /// Why stored overrides were not applied at startup, if they were not.
    pub(crate) settings_problem: Mutex<Option<String>>,
    /// Operator keys added from the dashboard (environment ones are in `cfg`).
    pub(crate) extra_operators: RwLock<HashSet<String>>,
    /// Refuse new invoices (operator "stop"). Chain watching continues.
    pub(crate) paused: AtomicBool,
    pub(crate) started_at: u64,
    pub(crate) online_since: u64,
    pub(crate) restarts: AtomicU32,
    pub(crate) restart_pending: AtomicBool,
    pub(crate) restart: tokio::sync::Notify,
    /// The live relay pool of each key, by key id.
    pub(crate) relay_probe: Mutex<HashMap<String, Arc<dyn RelayProbe>>>,
    /// Public key of each key, by key id (set once the service has them).
    pub(crate) key_pubkeys: RwLock<Vec<(String, String)>>,
    /// Every key the service knows: built-in and added (see [`crate::keys`]).
    pub(crate) keys: RwLock<crate::keys::Registry>,
    /// Woken when a key is added, archived or restored.
    pub(crate) keys_changed: tokio::sync::Notify,
    /// The network side: which proxy is in use, where each relay goes, the
    /// relay and proxy checks. Its state is reached through the service
    /// (see the `Deref` below), so `svc.pool` and the like keep working.
    pub(crate) net: crate::netruntime::NetworkRuntime,
    /// Spam detection.
    pub(crate) shield: Mutex<Shield>,
    /// Shield and pool settings: the environment's plus stored overrides.
    shield_settings: RwLock<ShieldSettings>,
    /// The secret challenges are signed with (random until the app loads the file).
    shield_key: RwLock<ShieldKey>,
    /// Keys that passed a check recently.
    passes: Mutex<Passes>,
    /// Address recycling settings: the environment's plus stored overrides.
    pub(crate) recycle_settings: RwLock<crate::recycle::RecycleSettings>,
    /// When the queue of recycled addresses was last found without history.
    pub(crate) recycle_fresh: Mutex<Option<u64>>,
}

impl std::ops::Deref for Service {
    type Target = crate::netruntime::NetworkRuntime;
    fn deref(&self) -> &Self::Target {
        &self.net
    }
}

fn is_invoice_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// What counts as plain text lives in the Electrum crate (which cleans error
// text with it) and keeps its old path.
pub use deadhop_electrum::is_plain_text;

/// Derive the state of an invoice from what the chain shows.
pub fn evaluate(amount_sat: u64, received_sat: u64, confirmed_sat: u64, now: u64, expires_at: u64) -> Status {
    if confirmed_sat >= amount_sat {
        Status::Confirmed
    } else if received_sat >= amount_sat {
        Status::Detected
    } else if now > expires_at {
        Status::Expired
    } else {
        Status::Pending
    }
}

/// Total and sufficiently-confirmed satoshis among `payments`, capped at the
/// bitcoin supply so that a lying backend cannot produce unstorable numbers.
pub fn tally(payments: &[Payment], tip: u32, min_confirmations: u32) -> (u64, u64) {
    let mut received = 0u64;
    let mut confirmed = 0u64;
    for p in payments {
        received = received.saturating_add(p.value_sat);
        let deep_enough = p
            .height
            .filter(|h| *h <= tip)
            .is_some_and(|h| tip - h + 1 >= min_confirmations);
        if deep_enough {
            confirmed = confirmed.saturating_add(p.value_sat);
        }
    }
    (received.min(MAX_MONEY_SAT), confirmed.min(MAX_MONEY_SAT))
}

/// Settings stored before proxy groups (#53) are converted once, at the first
/// start that knows groups (see [`crate::settings::upgrade_stored`]); the old
/// ones are kept beside them. Whatever is stored from then on is in the new
/// shape, which a marker says: stored settings found without it are old,
/// whatever they hold. Ones that cannot be read are left as they are (and
/// reported as unreadable).
fn upgrade_settings(db: &Db, cfg: &Config) -> Result<()> {
    if db.meta_get(META_SETTINGS_SHAPE)?.as_deref() == Some(SHAPE_GROUPS) {
        return Ok(());
    }
    let Some(old) = db.meta_get(META_SETTINGS)? else {
        return db.meta_set(META_SETTINGS_SHAPE, Some(SHAPE_GROUPS));
    };
    match crate::settings::upgrade_stored(&old, &cfg.legacy_proxies) {
        Ok(new) => {
            tracing::info!(
                "the saved settings were converted to proxy groups; the old ones are kept as settings_pre_groups"
            );
            let new = serde_json::to_string(&new).expect("settings always serialize");
            db.meta_set_all(&[
                (META_SETTINGS_PRE_GROUPS, &old),
                (META_SETTINGS, &new),
                (META_SETTINGS_SHAPE, SHAPE_GROUPS),
            ])
        }
        // Left as they are (and reported as unreadable), with a copy beside
        // them; the next start tries again.
        Err(e) => {
            tracing::warn!(error = %e, "the saved settings could not be converted to proxy groups");
            db.meta_set(META_SETTINGS_PRE_GROUPS, Some(&old))
        }
    }
}

impl Service {
    /// Assemble the service from its parts. `server_pubkey` is the hex public
    /// key requests must be addressed to.
    ///
    /// Stored setting overrides are applied on top of the environment. If they
    /// no longer validate (for example because the environment changed), the
    /// environment values are used and the reason is reported in health.
    pub fn new(
        cfg: Config,
        db: Db,
        wallet: Wallet,
        chain: Arc<dyn Chain>,
        clock: Clock,
        server_pubkey: String,
    ) -> Result<Self> {
        let now = clock();
        let online_since = match db.meta_get(META_ONLINE_SINCE)?.and_then(|v| v.parse::<u64>().ok()) {
            Some(t) => t,
            None => {
                let t = db.first_created_at()?.map_or(now, |first| first.min(now));
                db.meta_set(META_ONLINE_SINCE, Some(&t.to_string()))?;
                t
            }
        };
        upgrade_settings(&db, &cfg)?;
        let extra: HashSet<String> = db.operators()?.into_iter().map(|o| o.pubkey).collect();
        let registry = crate::keys::Registry::new(db.key_rows()?);
        let mut base = cfg.settings();
        base.lanes = registry.lanes();
        let has_admins = !cfg.admins.is_empty() || !extra.is_empty();
        let (settings, problem) = match db.meta_get(META_SETTINGS)? {
            None => (base, None),
            Some(json) => match serde_json::from_str::<SettingsPatch>(&json) {
                Ok(patch) => {
                    let merged = patch.apply(&base);
                    let relays_ok = match &patch.relays {
                        Some(r) => crate::settings::check_relays(r, cfg.network),
                        None => Ok(()),
                    };
                    let relays_fit = relays_ok.is_ok();
                    match relays_ok.and_then(|()| merged.validate(has_admins)) {
                        Ok(()) => (merged, None),
                        Err(e) => {
                            // Saved proxy settings name the environment's
                            // proxies (env1, env2, ...). When only they no
                            // longer fit, the rest still applies, and they
                            // are put aside.
                            let mut rest = patch.clone();
                            let proxies = rest.proxies.take();
                            let kept = rest.apply(&base);
                            match proxies {
                                Some(p) if relays_fit && kept.validate(has_admins).is_ok() => {
                                    db.meta_set_all(&[
                                        (
                                            META_SETTINGS,
                                            &serde_json::to_string(&rest).expect("settings always serialize"),
                                        ),
                                        (
                                            META_SETTINGS_DROPPED_PROXIES,
                                            &serde_json::to_string(&p).expect("settings always serialize"),
                                        ),
                                    ])?;
                                    (
                                        kept,
                                        Some(format!(
                                            "saved proxy settings were not applied: {e}; the environment's proxies are used, and the saved ones are kept as {META_SETTINGS_DROPPED_PROXIES}"
                                        )),
                                    )
                                }
                                _ => (base, Some(format!("saved settings were not applied: {e}"))),
                            }
                        }
                    }
                }
                Err(e) => (base, Some(format!("saved settings could not be read: {e}"))),
            },
        };
        if let Some(why) = &problem {
            tracing::warn!("{why}");
        }
        let paused = db.meta_get(META_PAUSED)?.is_some();
        let shield_settings = match db.meta_get(META_SHIELD_SETTINGS)? {
            None => cfg.shield.clone(),
            Some(json) => {
                let merged = serde_json::from_str::<ShieldPatch>(&json)
                    .map_err(|e| e.to_string())
                    .map(|p| p.apply(&cfg.shield))
                    .and_then(|m| m.validate().map(|()| m).map_err(|e| e.to_string()));
                merged.unwrap_or_else(|why| {
                    tracing::warn!("saved shield settings were not applied: {why}");
                    cfg.shield.clone()
                })
            }
        };
        let shield = match db
            .meta_get(META_SHIELD_STATE)?
            .and_then(|j| serde_json::from_str::<crate::shield::Saved>(&j).ok())
        {
            Some(saved) => Shield::restore(saved, now),
            // A first start (or an upgrade) learns the usual rate from the
            // last week's invoices, so a busy shop is not taken for spam.
            None => Shield::seeded(
                now,
                db.count_created_since(now.saturating_sub(7 * DAY_SECS))? as f64 / 168.0,
            ),
        };
        let recycle_settings = db
            .meta_get(crate::recycle::META_RECYCLE_SETTINGS)?
            .map_or(cfg.recycle, |json| {
                match serde_json::from_str::<crate::recycle::RecyclePatch>(&json) {
                    Ok(p) => p.apply(&cfg.recycle),
                    Err(e) => {
                        tracing::warn!("saved recycling settings were not applied: {e}");
                        cfg.recycle
                    }
                }
            });
        let svc = Service {
            recycle_settings: RwLock::new(recycle_settings),
            recycle_fresh: Mutex::new(None),
            shield: Mutex::new(shield),
            shield_settings: RwLock::new(shield_settings),
            shield_key: RwLock::new(ShieldKey::generate()),
            passes: Mutex::new(Passes::default()),
            pow: PowGuard::new(
                settings.pow_bits,
                settings.pow_window_secs,
                crate::pow::capacity_for(settings.rate_global_per_min, settings.pow_window_secs),
                server_pubkey,
            ),
            create_limiter: RateLimiter::new(settings.rate_global_per_min, settings.rate_per_key_per_min),
            request_limiter: RateLimiter::new(settings.rate_requests_per_min, settings.rate_requests_per_key_per_min),
            settings: RwLock::new(settings),
            settings_problem: Mutex::new(problem),
            extra_operators: RwLock::new(extra),
            paused: AtomicBool::new(paused),
            started_at: now,
            online_since,
            restarts: AtomicU32::new(0),
            restart_pending: AtomicBool::new(false),
            restart: tokio::sync::Notify::new(),
            relay_probe: Mutex::new(HashMap::new()),
            key_pubkeys: RwLock::new(Vec::new()),
            keys: RwLock::new(registry),
            keys_changed: tokio::sync::Notify::new(),
            net: crate::netruntime::NetworkRuntime::default(),
            cfg,
            db,
            wallet,
            chain,
            clock,
            chain_state: Mutex::new(ChainState::default()),
            ahead: Mutex::new(None),
            ahead_tried: Mutex::new(None),
        };
        Ok(svc)
    }

    /// The live settings.
    pub fn settings(&self) -> RwLockReadGuard<'_, Settings> {
        self.settings.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Make `s` the live settings (it must already be validated).
    pub(crate) fn apply_settings(&self, mut s: Settings) {
        s.lanes = self.registry().lanes();
        self.pow.set_policy(
            s.pow_bits,
            s.pow_window_secs,
            crate::pow::capacity_for(s.rate_global_per_min, s.pow_window_secs),
        );
        self.create_limiter
            .set_limits(s.rate_global_per_min, s.rate_per_key_per_min);
        self.request_limiter
            .set_limits(s.rate_requests_per_min, s.rate_requests_per_key_per_min);
        *self.settings.write().unwrap_or_else(std::sync::PoisonError::into_inner) = s;
    }

    /// The shield and pool settings in effect.
    pub fn shield_settings(&self) -> ShieldSettings {
        self.shield_settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Make `s` the shield settings in effect (already validated).
    pub(crate) fn apply_shield_settings(&self, s: ShieldSettings) {
        *self
            .shield_settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = s;
    }

    /// Use the shield key from the data directory (the app calls this once at start).
    pub fn set_shield_key(&self, key: ShieldKey) {
        *self
            .shield_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }

    fn shield_key(&self) -> ShieldKey {
        self.shield_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn lock_shield(&self) -> std::sync::MutexGuard<'_, Shield> {
        self.shield.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_passes(&self) -> std::sync::MutexGuard<'_, Passes> {
        self.passes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Recompute the shield from the database's view, and save it when it moved.
    pub fn shield_tick(&self) -> Result<()> {
        let now = (self.clock)();
        let s = self.settings().clone();
        let sh = self.shield_settings();
        let (recent, unpaid) = self
            .db
            .unpaid_between(now.saturating_sub(75 * 60), now.saturating_sub(15 * 60))?;
        let inputs = Inputs {
            recent,
            unpaid,
            watched: self.db.count_watched(now.saturating_sub(s.late_grace_secs))?,
            max_watched: s.max_open_invoices,
        };
        let mut shield = self.lock_shield();
        if shield.tick(now, inputs, sh.sensitivity, sh.cooldown_secs) {
            let json = serde_json::to_string(&shield.saved()).expect("shield state always serializes");
            drop(shield);
            self.db.meta_set(META_SHIELD_STATE, Some(&json))?;
        }
        Ok(())
    }

    /// Seconds between chain polls.
    pub fn poll_secs(&self) -> u64 {
        self.settings().poll_secs
    }

    /// Whether invoicing is stopped by an operator.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// The environment's settings, over the keys in use now.
    pub(crate) fn base_settings(&self) -> Settings {
        let mut base = self.cfg.settings();
        base.lanes = self.registry().lanes();
        base
    }

    /// Every key the service knows, as it is now.
    pub fn registry(&self) -> crate::keys::Registry {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Wait until a key is added, archived or restored.
    pub async fn keys_changed(&self) {
        self.keys_changed.notified().await;
    }

    /// Install the source of relay connection states for one key.
    pub fn set_relay_probe(&self, key: &str, probe: Option<Arc<dyn RelayProbe>>) {
        let mut probes = self
            .relay_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match probe {
            Some(p) => probes.insert(key.to_string(), p),
            None => probes.remove(key),
        };
    }

    /// Record the public key a key (by id) has, for the dashboard to show.
    pub fn set_key_pubkey(&self, key: &str, pubkey: &str) {
        let mut keys = self
            .key_pubkeys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keys.retain(|(k, _)| k != key);
        keys.push((key.to_string(), pubkey.to_string()));
        // A request addressed to any of the service's keys is addressed to the service.
        self.pow.also_addressed_to(pubkey);
    }

    /// Resolves when an operator (or a relay change) asks for a restart.
    pub async fn restart_requested(&self) {
        self.restart.notified().await;
    }

    /// Called by the supervisor once a restart has happened.
    pub fn restarted(&self) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
        self.restart_pending.store(false, Ordering::Relaxed);
    }

    pub(crate) fn schedule_restart(&self) {
        self.restart_pending.store(true, Ordering::Relaxed);
        self.restart.notify_one();
    }

    /// First receive address, for the operator to compare with their wallet.
    pub fn first_address(&self) -> Result<String> {
        Ok(self.wallet.address(0)?.to_string())
    }

    fn is_admin(&self, caller: &Caller) -> bool {
        // While no proxy works and the policy keeps only invoicing, nobody is
        // an operator: the connection is not private enough to manage over.
        if self.posture() == crate::proxypool::Posture::InvoicingOnly {
            return false;
        }
        caller.pubkey.as_ref().is_some_and(|p| {
            self.cfg.admins.contains(p)
                || self
                    .extra_operators
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(p)
        })
    }

    pub(crate) fn require_admin(&self, caller: &Caller) -> Result<()> {
        if self.is_admin(caller) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// Every answer costs a signature and a publish to each relay, so calls by
    /// the public are budgeted. Operators are never throttled.
    pub(crate) fn admit(&self, caller: &Caller) -> Result<()> {
        if self.is_admin(caller) {
            return Ok(());
        }
        // While no proxy works and the policy keeps only operators, the public
        // gets nothing (and is not told why).
        if self.posture() == crate::proxypool::Posture::AdminOnly {
            return Err(Error::Unavailable);
        }
        let key = caller.pubkey.as_deref().unwrap_or("");
        if self.request_limiter.allow(key, (self.clock)()) {
            Ok(())
        } else {
            Err(Error::RateLimited)
        }
    }

    fn view(&self, row: InvoiceRow) -> Invoice {
        Invoice {
            bip21: bip21(&row.address, row.amount_sat),
            id: row.id,
            address: row.address,
            amount_sat: row.amount_sat,
            memo: row.memo,
            status: row.status,
            received_sat: row.received_sat,
            confirmed_sat: row.confirmed_sat,
            created_at: row.created_at,
            expires_at: row.expires_at,
            settled_at: row.settled_at,
            confirmations_required: self.settings().min_confirmations,
        }
    }

    /// Take one unit of the public invoice-creation budget. Checked again here
    /// because another request may have taken the last unit since the cheap
    /// pre-check.
    fn spend_creation_budget(&self, admin: bool, pubkey: &str, now: u64) -> Result<()> {
        if admin || self.create_limiter.allow(pubkey, now) {
            Ok(())
        } else {
            Err(Error::RateLimited)
        }
    }

    /// Longest invoice lifetime the caller may ask for. The public cannot
    /// hold an invoice slot open longer than the default.
    fn expiry_limit(&self, admin: bool) -> u64 {
        let s = self.settings();
        if admin {
            s.max_expiry_secs
        } else {
            s.default_expiry_secs
        }
    }

    /// Public parameters of the service.
    pub fn info(&self, caller: &Caller) -> Result<Info> {
        self.info_on(caller, crate::keys::INVOICES)
    }

    /// The service name and whether the public may invoice, as one key
    /// presents them: an added key may have a name of its own, and may be
    /// closed to the public while the service is open.
    pub(crate) fn presented(&self, key: &str) -> (String, bool) {
        let s = self.settings();
        match self.registry().row(key).filter(|_| !crate::keys::is_builtin(key)) {
            Some(r) => (
                if r.name.is_empty() {
                    s.name.clone()
                } else {
                    r.name.clone()
                },
                s.public_invoicing && r.public_invoicing,
            ),
            None => (s.name.clone(), s.public_invoicing),
        }
    }

    /// `get_info` as served on the key `key`.
    pub fn info_on(&self, caller: &Caller, key: &str) -> Result<Info> {
        self.admit(caller)?;
        let is_admin = self.is_admin(caller);
        let max_expiry_secs = self.expiry_limit(is_admin);
        let (name, public_invoicing) = self.presented(key);
        let s = self.settings();
        Ok(Info {
            name,
            version: env!("CARGO_PKG_VERSION").to_string(),
            network: self.cfg.network.to_string(),
            public_invoicing,
            pow_bits: s.pow_bits,
            pow_window_secs: s.pow_window_secs,
            min_confirmations: s.min_confirmations,
            default_expiry_secs: s.default_expiry_secs,
            max_expiry_secs,
            min_amount_sat: s.min_amount_sat,
            max_amount_sat: s.max_amount_sat,
            is_admin,
        })
    }

    /// Create an invoice with a fresh address.
    ///
    /// Every creator must present a signed request event that is addressed to
    /// this service, fresh and unused. The public must also be allowed by
    /// configuration, find the service below its capacity limits, fit the rate
    /// limits and have mined NIP-13 work into that event. Cheap checks run
    /// first; nothing is consumed by a request that is going to be refused.
    pub fn create_invoice(&self, caller: &Caller, p: CreateInvoiceParams) -> Result<Invoice> {
        self.create_invoice_on(caller, p, crate::keys::INVOICES)
    }

    /// The invoice key an invoice made over `via` is booked to.
    fn booked_key(&self, via: &str, asked: Option<&str>) -> Result<String> {
        let wrong = |k: &str| Error::InvalidParams(format!("key: no invoice key '{k}' is in use"));
        match asked {
            None if via == crate::keys::ADMIN => Ok(crate::keys::INVOICES.into()),
            None => Ok(via.into()),
            Some(k) if via == crate::keys::ADMIN => match self.registry().def(k) {
                Some(d) if !d.operators_only => Ok(k.into()),
                _ => Err(wrong(k)),
            },
            Some(k) if k == via => Ok(k.into()),
            Some(_) => Err(Error::InvalidParams(format!(
                "key: on this key only '{via}' may be named"
            ))),
        }
    }

    /// `create_invoice` as served on the key `via`.
    pub fn create_invoice_on(&self, caller: &Caller, p: CreateInvoiceParams, via: &str) -> Result<Invoice> {
        let pubkey = caller.pubkey.as_deref().ok_or(Error::Unauthorized)?;
        self.admit(caller)?;
        let admin = self.is_admin(caller);
        let key = self.booked_key(via, p.key.as_deref())?;
        let now = (self.clock)();
        if self.is_paused() {
            return Err(Error::Paused);
        }
        let s = self.settings().clone();

        if p.amount_sat < s.min_amount_sat || p.amount_sat > s.max_amount_sat {
            return Err(Error::InvalidParams(format!(
                "amount_sat must be between {} and {}",
                s.min_amount_sat, s.max_amount_sat
            )));
        }
        let memo = p.memo.unwrap_or_default();
        if memo.chars().count() > MAX_MEMO_CHARS || !memo.chars().all(is_plain_text) {
            return Err(Error::InvalidParams(format!(
                "memo must be at most {MAX_MEMO_CHARS} visible characters"
            )));
        }
        let expiry = p.expiry_secs.unwrap_or(s.default_expiry_secs);
        let longest = self.expiry_limit(admin);
        if !(60..=longest).contains(&expiry) {
            return Err(Error::InvalidParams(format!(
                "expiry_secs must be between 60 and {longest}"
            )));
        }

        let event = caller
            .event
            .as_ref()
            .ok_or_else(|| Error::Pow("request event unavailable".into()))?;
        let shield = self.shield_settings();
        // Public invoices admitted while the shield is up may give their
        // address back if nobody pays them (see `recycle`).
        let mut under_shield = false;
        if admin {
            self.accept_request(event, pubkey, now, admin)?;
        } else {
            if !self.presented(&key).1 {
                return Err(Error::Unauthorized);
            }
            // The backstop: watched invoices cost polling; invoices per day
            // cost address indices (a wallet looks a limited gap ahead).
            if self.db.count_watched(now.saturating_sub(s.late_grace_secs))? >= s.max_open_invoices
                || self.db.count_created_since(now.saturating_sub(DAY_SECS))? >= s.max_invoices_per_day
            {
                self.lock_shield().count(Outcome::Refused);
                return Err(Error::Capacity);
            }
            if shield.mode == Mode::Never {
                // Only the limits, which refuse as they always did.
                if !self.create_limiter.would_allow(pubkey, now) {
                    return Err(Error::RateLimited);
                }
                self.accept_request(event, pubkey, now, admin)?;
            } else {
                under_shield = self.admit_checked(event, pubkey, now, p.challenge.as_ref(), &shield, s.pow_bits)?;
            }
        }

        let mut raw = [0u8; 16];
        // Without OS randomness invoice ids would be guessable; never continue.
        getrandom::getrandom(&mut raw).expect("operating system randomness is available");
        let id = hex::encode(raw);
        let row = self.db.insert_reusing(
            &NewInvoice {
                id: &id,
                amount_sat: p.amount_sat,
                memo: &memo,
                created_at: now,
                expires_at: now + expiry,
                creator: pubkey,
                key: &key,
                before_height: crate::fresh::before_height(self.last_tip()),
                under_shield,
            },
            &|index| Ok(self.wallet.address(index)?.to_string()),
            shield.address_pool,
            self.recycled_take(),
        )?;
        Ok(self.view(row))
    }

    /// Admit a public request while the shield may check it. The event is
    /// verified first, so every check issued costs valid work. Unchecked, it
    /// spends the creation budget; past that budget, while the shield is up,
    /// or always in mode `always`, it needs a pass or a passed check. A
    /// request that gets a challenge uses its event up. Returns whether the
    /// shield was up.
    fn admit_checked(
        &self,
        event: &Event,
        pubkey: &str,
        now: u64,
        answer: Option<&ChallengeAnswer>,
        shield: &ShieldSettings,
        pow_bits: u8,
    ) -> Result<bool> {
        self.pow.verify(event, pubkey, now, false)?;
        let up = {
            let mut sh = self.lock_shield();
            sh.attempt(now);
            sh.up(now, shield.mode)
        };
        let free = !up && self.create_limiter.allow(pubkey, now);
        if !free && !self.lock_passes().take(pubkey, now) {
            match answer.map(|a| self.check_answer(a, pubkey, now)) {
                Some(Ok(passed)) => {
                    self.lock_shield().count(passed);
                    if shield.pass_secs > 0 {
                        self.lock_passes()
                            .grant(pubkey, now + shield.pass_secs, shield.pass_invoices - 1);
                    }
                }
                other => {
                    let retry = other.is_some();
                    self.pow.remember(event, now)?;
                    self.remember_event(event, now)?;
                    let challenge = self.issue_challenge(pubkey, now, retry, shield, pow_bits);
                    let mut sh = self.lock_shield();
                    if retry {
                        sh.count(Outcome::Wrong);
                    }
                    sh.count(Outcome::Challenged);
                    return Err(Error::Challenge(Box::new(challenge)));
                }
            }
        }
        if !free {
            self.lock_shield().admitted(now);
        }
        self.pow.remember(event, now)?;
        self.remember_event(event, now)?;
        Ok(up)
    }

    /// Check an answer to a challenge, spending its token whatever the
    /// result. `Ok` names the route that passed.
    fn check_answer(&self, a: &ChallengeAnswer, pubkey: &str, now: u64) -> std::result::Result<Outcome, ()> {
        use crate::challenge::{parse_nonce, work_ok};
        let key = self.shield_key();
        let t = Token::decode(&a.token, &key).ok_or(())?;
        if hex::encode(t.pubkey) != pubkey || t.expires_at < now {
            return Err(());
        }
        let spent = format!("challenge:{}", hex::encode(t.id));
        if !self
            .db
            .remember_request(&spent, t.expires_at + 60, now)
            .map_err(|_| ())?
        {
            return Err(());
        }
        let nonce = parse_nonce(&a.nonce).ok_or(())?;
        match &a.answer {
            None if t.work_bits > 0 && work_ok(&a.token, nonce, t.work_bits) => Ok(Outcome::PassedWork),
            None => Err(()),
            Some(answer) => {
                let kind = crate::puzzle::Kind::from_code(t.puzzle).ok_or(())?;
                let answer = crate::puzzle::normalise(kind, answer).ok_or(())?;
                let right = key.answer_tag(&t.id, &answer) == t.answer_tag;
                if right && work_ok(&a.token, nonce, t.puzzle_bits) {
                    Ok(Outcome::PassedPuzzle)
                } else {
                    Err(())
                }
            }
        }
    }

    /// A new challenge for `pubkey`: the work route at the current level,
    /// and a puzzle of a kind the operator left on.
    fn issue_challenge(
        &self,
        pubkey: &str,
        now: u64,
        retry: bool,
        shield: &ShieldSettings,
        pow_bits: u8,
    ) -> crate::challenge::Challenge {
        use crate::challenge::{puzzle_bits, work_bits, Challenge, PuzzleView, TOKEN_LIFE_SECS};
        let key = self.shield_key();
        let level = self.lock_shield().level(now, shield.mode);
        let work = work_bits(shield.work_bits, level);
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).expect("operating system randomness is available");
        let kind = match shield.puzzles.len() {
            0 => None,
            n if shield.random => Some(shield.puzzles[usize::from(id[0]) % n]),
            _ => Some(shield.puzzles[0]),
        };
        let (code, bits, tag, view) = match kind {
            None => (0, 0, [0u8; 16], None),
            Some(k) => {
                let k = k.kind();
                let pz = crate::puzzle::generate(k, key.puzzle_seed(&id));
                #[cfg(feature = "e2e-answers")]
                let _ = std::fs::write(self.cfg.data_dir.join("e2e-last-answer"), &pz.answer);
                let bits = puzzle_bits(shield.work_bits, level, k.entropy_bits(), pow_bits);
                let tag = key.answer_tag(&id, &pz.answer);
                (k.code(), bits, tag, Some(PuzzleView::of(&pz, bits)))
            }
        };
        let expires_at = now + TOKEN_LIFE_SECS;
        let token = Token {
            id,
            pubkey: hex::decode(pubkey)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or_default(),
            expires_at,
            work_bits: work,
            puzzle: code,
            puzzle_bits: bits,
            answer_tag: tag,
        };
        Challenge {
            v: 1,
            token: token.encode(&key),
            expires_at,
            work_bits: (work > 0).then_some(work),
            pass_secs: shield.pass_secs,
            pass_invoices: shield.pass_invoices,
            retry,
            puzzle: view,
        }
    }

    /// Accept `event` as the one-time carrier of a state-changing request.
    /// Used ids are also stored in the database, so a captured request cannot
    /// be replayed after a restart either.
    pub(crate) fn check_event(&self, event: &Event, pubkey: &str, now: u64, exempt: bool) -> Result<()> {
        self.pow.check(event, pubkey, now, exempt)?;
        self.remember_event(event, now)
    }

    /// Admit a request to create an invoice: check its event, spend a unit of
    /// the creation budget, and only then use the event up. A request refused
    /// for its budget keeps its proof of work and can be sent again; an event
    /// that fails its checks (a replay included) spends no budget.
    fn accept_request(&self, event: &Event, pubkey: &str, now: u64, admin: bool) -> Result<()> {
        self.pow.verify(event, pubkey, now, admin)?;
        self.spend_creation_budget(admin, pubkey, now)?;
        self.pow.remember(event, now)?;
        self.remember_event(event, now)
    }

    /// Record `event` in the database so it is refused after a restart too.
    fn remember_event(&self, event: &Event, now: u64) -> Result<()> {
        let forget_at = event.created_at.as_secs() + 2 * self.pow.window_secs();
        if !self.db.remember_request(&event.id.to_hex(), forget_at, now)? {
            return Err(Error::Pow("event already used".into()));
        }
        Ok(())
    }

    /// Fetch an invoice. The unguessable id is the capability; no login needed.
    pub fn get_invoice(&self, caller: &Caller, p: GetInvoiceParams) -> Result<Invoice> {
        self.admit(caller)?;
        if !is_invoice_id(&p.id) {
            return Err(Error::InvalidParams("id must be 32 lowercase hex characters".into()));
        }
        self.db.get(&p.id)?.map(|r| self.view(r)).ok_or(Error::NotFound)
    }

    /// Page through all invoices (operators only).
    pub fn list_invoices(&self, caller: &Caller, p: ListInvoicesParams) -> Result<InvoiceList> {
        self.admit(caller)?;
        self.require_admin(caller)?;
        let limit = p.limit.unwrap_or(50);
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(Error::InvalidParams(format!("limit must be between 1 and {MAX_PAGE}")));
        }
        let rows = self.db.list_keyed(p.status, p.before, limit, p.key.as_deref())?;
        let next_before = if rows.len() as u32 == limit {
            rows.last().map(|r| r.seq)
        } else {
            None
        };
        let invoices = rows
            .into_iter()
            .map(|r| AdminInvoice {
                index: r.index,
                creator: r.creator.clone(),
                key: p.with_key.then(|| r.key.clone()),
                invoice: self.view(r),
            })
            .collect();
        Ok(InvoiceList { invoices, next_before })
    }

    /// Totals and backend health (operators only).
    pub fn stats(&self, caller: &Caller) -> Result<Stats> {
        self.admit(caller)?;
        self.require_admin(caller)?;
        let t = self.db.totals()?;
        let h = *self
            .chain_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(Stats {
            pending: t.pending,
            detected: t.detected,
            confirmed: t.confirmed,
            expired: t.expired,
            confirmed_sat: t.confirmed_sat,
            detected_sat: t.detected_sat,
            next_index: t.next_index,
            tip_height: h.tip,
            last_poll_at: h.last_poll_at,
            chain_ok: h.chain_ok,
            watch_errors: h.watch_errors,
        })
    }

    /// Refresh every watched invoice from the chain. Returns how many changed.
    ///
    /// One unreadable invoice, or an unreachable backend, never stops the
    /// others from being evaluated: whatever cannot be read keeps its last
    /// known amounts, and expiry is applied regardless.
    pub async fn poll_once(&self) -> Result<usize> {
        if let Err(e) = self.shield_tick() {
            tracing::warn!(error = %e, "could not update the spam shield");
        }
        let mut report = self.poll_inner().await;
        if report.failure.is_none() {
            if let Err(e) = self.release_pool().await {
                report.failure = Some(e);
            }
        }
        if report.failure.is_none() {
            if let Err(e) = self.check_ahead().await {
                tracing::debug!(error = %e, "could not look at the next addresses");
            }
            if let Err(e) = self.recycle_step().await {
                tracing::warn!(error = %e, "could not check the addresses waiting to be recycled");
            }
        } else {
            self.recycle_unchecked();
        }
        let mut h = self
            .chain_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        h.watch_errors = report.watch_errors;
        if report.tip.is_some() {
            h.tip = report.tip;
        }
        match report.failure {
            None => {
                h.chain_ok = true;
                h.last_poll_at = Some((self.clock)());
                drop(h);
                self.publish_index();
                Ok(report.changed)
            }
            Some(e) => {
                h.chain_ok = false;
                Err(e)
            }
        }
    }

    /// Write the next unused address index to `DEADHOP_INDEX_FILE`, if set,
    /// for the sweeping wallet: invoices are mostly unpaid, so paid addresses
    /// are sparse and a gap-limit scan alone would miss some. A failure is
    /// logged and never stops the poll.
    pub fn publish_index(&self) {
        let Some(path) = &self.cfg.index_file else { return };
        let write = || -> Result<()> {
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, format!("{}\n", self.db.next_index()?))?;
            std::fs::rename(&tmp, path)?;
            Ok(())
        };
        if let Err(e) = write() {
            tracing::warn!(error = %e, path = %path.display(), "could not publish the address index");
        }
    }

    /// Free the pool addresses whose invoices are over and past the grace,
    /// recording their history first, and refresh the history of those already
    /// free (only a payment in the last poll interval can still be missed);
    /// retire any with too long a history, or one the backend cannot read.
    /// Nothing is freed on a failed lookup.
    async fn release_pool(&self) -> Result<()> {
        let now = (self.clock)();
        let mut rows = self
            .db
            .pool_releasable(now.saturating_sub(self.settings().late_grace_secs))?;
        rows.extend(self.db.pool_free()?);
        for chunk in rows.chunks(POLL_CHUNK) {
            let scripts = chunk
                .iter()
                .map(|(_, address)| self.wallet.script_for(address))
                .collect::<deadhop_common::error::Result<Vec<_>>>()?;
            let snap = self.chain.snapshot(&scripts).await?;
            for ((idx, _), outcome) in chunk.iter().zip(&snap.payments) {
                match outcome {
                    Ok(payments) if payments.len() < POOL_MAX_PAYMENTS => {
                        let seen: Vec<String> = payments.iter().map(|p| p.txid.clone()).collect();
                        self.db.pool_release(*idx, &seen)?;
                    }
                    _ => self.db.pool_retire(*idx)?,
                }
            }
        }
        Ok(())
    }

    /// Ask the chain about one chunk of invoices.
    async fn look_up(&self, chunk: &[InvoiceRow]) -> Result<(u32, Vec<ScriptOutcome>)> {
        let scripts = chunk
            .iter()
            .map(|inv| self.wallet.script_for(&inv.address))
            .collect::<deadhop_common::error::Result<Vec<_>>>()?;
        let snap = self.chain.snapshot(&scripts).await?;
        if snap.payments.len() != chunk.len() {
            return Err(Error::Chain("backend returned the wrong number of histories".into()));
        }
        Ok((snap.tip, snap.payments))
    }

    async fn poll_inner(&self) -> PollReport {
        let mut report = PollReport {
            changed: 0,
            tip: None,
            watch_errors: 0,
            failure: None,
        };
        let now = (self.clock)();
        let (late_grace_secs, min_confirmations) = {
            let s = self.settings();
            (s.late_grace_secs, s.min_confirmations)
        };
        let active = match self.db.active(now.saturating_sub(late_grace_secs)) {
            Ok(rows) => rows,
            Err(e) => {
                report.failure = Some(e);
                return report;
            }
        };
        // With nothing to watch, still ask for the tip: health then reports a
        // connection that was just used, and the current block height.
        if active.is_empty() {
            match self.chain.snapshot(&[]).await {
                Ok(snap) => report.tip = Some(snap.tip),
                Err(e) => report.failure = Some(e.into()),
            }
            return report;
        }
        for chunk in active.chunks(POLL_CHUNK) {
            // After the first failure the backend is not asked again in this
            // round (each attempt could cost a full timeout).
            let seen = if report.failure.is_some() {
                None
            } else {
                match self.look_up(chunk).await {
                    Ok(found) => Some(found),
                    Err(e) => {
                        report.failure = Some(e);
                        None
                    }
                }
            };
            for (i, inv) in chunk.iter().enumerate() {
                let (received, confirmed) = match &seen {
                    Some((tip, outcomes)) => {
                        report.tip = Some(*tip);
                        match &outcomes[i] {
                            Ok(payments) => {
                                // Earlier invoices' payments on a pooled address, and
                                // payments from before the invoice, never count.
                                let own: Vec<Payment> = payments
                                    .iter()
                                    .filter(|p| crate::fresh::counts(p, inv))
                                    .cloned()
                                    .collect();
                                tally(&own, *tip, min_confirmations)
                            }
                            Err(why) => {
                                report.watch_errors += 1;
                                tracing::warn!(index = inv.index, %why, "cannot read payments for an invoice; it needs a look");
                                (inv.received_sat, inv.confirmed_sat)
                            }
                        }
                    }
                    None => (inv.received_sat, inv.confirmed_sat),
                };
                let status = evaluate(inv.amount_sat, received, confirmed, now, inv.expires_at);
                if (status, received, confirmed) != (inv.status, inv.received_sat, inv.confirmed_sat) {
                    let settled_at = (status == Status::Confirmed).then_some(now);
                    if let Err(e) = self.db.update(&inv.id, status, received, confirmed, settled_at) {
                        report.failure = Some(e);
                        return report;
                    }
                    // The id is a bearer capability, so only the index is logged.
                    tracing::info!(
                        index = inv.index,
                        from = inv.status.as_str(),
                        to = status.as_str(),
                        received,
                        confirmed,
                        "invoice updated"
                    );
                    report.changed += 1;
                }
            }
        }
        report
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::tests::{base, load};
    use crate::electrum::testutil::FakeElectrum;
    use crate::electrum::{Snapshot, MAX_HISTORY};
    use crate::pow::tests::{mined, SERVICE};
    use crate::pow::CTXVM_KIND;
    use crate::wallet::scripthash;
    use async_trait::async_trait;
    use bitcoin::ScriptBuf;
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag, Timestamp};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub struct Rig {
        pub svc: Arc<Service>,
        pub fake: FakeElectrum,
        pub now: Arc<AtomicU64>,
        pub admin_keys: Keys,
        seq: AtomicU64,
        /// Holds the data directory (backups) for the rig's lifetime.
        pub _dir: tempfile::TempDir,
    }

    pub const T0: u64 = 1_700_000_000;

    pub async fn rig(tweak: impl FnOnce(&mut Config)) -> Rig {
        let fake = FakeElectrum::start().await;
        let admin_keys = Keys::generate();
        let mut cfg = load(&base()).unwrap();
        cfg.admins = [admin_keys.public_key().to_hex()].into();
        cfg.public_invoicing = true;
        cfg.pow_bits = 4;
        cfg.min_confirmations = 2;
        let dir = tempfile::tempdir().unwrap();
        cfg.data_dir = dir.path().to_path_buf();
        tweak(&mut cfg);
        let now = Arc::new(AtomicU64::new(T0));
        let n = now.clone();
        let clock: Clock = Arc::new(move || n.load(Ordering::SeqCst));
        let wallet = Wallet::new(&cfg.xpub, cfg.network).unwrap();
        let chain = Arc::new(fake.client());
        let db = Db::open_in_memory().unwrap();
        let svc = Arc::new(Service::new(cfg, db, wallet, chain, clock, SERVICE.to_string()).unwrap());
        Rig {
            svc,
            fake,
            now,
            admin_keys,
            seq: AtomicU64::new(0),
            _dir: dir,
        }
    }

    /// A fresh, unmined request event from `keys`, addressed to the test service.
    pub fn request(keys: &Keys, created_at: u64, salt: u64) -> Event {
        EventBuilder::new(Kind::Custom(CTXVM_KIND), format!("{{\"n\":{salt}}}"))
            .tag(Tag::parse(["p", SERVICE]).unwrap())
            .custom_created_at(Timestamp::from(created_at))
            .sign_with_keys(keys)
            .unwrap()
    }

    /// A member of the public with freshly mined work.
    pub fn public(keys: &Keys, bits: u8, at: u64) -> Caller {
        Caller {
            pubkey: Some(keys.public_key().to_hex()),
            event: Some(mined(keys, bits, at)),
        }
    }

    fn params(amount_sat: u64) -> CreateInvoiceParams {
        CreateInvoiceParams {
            amount_sat,
            memo: None,
            expiry_secs: None,
            key: None,
            challenge: None,
        }
    }

    impl Rig {
        /// The operator, carrying a new signed request each time.
        pub fn admin(&self) -> Caller {
            let salt = self.seq.fetch_add(1, Ordering::SeqCst);
            let event = request(&self.admin_keys, self.now.load(Ordering::SeqCst), salt);
            Caller {
                pubkey: Some(self.admin_keys.public_key().to_hex()),
                event: Some(event),
            }
        }
        pub fn create(&self, amount_sat: u64) -> Invoice {
            self.svc.create_invoice(&self.admin(), params(amount_sat)).unwrap()
        }
        fn script(&self, inv: &Invoice) -> ScriptBuf {
            self.svc.wallet.script_for(&inv.address).unwrap()
        }
        fn get(&self, id: &str) -> Invoice {
            self.svc
                .get_invoice(&self.admin(), GetInvoiceParams { id: id.to_string() })
                .unwrap()
        }
        pub fn set_now(&self, t: u64) {
            self.now.store(t, Ordering::SeqCst);
        }
    }

    fn code<T: std::fmt::Debug>(r: Result<T>) -> &'static str {
        r.unwrap_err().code()
    }

    #[test]
    fn system_clock_is_current() {
        assert!(system_clock()() > T0);
    }

    #[test]
    fn evaluate_and_tally() {
        assert_eq!(evaluate(100, 0, 0, 5, 10), Status::Pending);
        assert_eq!(evaluate(100, 99, 0, 5, 10), Status::Pending);
        assert_eq!(evaluate(100, 99, 99, 11, 10), Status::Expired);
        assert_eq!(evaluate(100, 100, 0, 11, 10), Status::Detected);
        assert_eq!(evaluate(100, 150, 100, 11, 10), Status::Confirmed);

        let pays = [
            Payment {
                value_sat: 10,
                height: Some(100),
                txid: String::new(),
            },
            Payment {
                value_sat: 20,
                height: Some(99),
                txid: String::new(),
            },
            Payment {
                value_sat: 40,
                height: None,
                txid: String::new(),
            },
            // A height above the tip is a lie or a race; never counted as confirmed.
            Payment {
                value_sat: 80,
                height: Some(101),
                txid: String::new(),
            },
        ];
        assert_eq!(tally(&pays, 100, 1), (150, 30));
        assert_eq!(tally(&pays, 100, 2), (150, 20));
        assert_eq!(tally(&pays, 100, 3), (150, 0));
        // Absurd values are capped at the bitcoin supply instead of overflowing.
        let huge = [
            Payment {
                value_sat: u64::MAX,
                height: Some(1),
                txid: String::new(),
            },
            Payment {
                value_sat: 5,
                height: Some(1),
                txid: String::new(),
            },
        ];
        assert_eq!(tally(&huge, 100, 1), (MAX_MONEY_SAT, MAX_MONEY_SAT));
    }

    #[test]
    fn memo_character_rules() {
        for ok in ['a', 'é', '漢', '🙂', ' ', '-', '₿'] {
            assert!(is_plain_text(ok), "{ok:?}");
        }
        for bad in [
            '\n',
            '\u{7f}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e000}',
            '\u{ad}',
            '\u{e0041}',
            '\u{fffd}',
            '\u{61c}',
            '\u{180e}',
            '\u{2028}',
            '\u{f0000}',
            '\u{10ffff}',
        ] {
            assert!(!is_plain_text(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn info_reflects_config_and_caller() {
        let r = rig(|_| {}).await;
        let i = r.svc.info(&r.admin()).unwrap();
        assert!(i.is_admin && i.public_invoicing);
        assert_eq!(
            (i.name.as_str(), i.network.as_str(), i.pow_bits, i.min_confirmations),
            ("deadhop", "regtest", 4, 2)
        );
        assert_eq!(i.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(i.max_expiry_secs, 86_400);
        let guest = r.svc.info(&Caller::default()).unwrap();
        assert!(!guest.is_admin);
        assert_eq!(
            guest.max_expiry_secs, 3_600,
            "the public cannot hold a slot longer than the default"
        );
        assert_eq!(r.svc.poll_secs(), 10);
        assert!(r.svc.first_address().unwrap().starts_with("bcrt1q"));
    }

    #[tokio::test]
    async fn operator_creates_invoices_without_work() {
        let r = rig(|c| c.public_invoicing = false).await;
        let p = CreateInvoiceParams {
            amount_sat: 50_000,
            memo: Some("order 7".into()),
            expiry_secs: Some(7_200),
            key: None,
            challenge: None,
        };
        let inv = r.svc.create_invoice(&r.admin(), p).unwrap();
        assert_eq!(inv.id.len(), 32);
        assert!(inv.address.starts_with("bcrt1q"));
        assert_eq!(inv.address, r.svc.first_address().unwrap());
        assert_eq!(inv.bip21, format!("bitcoin:{}?amount=0.00050000", inv.address));
        assert_eq!(
            (inv.status, inv.memo.as_str(), inv.created_at, inv.expires_at),
            (Status::Pending, "order 7", T0, T0 + 7_200)
        );
        assert_eq!(inv.confirmations_required, 2);
        assert_eq!(r.get(&inv.id), inv);

        let second = r.create(50_000);
        assert_ne!(second.address, inv.address, "addresses are never reused");
        assert_ne!(second.id, inv.id);
        assert_eq!(second.expires_at, T0 + 3_600);
    }

    #[tokio::test]
    async fn operator_requests_cannot_be_replayed_or_borrowed() {
        let r = rig(|_| {}).await;
        let me = Some(r.admin_keys.public_key().to_hex());

        // The same signed request presented twice (e.g. re-wrapped by whoever captured it).
        let once = r.admin();
        r.svc.create_invoice(&once, params(5_000)).unwrap();
        assert_eq!(code(r.svc.create_invoice(&once, params(5_000))), "pow_rejected");

        // A request the operator signed long ago.
        let stale = Caller {
            pubkey: me.clone(),
            event: Some(request(&r.admin_keys, T0 - 5_000, 1)),
        };
        assert_eq!(code(r.svc.create_invoice(&stale, params(5_000))), "pow_rejected");

        // A request the operator signed for a different service.
        let elsewhere = EventBuilder::new(Kind::Custom(CTXVM_KIND), "{}")
            .tag(Tag::parse(["p", &"ab".repeat(32)]).unwrap())
            .custom_created_at(Timestamp::from(T0))
            .sign_with_keys(&r.admin_keys)
            .unwrap();
        let borrowed = Caller {
            pubkey: me.clone(),
            event: Some(elsewhere),
        };
        assert_eq!(code(r.svc.create_invoice(&borrowed, params(5_000))), "pow_rejected");

        // No signed event at all (e.g. a reassembled oversized request).
        assert_eq!(
            code(r.svc.create_invoice(
                &Caller {
                    pubkey: me,
                    event: None
                },
                params(5_000)
            )),
            "pow_rejected"
        );
        assert_eq!(r.svc.stats(&r.admin()).unwrap().next_index, 1);
    }

    #[tokio::test]
    async fn create_invoice_validates_parameters() {
        let r = rig(|_| {}).await;
        let bad = |p: CreateInvoiceParams| {
            let e = r.svc.create_invoice(&r.admin(), p).unwrap_err();
            assert_eq!(e.code(), "invalid_params");
            e.to_string()
        };
        assert!(bad(params(999)).contains("amount_sat"));
        assert!(bad(params(100_000_001)).contains("amount_sat"));
        assert!(bad(CreateInvoiceParams {
            memo: Some("x".repeat(201)),
            ..params(5_000)
        })
        .contains("memo"));
        assert!(bad(CreateInvoiceParams {
            memo: Some("a\nb".into()),
            ..params(5_000)
        })
        .contains("memo"));
        // A right-to-left override could make a note read as something else on the pay page.
        assert!(bad(CreateInvoiceParams {
            memo: Some("pay \u{202e}1cb".into()),
            ..params(5_000)
        })
        .contains("memo"));
        assert!(bad(CreateInvoiceParams {
            expiry_secs: Some(59),
            ..params(5_000)
        })
        .contains("between 60 and 86400"));
        assert!(bad(CreateInvoiceParams {
            expiry_secs: Some(86_401),
            ..params(5_000)
        })
        .contains("expiry_secs"));
        // 200 multi-byte characters are within the limit.
        let long = CreateInvoiceParams {
            memo: Some("é".repeat(200)),
            ..params(5_000)
        };
        r.svc.create_invoice(&r.admin(), long).unwrap();
        assert_eq!(
            code(r.svc.create_invoice(&Caller::default(), params(5_000))),
            "unauthorized"
        );
    }

    #[tokio::test]
    async fn public_callers_need_permission_work_and_budget() {
        let keys = Keys::generate();

        // Public invoicing disabled.
        let r = rig(|c| c.public_invoicing = false).await;
        assert_eq!(
            code(r.svc.create_invoice(&public(&keys, 4, T0), params(5_000))),
            "unauthorized"
        );

        // Mode never: the limits refuse, as before the shield.
        let r = rig(|c| {
            c.rate_per_key_per_min = 2;
            c.shield.mode = Mode::Never;
        })
        .await;
        // No event (e.g. reassembled oversized request).
        let bare = Caller {
            pubkey: Some(keys.public_key().to_hex()),
            event: None,
        };
        assert_eq!(code(r.svc.create_invoice(&bare, params(5_000))), "pow_rejected");
        // Stale work, and no work at all.
        assert_eq!(
            code(r.svc.create_invoice(&public(&keys, 4, T0 - 5_000), params(5_000))),
            "pow_rejected"
        );
        let unmined = Caller {
            pubkey: Some(keys.public_key().to_hex()),
            event: Some(request(&keys, T0, 0)),
        };
        let e = r.svc.create_invoice(&unmined, params(5_000));
        assert!(
            e.unwrap_err().to_string().contains("work"),
            "an event without a nonce tag is refused"
        );
        // Valid work, once.
        let caller = public(&keys, 4, T0);
        let inv = r.svc.create_invoice(&caller, params(5_000)).unwrap();
        assert_eq!(inv.status, Status::Pending);
        assert_eq!(code(r.svc.create_invoice(&caller, params(5_000))), "pow_rejected");
        // The public may not ask for a longer lifetime than the default.
        let long = CreateInvoiceParams {
            expiry_secs: Some(3_601),
            ..params(5_000)
        };
        let e = r.svc.create_invoice(&public(&keys, 4, T0 + 9), long).unwrap_err();
        assert!(e.to_string().contains("between 60 and 3600"), "{e}");
        // Second fresh request is fine, third exceeds the per-key budget ...
        r.svc.create_invoice(&public(&keys, 4, T0 + 1), params(5_000)).unwrap();
        let third = public(&keys, 4, T0 + 2);
        assert_eq!(code(r.svc.create_invoice(&third, params(5_000))), "rate_limited");
        // ... without using up the work: the same event is accepted a minute later.
        r.set_now(T0 + 60);
        r.svc.create_invoice(&third, params(5_000)).unwrap();
    }

    #[tokio::test]
    async fn creation_budget_is_enforced_at_commit_time() {
        let r = rig(|c| {
            c.rate_global_per_min = 1;
            c.shield.mode = Mode::Never;
        })
        .await;
        let (a, b) = (Keys::generate(), Keys::generate());
        r.svc.create_invoice(&public(&a, 4, T0), params(5_000)).unwrap();
        // Refused by the cheap pre-check ...
        assert_eq!(
            code(r.svc.create_invoice(&public(&b, 4, T0), params(5_000))),
            "rate_limited"
        );
        // ... and by the commit-time check, which is what holds when two
        // requests pass the pre-check together and only one unit is left.
        assert_eq!(code(r.svc.spend_creation_budget(false, "someone", T0)), "rate_limited");
        r.svc.spend_creation_budget(true, "operator", T0).unwrap();
        r.svc.spend_creation_budget(false, "someone", T0 + 60).unwrap();
    }

    #[tokio::test]
    async fn a_request_refused_for_its_budget_keeps_its_work() {
        let r = rig(|c| c.rate_global_per_min = 1).await;
        let keys = Keys::generate();
        let caller = public(&keys, 4, T0);
        let event = caller.event.clone().unwrap();
        let pubkey = keys.public_key().to_hex();
        // Another request takes the last unit after this one passed the
        // pre-check: the commit-time check refuses it ...
        r.svc.spend_creation_budget(false, "someone", T0).unwrap();
        assert_eq!(code(r.svc.accept_request(&event, &pubkey, T0, false)), "rate_limited");
        // ... but its event is not used up: once budget returns, it is accepted.
        r.set_now(T0 + 60);
        r.svc.create_invoice(&caller, params(5_000)).unwrap();
        // A replay is refused before it can spend anyone's budget.
        r.set_now(T0 + 120);
        assert_eq!(code(r.svc.create_invoice(&caller, params(5_000))), "pow_rejected");
        assert!(r.svc.create_limiter.would_allow("someone else", T0 + 120));
    }

    #[tokio::test]
    async fn open_and_daily_caps_apply_to_the_public_only() {
        // Watched invoices count until the late-payment grace ends (none here).
        let r = rig(|c| {
            c.max_open_invoices = 1;
            c.late_grace_secs = 0;
            c.shield.mode = Mode::Never;
        })
        .await;
        let keys = Keys::generate();
        r.svc.create_invoice(&public(&keys, 4, T0), params(5_000)).unwrap();
        assert_eq!(
            code(r.svc.create_invoice(&public(&keys, 4, T0 + 1), params(5_000))),
            "capacity"
        );
        r.create(5_000);
        // Once the open invoices expire there is room for the public again.
        r.set_now(T0 + 7_200);
        r.svc.poll_once().await.unwrap();
        r.svc
            .create_invoice(&public(&keys, 4, T0 + 7_200), params(5_000))
            .unwrap();

        // The daily cap bounds how many address indices can be used up, however short-lived the invoices.
        let r = rig(|c| {
            c.max_invoices_per_day = 2;
            c.shield.mode = Mode::Never;
        })
        .await;
        r.svc.create_invoice(&public(&keys, 4, T0), params(5_000)).unwrap();
        r.create(5_000);
        assert_eq!(
            code(r.svc.create_invoice(&public(&keys, 4, T0 + 61), params(5_000))),
            "capacity"
        );
        r.create(5_000);
        r.set_now(T0 + DAY_SECS + 1);
        r.svc
            .create_invoice(&public(&keys, 4, T0 + DAY_SECS + 1), params(5_000))
            .unwrap();
    }

    #[tokio::test]
    async fn every_tool_is_budgeted_for_the_public() {
        let r = rig(|c| c.rate_requests_per_key_per_min = 3).await;
        let keys = Keys::generate();
        let me = Caller {
            pubkey: Some(keys.public_key().to_hex()),
            event: None,
        };
        let missing = || GetInvoiceParams { id: "0".repeat(32) };
        r.svc.info(&me).unwrap();
        assert_eq!(code(r.svc.get_invoice(&me, missing())), "not_found");
        assert_eq!(code(r.svc.stats(&me)), "unauthorized");
        // Budget spent: every tool now answers with the same refusal.
        assert_eq!(code(r.svc.info(&me)), "rate_limited");
        assert_eq!(code(r.svc.get_invoice(&me, missing())), "rate_limited");
        assert_eq!(
            code(r.svc.list_invoices(&me, ListInvoicesParams::default())),
            "rate_limited"
        );
        assert_eq!(code(r.svc.stats(&me)), "rate_limited");
        assert_eq!(
            code(r.svc.create_invoice(&public(&keys, 4, T0), params(5_000))),
            "rate_limited"
        );
        // Other callers and the operator are unaffected; callers without a key share one bucket.
        r.svc.info(&Caller::default()).unwrap();
        for _ in 0..10 {
            r.svc.info(&r.admin()).unwrap();
        }
        r.set_now(T0 + 60);
        r.svc.info(&me).unwrap();
    }

    #[tokio::test]
    async fn get_invoice_checks_id_shape() {
        let r = rig(|_| {}).await;
        for id in [
            "",
            "abc",
            &"g".repeat(32),
            &"A".repeat(32),
            &"a".repeat(33),
            "' OR 1=1 --",
        ] {
            let e = r
                .svc
                .get_invoice(&r.admin(), GetInvoiceParams { id: id.to_string() })
                .unwrap_err();
            assert_eq!(e.code(), "invalid_params", "{id}");
        }
        assert_eq!(
            code(r.svc.get_invoice(&r.admin(), GetInvoiceParams { id: "0".repeat(32) })),
            "not_found"
        );
    }

    #[tokio::test]
    async fn listing_and_stats_are_operator_only() {
        let r = rig(|_| {}).await;
        let keys = Keys::generate();
        let stranger = public(&keys, 4, T0);
        assert_eq!(
            code(r.svc.list_invoices(&stranger, ListInvoicesParams::default())),
            "unauthorized"
        );
        assert_eq!(code(r.svc.stats(&stranger)), "unauthorized");
        assert_eq!(code(r.svc.stats(&Caller::default())), "unauthorized");

        let ids: Vec<String> = (0..3).map(|_| r.create(5_000).id).collect();
        let page = r
            .svc
            .list_invoices(
                &r.admin(),
                ListInvoicesParams {
                    limit: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            page.invoices.iter().map(|i| i.invoice.id.clone()).collect::<Vec<_>>(),
            [ids[2].clone(), ids[1].clone()]
        );
        assert_eq!(
            (page.invoices[0].index, page.invoices[0].creator.clone()),
            (2, r.admin_keys.public_key().to_hex())
        );
        // The cursor is the insertion order, not the address index.
        assert_eq!(page.next_before, Some(2));
        let next = ListInvoicesParams {
            limit: Some(2),
            before: page.next_before,
            status: None,
            ..ListInvoicesParams::default()
        };
        let rest = r.svc.list_invoices(&r.admin(), next).unwrap();
        assert_eq!(rest.invoices.len(), 1);
        assert_eq!(rest.next_before, None);
        let confirmed = ListInvoicesParams {
            status: Some(Status::Confirmed),
            ..Default::default()
        };
        assert!(r.svc.list_invoices(&r.admin(), confirmed).unwrap().invoices.is_empty());
        for limit in [0, 201] {
            let e = r.svc.list_invoices(
                &r.admin(),
                ListInvoicesParams {
                    limit: Some(limit),
                    ..Default::default()
                },
            );
            assert_eq!(code(e), "invalid_params");
        }
        // The flattened admin view serialises to one flat object.
        let json = serde_json::to_value(&page.invoices[0]).unwrap();
        assert_eq!(json["index"], 2);
        assert_eq!(json["id"], ids[2]);

        let s = r.svc.stats(&r.admin()).unwrap();
        assert_eq!(
            (
                s.pending,
                s.next_index,
                s.tip_height,
                s.last_poll_at,
                s.chain_ok,
                s.watch_errors
            ),
            (3, 3, None, None, false, 0)
        );
    }

    #[tokio::test]
    async fn payment_lifecycle() {
        let r = rig(|_| {}).await;
        let inv = r.create(10_000);
        let script = r.script(&inv);
        assert_eq!(r.svc.poll_once().await.unwrap(), 0);

        // Partial payment in the mempool.
        let t1 = r.fake.pay(&script, 4_000, 0);
        assert_eq!(r.svc.poll_once().await.unwrap(), 1);
        let v = r.get(&inv.id);
        assert_eq!((v.status, v.received_sat, v.confirmed_sat), (Status::Pending, 4_000, 0));

        // Remainder arrives: fully seen but unconfirmed.
        let t2 = r.fake.pay(&script, 6_000, 0);
        r.svc.poll_once().await.unwrap();
        assert_eq!(r.get(&inv.id).status, Status::Detected);

        // One confirmation is not enough when two are required.
        r.fake.set(|s| s.tip = 101);
        r.fake.set_height(&script, &t1, 101);
        r.fake.set_height(&script, &t2, 101);
        r.svc.poll_once().await.unwrap();
        let v = r.get(&inv.id);
        assert_eq!((v.status, v.confirmed_sat, v.settled_at), (Status::Detected, 0, None));

        // Second confirmation settles it.
        r.fake.set(|s| s.tip = 102);
        r.set_now(T0 + 900);
        assert_eq!(r.svc.poll_once().await.unwrap(), 1);
        let v = r.get(&inv.id);
        assert_eq!(
            (v.status, v.received_sat, v.confirmed_sat, v.settled_at),
            (Status::Confirmed, 10_000, 10_000, Some(T0 + 900))
        );

        // Settled invoices are no longer polled; only the tip is asked for.
        let before = r.fake.set(|s| s.calls.len());
        r.fake.set(|s| s.tip = 103);
        assert_eq!(r.svc.poll_once().await.unwrap(), 0);
        assert_eq!(
            r.fake.set(|s| s.calls[before..].to_vec()),
            ["blockchain.headers.subscribe"]
        );

        let s = r.svc.stats(&r.admin()).unwrap();
        assert_eq!(
            (s.confirmed, s.confirmed_sat, s.tip_height, s.last_poll_at, s.chain_ok),
            (1, 10_000, Some(103), Some(T0 + 900), true)
        );
    }

    #[tokio::test]
    async fn with_nothing_to_watch_the_poll_still_checks_the_chain() {
        let r = rig(|_| {}).await;
        r.fake.set(|s| s.tip = 840_000);
        assert_eq!(r.svc.poll_once().await.unwrap(), 0);
        let s = r.svc.stats(&r.admin()).unwrap();
        assert_eq!((s.tip_height, s.chain_ok), (Some(840_000), true));

        // An unreachable backend shows as such even with no invoices; the
        // last known height is kept.
        r.fake.set(|s| {
            s.error_on.insert("blockchain.headers.subscribe".into());
        });
        assert!(r.svc.poll_once().await.is_err());
        let s = r.svc.stats(&r.admin()).unwrap();
        assert_eq!((s.tip_height, s.chain_ok), (Some(840_000), false));
    }

    #[tokio::test]
    async fn unconfirmed_payment_that_disappears_is_rolled_back() {
        let r = rig(|_| {}).await;
        let inv = r.create(10_000);
        let script = r.script(&inv);
        r.fake.pay(&script, 10_000, 0);
        r.svc.poll_once().await.unwrap();
        assert_eq!(r.get(&inv.id).status, Status::Detected);
        // Replaced or evicted from the mempool (double spend).
        r.fake.set(|s| s.history.clear());
        r.svc.poll_once().await.unwrap();
        let v = r.get(&inv.id);
        assert_eq!((v.status, v.received_sat), (Status::Pending, 0));
    }

    #[tokio::test]
    async fn expiry_and_late_payment_grace() {
        let r = rig(|c| c.late_grace_secs = 1_000).await;
        let short = || CreateInvoiceParams {
            expiry_secs: Some(60),
            ..params(10_000)
        };
        let inv = r.svc.create_invoice(&r.admin(), short()).unwrap();
        let gone = r.svc.create_invoice(&r.admin(), short()).unwrap();
        r.set_now(T0 + 61);
        assert_eq!(r.svc.poll_once().await.unwrap(), 2);
        assert_eq!(r.get(&inv.id).status, Status::Expired);

        // Paid late but within the grace period: still credited.
        r.fake.pay(&r.script(&inv), 10_000, 100);
        r.fake.set(|s| s.tip = 101);
        r.svc.poll_once().await.unwrap();
        assert_eq!(r.get(&inv.id).status, Status::Confirmed);

        // After the grace period the other invoice is no longer watched.
        r.set_now(T0 + 60 + 1_001);
        r.fake.pay(&r.script(&gone), 10_000, 100);
        assert_eq!(r.svc.poll_once().await.unwrap(), 0);
        assert_eq!(r.get(&gone.id).status, Status::Expired);
    }

    #[tokio::test]
    async fn polls_in_chunks() {
        let r = rig(|_| {}).await;
        let invs: Vec<Invoice> = (0..POLL_CHUNK + 5).map(|_| r.create(5_000)).collect();
        r.fake.pay(&r.script(&invs[0]), 5_000, 0);
        r.fake.pay(&r.script(&invs[POLL_CHUNK + 4]), 5_000, 0);
        assert_eq!(r.svc.poll_once().await.unwrap(), 2);
        // Two chunks, then one look at the next addresses (`crate::fresh`).
        assert_eq!(
            r.fake
                .set(|s| s.calls.iter().filter(|m| *m == "blockchain.headers.subscribe").count()),
            3
        );
    }

    #[tokio::test]
    async fn publishes_the_address_high_water_mark_for_the_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("next-index");
        let f = file.clone();
        let r = rig(move |c| c.index_file = Some(f)).await;
        r.svc.poll_once().await.unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "0\n");
        r.create(5_000);
        r.create(5_000);
        r.svc.poll_once().await.unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "2\n");
        // An unwritable place is logged, and the poll still succeeds.
        let bad = rig(|c| c.index_file = Some("/nonexistent-dir/next-index".into())).await;
        bad.svc.poll_once().await.unwrap();
        // Unset: nothing is written.
        rig(|_| {}).await.svc.publish_index();
    }

    /// The attack: flood one invoice's address with dust so its history is too
    /// long to read. Every other invoice must keep working.
    #[tokio::test]
    async fn one_unreadable_invoice_does_not_stall_the_others() {
        let r = rig(|_| {}).await;
        let poisoned = r.create(10_000);
        let healthy = r.create(10_000);
        let spam: Vec<(String, i64)> = (0..=MAX_HISTORY).map(|i| (format!("{i:064x}"), 10)).collect();
        r.fake.set(|s| s.history.insert(scripthash(&r.script(&poisoned)), spam));
        r.fake.pay(&r.script(&healthy), 10_000, 99);

        assert_eq!(
            r.svc.poll_once().await.unwrap(),
            1,
            "the poll succeeds and the healthy invoice moves"
        );
        assert_eq!(r.get(&healthy.id).status, Status::Confirmed);
        assert_eq!(r.get(&poisoned.id).status, Status::Pending);
        let s = r.svc.stats(&r.admin()).unwrap();
        assert_eq!((s.chain_ok, s.watch_errors), (true, 1));

        // The unreadable invoice still expires, and eventually stops being watched.
        r.set_now(T0 + 3_601);
        r.svc.poll_once().await.unwrap();
        assert_eq!(r.get(&poisoned.id).status, Status::Expired);
        r.set_now(T0 + 3_600 + 86_400 + 1);
        r.svc.poll_once().await.unwrap();
        assert_eq!(r.svc.stats(&r.admin()).unwrap().watch_errors, 0);
    }

    #[tokio::test]
    async fn chain_failure_is_reported_and_recovers_while_expiry_continues() {
        let r = rig(|_| {}).await;
        let invs: Vec<Invoice> = (0..POLL_CHUNK + 1).map(|_| r.create(5_000)).collect();
        r.fake.set(|s| s.error_on.insert("blockchain.headers.subscribe".into()));
        assert_eq!(code(r.svc.poll_once().await), "internal");
        let s = r.svc.stats(&r.admin()).unwrap();
        assert_eq!((s.chain_ok, s.last_poll_at), (false, None));
        // The backend was asked once, not once per chunk.
        assert_eq!(
            r.fake
                .set(|s| s.calls.iter().filter(|m| *m == "blockchain.headers.subscribe").count()),
            1
        );

        // Still down an hour later: invoices in every chunk expire anyway.
        r.set_now(T0 + 3_601);
        assert!(r.svc.poll_once().await.is_err());
        assert_eq!(r.get(&invs[0].id).status, Status::Expired);
        assert_eq!(r.get(&invs[POLL_CHUNK].id).status, Status::Expired);

        r.fake.set(|s| s.error_on.clear());
        r.svc.poll_once().await.unwrap();
        assert!(r.svc.stats(&r.admin()).unwrap().chain_ok);
    }

    #[tokio::test]
    async fn storage_failure_is_an_internal_error() {
        let r = rig(|_| {}).await;
        let inv = r.create(5_000);
        r.fake.pay(&r.script(&inv), 5_000, 0);
        // The poll reads fine but cannot write the update.
        r.svc.db.execute_raw(
            "CREATE TRIGGER no_updates BEFORE UPDATE ON invoices BEGIN SELECT RAISE(ABORT, 'read only'); END",
        );
        assert_eq!(code(r.svc.poll_once().await), "internal");
        assert!(!r.svc.stats(&r.admin()).unwrap().chain_ok);

        r.svc.db.execute_raw("DROP TABLE invoices");
        let keys = Keys::generate();
        for caller in [r.admin(), public(&keys, 4, T0)] {
            let e = r.svc.create_invoice(&caller, params(5_000)).unwrap_err();
            assert_eq!((e.code(), e.public_message().as_str()), ("internal", "internal error"));
        }
        assert!(r
            .svc
            .get_invoice(&r.admin(), GetInvoiceParams { id: "0".repeat(32) })
            .is_err());
        assert!(r.svc.list_invoices(&r.admin(), ListInvoicesParams::default()).is_err());
        assert!(r.svc.stats(&r.admin()).is_err());
        assert!(r.svc.poll_once().await.is_err());
    }

    #[tokio::test]
    async fn health_survives_a_poisoned_lock() {
        let r = rig(|_| {}).await;
        let svc = r.svc.clone();
        let _ = std::thread::spawn(move || {
            let _held = svc.chain_state.lock().unwrap();
            panic!("poison");
        })
        .join();
        r.svc.poll_once().await.unwrap();
        assert!(r.svc.stats(&r.admin()).unwrap().chain_ok);
    }

    struct ShortChain;
    #[async_trait]
    impl Chain for ShortChain {
        async fn genesis_hash(&self) -> deadhop_electrum::error::Result<String> {
            Ok(String::new())
        }
        async fn snapshot(&self, _: &[ScriptBuf]) -> deadhop_electrum::error::Result<Snapshot> {
            Ok(Snapshot {
                tip: 1,
                payments: vec![],
            })
        }
    }

    #[tokio::test]
    async fn misbehaving_backend_and_corrupt_rows_are_errors() {
        let r = rig(|_| {}).await;
        let wallet = Wallet::new(&r.svc.cfg.xpub, r.svc.cfg.network).unwrap();
        let db = Db::open_in_memory().unwrap();
        let svc = Service::new(
            r.svc.cfg.clone(),
            db,
            wallet,
            Arc::new(ShortChain),
            system_clock(),
            SERVICE.to_string(),
        )
        .unwrap();
        assert_eq!(ShortChain.genesis_hash().await.unwrap(), "");
        assert_eq!(svc.poll_once().await.unwrap(), 0, "nothing to watch");
        let now = system_clock()();
        let fresh = Caller {
            pubkey: Some(r.admin_keys.public_key().to_hex()),
            event: Some(request(&r.admin_keys, now, 0)),
        };
        svc.create_invoice(&fresh, params(5_000)).unwrap();
        let e = svc.poll_once().await.unwrap_err().to_string();
        assert!(e.contains("wrong number of histories"), "{e}");

        // An address that does not parse for this network is refused, not skipped.
        let broken = NewInvoice {
            id: &"1".repeat(32),
            amount_sat: 1,
            memo: "",
            created_at: T0,
            expires_at: T0 + 60,
            creator: "x",
            key: "invoices",
            before_height: None,
            under_shield: false,
        };
        r.svc.db.insert(&broken, &|_| Ok("not-an-address".into())).unwrap();
        assert!(r.svc.poll_once().await.is_err());
    }
}
