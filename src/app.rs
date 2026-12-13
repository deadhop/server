//! Process wiring: keys, storage, chain backend, monitor loop and transport.

use std::fs;
use std::future::Future;
use std::io::{stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::blockdata::constants::genesis_block;
use contextvm_sdk::transport::server::{NostrServerTransport, NostrServerTransportConfig};
use contextvm_sdk::{EncryptionMode, GiftWrapMode, ServerInfo};
use nostr_sdk::RelayStatus;
use rmcp::service::RoleServer;
use rmcp::transport::{IntoTransport, Transport};
use rmcp::ServiceExt;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::db::Db;
use crate::electrum::{Chain, Electrum};
use crate::error::{Error, Result};
use crate::keyholder;
use crate::keys::{open_identities, open_identity, Identity, KeyDef, INVOICES};
use crate::manage::BACKUP_DIR;
use crate::mcp::PayServer;
use crate::relay::Pool;
use crate::service::{system_clock, RelayProbe, RelayState, Service};
use crate::wallet::Wallet;

/// File (inside the data directory) holding the server's nostr secret key.
pub const KEY_FILE: &str = "server.nsec";
/// File the server writes its public key to, for operators and tooling.
pub const PUBKEY_FILE: &str = "server.pubkey";
/// File in `DEADHOP_PUBLIC_DIR` naming the relays each key listens on now, so
/// that a dashboard on the same host follows the service when its relays
/// change from the dashboard (or fall back to the environment's).
pub const RELAYS_FILE: &str = "relays.json";
/// Database file name.
pub const DB_FILE: &str = "deadhop.sqlite";
/// The project's name before it became deadhop. Data directories from then
/// hold `cvmpay.sqlite` and `backups/cvmpay-*.sqlite`.
const OLD_NAME: &str = "cvmpay";
/// Longest wait for one exchange with the Electrum server.
const ELECTRUM_TIMEOUT: Duration = Duration::from_secs(20);

/// Whether the data directory holds a database (under the project's name or
/// its old one): the service has been set up before.
pub fn has_database(data_dir: &Path) -> bool {
    data_dir.join(DB_FILE).exists() || data_dir.join(format!("{OLD_NAME}.sqlite")).exists()
}

/// Move a database and backups made under the project's old name to their
/// new names, so an existing deployment keeps its invoices and addresses.
/// Does nothing when there is nothing to move or the new database exists.
pub fn rename_old_files(data_dir: &Path) -> Result<()> {
    if !data_dir.join(DB_FILE).exists() {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let old = data_dir.join(format!("{OLD_NAME}.sqlite{suffix}"));
            if old.exists() {
                fs::rename(old, data_dir.join(format!("{DB_FILE}{suffix}")))?;
            }
        }
    }
    let backups = data_dir.join(BACKUP_DIR);
    let Ok(entries) = fs::read_dir(&backups) else { return Ok(()) };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(rest) = name
            .strip_prefix(&format!("{OLD_NAME}-"))
            .filter(|r| r.ends_with(".sqlite"))
        {
            fs::rename(backups.join(&name), backups.join(format!("deadhop-{rest}")))?;
        }
    }
    Ok(())
}

// Private files and keys live in the common crate; these keep their old paths.
pub use deadhop_common::files::{create_private, load_or_create_keys, open_dir, read_private};
pub use deadhop_common::shutdown_signal;
use deadhop_common::unix_now;

/// The data directory: `DEADHOP_DATA_DIR`, or `data` when unset.
fn data_dir(value: Option<String>) -> std::path::PathBuf {
    value.unwrap_or("data".into()).into()
}

/// Print the public key (hex) of one of the service's keys (`invoices`, the
/// one customers use, or `admin`), creating the identities if needed. Lets a
/// deployment publish the keys (for the dashboard's config) before the service
/// starts, without giving anything else access to the data directory.
pub fn pubkey(data_dir: &Path, key: &str, out: &mut dyn Write) -> ExitCode {
    // An added key exists once the service has made it; it is never made here.
    let added = crate::keys::added_def(key, key, false);
    let opened = if crate::keys::is_builtin(key) {
        open_identities(data_dir, &crate::keys::Registry::default())
            .map(|ids| ids.into_iter().find(|i| i.def.id == key))
    } else if crate::keys::check_new_id(key).is_ok() && data_dir.join(&added.file).exists() {
        open_identity(data_dir, Arc::new(added)).map(Some)
    } else {
        Ok(None)
    };
    match opened {
        Ok(found) => match found {
            Some(id) => {
                let _ = writeln!(out, "{}", id.pubkey());
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("deadhop: there is no key '{key}'");
                ExitCode::from(2)
            }
        },
        Err(e) => {
            eprintln!("deadhop: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Poll the chain forever, at the live `poll_secs` setting unless `every` is given.
/// How often every live relay is checked end to end.
#[cfg(not(test))]
const RELAY_HEALTH_EVERY: Duration = Duration::from_secs(300);
#[cfg(test)]
const RELAY_HEALTH_EVERY: Duration = Duration::from_millis(500);

/// Check the live relays now and then, for `health` and the dashboard.
async fn relay_health_loop(svc: Arc<Service>) {
    loop {
        svc.refresh_relay_health().await;
        tokio::time::sleep(RELAY_HEALTH_EVERY).await;
    }
}

pub async fn monitor(svc: Arc<Service>, every: Option<Duration>) {
    loop {
        if let Err(e) = svc.poll_once().await {
            tracing::warn!(error = %e, "chain poll failed");
        }
        tokio::time::sleep(every.unwrap_or_else(|| Duration::from_secs(svc.poll_secs()))).await;
    }
}

/// How long a new relay list gets to connect before it is reverted.
#[cfg(not(test))]
const RELAY_CHECK: Duration = Duration::from_secs(30);
#[cfg(test)]
const RELAY_CHECK: Duration = Duration::from_secs(3);
/// How often the supervisor looks at the live relays.
#[cfg(not(test))]
const RELAY_WATCH_EVERY: Duration = Duration::from_secs(30);
#[cfg(test)]
const RELAY_WATCH_EVERY: Duration = Duration::from_millis(250);
/// How long no relay may be connected before the service goes back to the
/// relays and proxy from the environment (issue #6).
#[cfg(not(test))]
const RELAY_DEAD_AFTER: Duration = Duration::from_secs(600);
#[cfg(test)]
const RELAY_DEAD_AFTER: Duration = Duration::from_secs(6);
// The restart's own check of new relays must finish before the watchdog gives
// up on them, as in production (30 s against 10 min). With the test values
// the other way round, a loaded test run let the watchdog revert first
// (deadhop/server#10).
const _: () = assert!(RELAY_CHECK.as_secs() + 2 < RELAY_DEAD_AFTER.as_secs());
/// Audit-log reasons for going back to the environment's relays.
const DEAD_RELAYS: &str = "no relay was connected for 10 minutes; back to the relays from the environment";
const DEAD_AT_START: &str = "no saved relay connected at startup; using the relays from the environment";
/// Pause before a restart, so the reply to the request that caused it is
/// published on the old connections first.
#[cfg(not(test))]
const RESTART_GRACE: Duration = Duration::from_millis(1500);
#[cfg(test)]
const RESTART_GRACE: Duration = Duration::from_millis(200);

/// Relay states read from the live relay pool.
struct PoolProbe(Arc<Pool>);

#[async_trait::async_trait]
impl RelayProbe for PoolProbe {
    async fn states(&self) -> Vec<RelayState> {
        let mut out: Vec<RelayState> = self
            .0
            .client()
            .relays()
            .await
            .into_iter()
            .map(|(url, relay)| {
                let status = relay.status();
                RelayState {
                    url: url.to_string(),
                    status: status.to_string().to_lowercase(),
                    connected: status == RelayStatus::Connected,
                    keys: Vec::new(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.url.cmp(&b.url));
        out
    }
}

/// One generation of one key's relay connections and the request loop on top
/// of them.
struct Link {
    key: Arc<KeyDef>,
    /// Each relay and the proxy it goes through ("" for straight).
    routes: Routes,
    pool: Arc<Pool>,
    cancel: CancellationToken,
    /// Cancelled by the request loop when it ends, for whatever reason.
    ended: CancellationToken,
    task: JoinHandle<()>,
}

impl Link {
    async fn up(id: &Identity, cfg: &Config, routes: Routes, svc: &Arc<Service>) -> Result<Link> {
        let sink: crate::relay::RelaySink = {
            let svc = svc.clone();
            Arc::new(move |relay, ok, ms| svc.record_relay_event(relay, "send", ok, Some(ms)))
        };
        let pool = Arc::new(Pool::routed(id.keys.clone(), specs(&routes)?).with_sink(sink));
        // The administration key is never announced, whatever the setting:
        // nothing public may lead to it.
        let announce = cfg.announce && id.def.announce;
        let transport_config = NostrServerTransportConfig::default()
            .with_relay_urls(routes.iter().map(|(r, _)| r.clone()).collect())
            .with_encryption_mode(EncryptionMode::Required)
            // Ephemeral gift wraps (kind 21059) only: relays forward them
            // without keeping them, so no copy of a request or a reply is left
            // to decrypt if a key ever leaks. Persistent wraps (kind 1059) are
            // ignored.
            .with_gift_wrap_mode(GiftWrapMode::Ephemeral)
            .with_announced_server(announce)
            .with_publish_relay_list(announce)
            // Never publish to relays the operator did not choose.
            .with_bootstrap_relay_urls(Vec::new())
            // Requests are a few hundred bytes; do not buffer multi-megabyte
            // reassemblies for anonymous peers.
            .with_oversized_enabled(false)
            .with_server_info(ServerInfo::default().with_name(svc.presented(&id.def.id).0));
        let transport = NostrServerTransport::with_relay_pool(transport_config, pool.clone()).await?;
        let transport = crate::handshake::local(IntoTransport::<RoleServer, _, _>::into_transport(transport));
        let cancel = CancellationToken::new();
        let ended = CancellationToken::new();
        let task = tokio::spawn({
            let (server, cancel, ended) = (
                PayServer::new(svc.clone(), id.def.clone()),
                cancel.clone(),
                ended.clone(),
            );
            let key = id.def.id.clone();
            async move {
                let outcome = serve(server, transport, cancel).await;
                tracing::info!(key, ?outcome, "request loop ended");
                ended.cancel();
            }
        });
        svc.set_relay_probe(&id.def.id, Some(Arc::new(PoolProbe(pool.clone()))));
        Ok(Link {
            key: id.def.clone(),
            routes,
            pool,
            cancel,
            ended,
            task,
        })
    }

    /// Move the relays whose route changed to their new one; the others keep
    /// their connections, and the request loop runs on.
    async fn reroute(&mut self, routes: Routes) -> Result<()> {
        self.pool.reroute(specs(&routes)?).await?;
        self.routes = routes;
        Ok(())
    }

    async fn close(self) {
        self.cancel.cancel();
        let _ = self.task.await;
        self.pool.client().disconnect().await;
    }
}

/// Each relay and its parsed proxy.
fn specs(routes: &Routes) -> Result<Vec<(String, Option<crate::relay::ProxySpec>)>> {
    Ok(crate::netruntime::route_specs(routes)?)
}

use crate::netruntime::same_relays;

/// Whether any relay of `link` is connected within `limit`.
async fn connects_within(link: &Link, limit: Duration) -> bool {
    let probe = PoolProbe(link.pool.clone());
    let wait = async {
        while !probe.states().await.iter().any(|r| r.connected) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(limit, wait).await.is_ok()
}

use crate::netruntime::Routes;

/// How a key should be connected now (see [`crate::netruntime::NetworkRuntime::lane_routes`]).
fn wanted(key: &str, svc: &Service) -> Option<Routes> {
    svc.net.lane_routes(svc, key)
}

/// Connect one key the way the service is set to now: through its chosen
/// proxy, or straight, or (kill switch) not at all.
async fn connect_key(id: &Identity, cfg: &Config, svc: &Arc<Service>) -> Result<Option<Link>> {
    match wanted(&id.def.id, svc) {
        Some(routes) => Ok(Some(Link::up(id, cfg, routes, svc).await?)),
        None => {
            tracing::warn!(
                key = id.def.id.as_str(),
                "no relay of this key has a route now (kill switch, blocked, or its proxy is down): it is not connected"
            );
            svc.set_relay_probe(&id.def.id, None);
            Ok(None)
        }
    }
}

/// Connect every key.
async fn connect(ids: &[Identity], cfg: &Config, svc: &Arc<Service>) -> Result<Vec<Link>> {
    let mut links = Vec::new();
    for id in ids {
        if let Some(link) = connect_key(id, cfg, svc).await? {
            links.push(link);
        }
    }
    Ok(links)
}

/// The relays and which keys use them, as the service is set to now.
fn relay_setup(svc: &Service) -> RelaySetup {
    let s = svc.settings();
    (s.relays.clone(), s.relay_keys.clone())
}

type RelaySetup = (Vec<String>, std::collections::BTreeMap<String, Vec<String>>);

/// The relays each key listens on, as `{"admin": [...], "invoices": [...]}`.
/// Only `wss://` relays on the open internet: a browser on an HTTPS page can
/// reach nothing else, and `.onion`, `.i2p` and `.fips` addresses are not
/// published on a public page.
fn public_relays(svc: &Service) -> String {
    let s = svc.settings();
    let open = |r: &String| {
        nostr_sdk::Url::parse(r)
            .is_ok_and(|u| u.scheme() == "wss" && !u.host_str().is_some_and(crate::config::is_overlay_host))
    };
    let map: std::collections::BTreeMap<String, Vec<String>> = svc
        .registry()
        .defs()
        .iter()
        .map(|k| (k.id.clone(), s.relays_for(&k.id).into_iter().filter(open).collect()))
        .collect();
    serde_json::json!(map).to_string()
}

/// Write [`public_relays`] to `RELAYS_FILE` in `dir` (atomically), when there
/// is a directory. A failure is logged, never fatal: the dashboard then uses
/// its own relay list.
fn publish_relays(dir: Option<&Path>, svc: &Service) {
    let Some(dir) = dir else { return };
    let tmp = dir.join(format!("{RELAYS_FILE}.new"));
    let written = fs::write(&tmp, public_relays(svc)).and_then(|()| fs::rename(&tmp, dir.join(RELAYS_FILE)));
    if let Err(e) = written {
        tracing::warn!(error = %e, dir = %dir.display(), "could not publish the relays for the dashboard");
    }
}

/// Close every link.
async fn close_all(links: &mut Vec<Link>) {
    for l in links.drain(..) {
        l.close().await;
    }
}

/// Bring the request loops back up with the live relays. If a new relay setup
/// cannot connect, go back to the previous one so the service stays reachable.
/// (Proxies are not reverted here: the pool picks one, or applies the offline
/// policy.)
async fn relink(ids: &[Identity], cfg: &Config, svc: &Arc<Service>, previous: RelaySetup) -> Result<Vec<Link>> {
    if relay_setup(svc) == previous {
        return connect(ids, cfg, svc).await;
    }
    match connect(ids, cfg, svc).await {
        Ok(mut links) => {
            if all_connect_within(&links, RELAY_CHECK).await {
                return Ok(links);
            }
            close_all(&mut links).await;
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not start the new relay connections");
        }
    }
    tracing::warn!("no relay connected with the new settings; going back to the previous ones");
    svc.revert_connection(previous.0, previous.1, "no relay connected with the new relays")?;
    connect(ids, cfg, svc).await
}

/// Whether a link's key is one the way back in depends on: the
/// administration key and the original invoice key. An added invoice key that
/// cannot reach its relays is that service's problem; it never sends every
/// key back to the environment's relays.
fn guards(l: &Link) -> bool {
    crate::keys::is_builtin(&l.key.id)
}

/// Whether every guarding link has a relay connected within `limit`. (A key
/// that is cut off by the kill switch has no link and nothing to check.)
async fn all_connect_within(links: &[Link], limit: Duration) -> bool {
    for l in links.iter().filter(|l| guards(l)) {
        if !connects_within(l, limit).await {
            return false;
        }
    }
    true
}

/// Drop the saved relay override and connect with the environment's relays.
/// They are under the host's control, so they are the way back when the saved
/// ones cannot be reached (and with them, no remote management either).
async fn fall_back(ids: &[Identity], cfg: &Config, svc: &Arc<Service>, why: &str) -> Result<Vec<Link>> {
    svc.revert_connection(cfg.relays.clone(), std::collections::BTreeMap::new(), why)?;
    connect(ids, cfg, svc).await
}

/// The value, or (after logging why) a signal that the process must exit.
fn or_fail<T>(result: Result<T>, what: &str, failed: &CancellationToken) -> Option<T> {
    if let Err(e) = &result {
        tracing::error!(error = %e, "{what}");
        failed.cancel();
    }
    result.ok()
}

/// Whether any key's relays are all out of reach.
async fn a_link_is_dead(links: &[Link]) -> bool {
    !all_connect_within(links, RELAY_CHECK).await
}

/// Whether every guarding link has a relay connected right now.
async fn all_connected(links: &[Link]) -> bool {
    for l in links.iter().filter(|l| guards(l)) {
        if !PoolProbe(l.pool.clone()).states().await.iter().any(|r| r.connected) {
            return false;
        }
    }
    true
}

/// What the watchdog does about the relays, given what it sees.
#[derive(Debug, PartialEq, Eq)]
enum Watch {
    /// Every key has a relay connected.
    Fine,
    /// Some key has none, but not for long enough to act.
    Wait,
    /// Some key has had none for long, and the environment's relays are already in use.
    Retry,
    /// Some key has had none for long: go back to the environment's relays.
    FallBack,
}

fn watch_action(connected: bool, silent_for: Duration, on_environment_relays: bool) -> Watch {
    if connected {
        Watch::Fine
    } else if silent_for < RELAY_DEAD_AFTER {
        Watch::Wait
    } else if on_environment_relays {
        Watch::Retry
    } else {
        Watch::FallBack
    }
}

/// Keep the request loops running, restarting them when asked or when the
/// pool moves a key to another proxy (or to none); a move restarts only the
/// keys it concerns, so two keys never reconnect in the same instant. Also
/// watch the relays: if some key has had none connected for
/// [`RELAY_DEAD_AFTER`] and the relays came from a remote change, go back to
/// the environment's, since every remote way to fix them travels over those
/// same dead relays.
/// Bring the links in line with the keys in use: close the links of keys
/// that were archived, open and connect keys that were added or restored.
/// Returns whether anything changed.
async fn sync_keys(svc: &Arc<Service>, cfg: &Config, ids: &mut Vec<Identity>, links: &mut Vec<Link>) -> Result<bool> {
    let defs = svc.registry().defs();
    let mut changed = false;
    while let Some(i) = ids.iter().position(|id| !defs.iter().any(|d| d.id == id.def.id)) {
        let gone = ids.remove(i);
        let (closing, kept): (Vec<Link>, Vec<Link>) = links.drain(..).partition(|l| l.key.id == gone.def.id);
        *links = kept;
        for l in closing {
            l.close().await;
        }
        svc.set_relay_probe(&gone.def.id, None);
        changed = true;
    }
    for def in defs {
        if ids.iter().any(|id| id.def.id == def.id) {
            continue;
        }
        let id = open_identity(&cfg.data_dir, def)?;
        svc.set_key_pubkey(&id.def.id, &id.pubkey());
        fs::write(cfg.data_dir.join(&id.def.pubkey_file), id.pubkey())?;
        links.extend(connect_key(&id, cfg, svc).await?);
        ids.push(id);
        changed = true;
    }
    Ok(changed)
}

async fn supervise(
    svc: Arc<Service>,
    mut ids: Vec<Identity>,
    cfg: Config,
    // The links, and the relay setup they were made with: what to go back to.
    // The setup is read where the links are made, not when this task first
    // runs: a change saved in between would otherwise count as live and skip
    // the restart's check (deadhop/server#10).
    (mut links, mut live): (Vec<Link>, RelaySetup),
    stop: CancellationToken,
    failed: CancellationToken,
    current: Arc<std::sync::Mutex<CancellationToken>>,
) {
    let mut watch = tokio::time::interval(RELAY_WATCH_EVERY);
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_connected = tokio::time::Instant::now();
    loop {
        // Every turn follows a possible change of relays: tell the dashboard.
        publish_relays(cfg.public_dir.as_deref(), &svc);
        *current.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            links.first().map_or_else(CancellationToken::new, |l| l.cancel.clone());
        let ended: Vec<CancellationToken> = links.iter().map(|l| l.ended.clone()).collect();
        let request_loop_ended = async {
            if ended.is_empty() {
                std::future::pending::<()>().await;
            } else {
                futures_util::future::select_all(ended.iter().map(|t| Box::pin(t.cancelled()))).await;
            }
        };
        // In this order: a change of relays is remade (and checked) by the
        // restart arm, never by a move of routes that happens to come first.
        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                close_all(&mut links).await;
                return;
            }
            _ = request_loop_ended => {
                tracing::warn!("request loop stopped unexpectedly");
                failed.cancel();
                return;
            }
            _ = svc.restart_requested() => {
                tokio::time::sleep(RESTART_GRACE).await;
                close_all(&mut links).await;
                let Some(next) = or_fail(relink(&ids, &cfg, &svc, live.clone()).await, "could not restart the relay connections", &failed) else { return };
                links = next;
                live = relay_setup(&svc);
                svc.restarted();
                last_connected = tokio::time::Instant::now();
                tracing::info!(keys = links.len(), "relay connections restarted");
            }
            _ = svc.pool_changed() => {
                // The pool chose another proxy for some key, or none. Move
                // only the keys whose connections differ from what they
                // should be now, and of those only the relays whose route
                // changed: a relay a rule keeps on its proxy stays connected.
                // Other relays are the restart arm's: it checks that they
                // connect and goes back if not.
                if relay_setup(&svc) != live {
                    continue;
                }
                let mut moved = false;
                for id in &ids {
                    let at = links.iter().position(|l| l.key.id == id.def.id);
                    let want = wanted(&id.def.id, &svc);
                    let same = match (&want, at) {
                        (None, None) => true,
                        (Some(routes), Some(i)) => &links[i].routes == routes,
                        _ => false,
                    };
                    if same {
                        continue;
                    }
                    if !moved {
                        tokio::time::sleep(RESTART_GRACE).await;
                        moved = true;
                    }
                    // The same relays on other routes: the link stays up. (A
                    // different set of relays needs a new link, which also
                    // announces the right relay list.)
                    match (at, want) {
                        (Some(i), Some(routes)) if same_relays(&links[i].routes, &routes) => {
                            let Some(()) = or_fail(links[i].reroute(routes).await, "could not switch the relay connections", &failed) else { return };
                            continue;
                        }
                        _ => {}
                    }
                    if let Some(i) = at {
                        links.remove(i).close().await;
                    }
                    let Some(next) = or_fail(connect_key(id, &cfg, &svc).await, "could not switch the relay connections", &failed) else { return };
                    links.extend(next);
                }
                if moved {
                    // `live` stays as it was: a move changes routes, not
                    // relays. Relays saved during the pause above are not
                    // live yet, even if a key was just connected with them:
                    // the restart they scheduled must still find them new,
                    // check them and go back if they do not connect
                    // (deadhop/server#23).
                    svc.restarted();
                    last_connected = tokio::time::Instant::now();
                    tracing::info!(connected = links.len(), "relay connections moved");
                }
            }
            _ = svc.keys_changed() => {
                // Connect the keys added (or restored), and close the ones
                // archived. The other keys stay connected.
                let Some(next) = or_fail(sync_keys(&svc, &cfg, &mut ids, &mut links).await, "could not connect the keys", &failed) else { return };
                if next {
                    live = relay_setup(&svc);
                }
            }
            _ = watch.tick() => {
                if links.is_empty() {
                    continue;
                }
                let on_environment = {
                    let s = svc.settings();
                    s.relays == cfg.relays && s.relay_keys.is_empty()
                };
                let action = watch_action(all_connected(&links).await, last_connected.elapsed(), on_environment);
                match action {
                    Watch::Fine => last_connected = tokio::time::Instant::now(),
                    Watch::Wait => {}
                    Watch::Retry => {
                        // Nothing better to go back to; the relay pool keeps retrying.
                        last_connected = tokio::time::Instant::now();
                        tracing::warn!("a key has had no relay connected for a while; still retrying them");
                    }
                    Watch::FallBack => last_connected = tokio::time::Instant::now(),
                }
                if action != Watch::FallBack {
                    continue;
                }
                tracing::warn!("a key has had no relay connected for a while; going back to the environment's relays");
                close_all(&mut links).await;
                let Some(next) = or_fail(fall_back(&ids, &cfg, &svc, DEAD_RELAYS).await, "could not go back to the environment's relays", &failed) else { return };
                links = next;
                live = relay_setup(&svc);
                svc.restarted();
            }
        }
    }
}

/// A started service.
pub struct App {
    /// The service logic (shared with the transport).
    pub svc: Arc<Service>,
    /// Hex public key clients address requests to (the public invoices key).
    pub pubkey: String,
    /// Hex public key operators manage the service through.
    pub admin_pubkey: String,
    stop: CancellationToken,
    /// Cancelled when the request loop fails and cannot be brought back.
    failed: CancellationToken,
    supervisor: JoinHandle<()>,
    monitor: JoinHandle<()>,
    relay_health: JoinHandle<()>,
    proxy_probe: JoinHandle<()>,
    /// Cancels the current request loop (tests use it to simulate a crash).
    #[cfg_attr(not(test), allow(dead_code))]
    current: Arc<std::sync::Mutex<CancellationToken>>,
}

/// Serve MCP requests until cancelled or until the transport ends. Returns
/// why serving ended, or why it could not start.
async fn serve<T>(server: PayServer, transport: T, cancel: CancellationToken) -> std::result::Result<String, String>
where
    T: Transport<RoleServer> + 'static,
{
    let running = server
        .serve_with_ct(transport, cancel)
        .await
        .map_err(|e| e.to_string())?;
    Ok(format!("{:?}", running.waiting().await))
}

impl App {
    /// Bring everything up. Fails fast on any misconfiguration.
    pub async fn start(cfg: Config) -> Result<App> {
        open_dir(&cfg.data_dir)?;
        rename_old_files(&cfg.data_dir)?;
        let db = Db::open(&cfg.data_dir.join(DB_FILE))?;
        let ids = open_identities(&cfg.data_dir, &crate::keys::Registry::new(db.key_rows()?))?;
        let pubkeys: Vec<(Arc<KeyDef>, String)> = ids.iter().map(|i| (i.def.clone(), i.pubkey())).collect();
        let pubkey_of = |key: &str| {
            pubkeys
                .iter()
                .find(|(d, _)| d.id == key)
                .map(|(_, p)| p.clone())
                .unwrap_or_default()
        };
        let pubkey = pubkey_of(crate::keys::INVOICES);
        let admin_pubkey = pubkey_of(crate::keys::ADMIN);
        let wallet = Wallet::new(&cfg.xpub, cfg.network)?;

        // Refuse to run against a backend on another chain: it would report
        // no (or wrong) payments for our addresses. The same check is then
        // repeated on every reconnection.
        let expected = genesis_block(cfg.network).block_hash().to_string();
        let chain = Electrum::new(cfg.electrum.clone(), ELECTRUM_TIMEOUT).with_security(cfg.electrum_security.clone());
        if chain.genesis_hash().await? != expected {
            return Err(Error::Config(
                "the Electrum server is on a different network than DEADHOP_NETWORK".into(),
            ));
        }
        let chain = Arc::new(chain.expect_genesis(expected));

        db.bind_account(&wallet.account_id())?;
        let svc = Service::new(cfg.clone(), db, wallet, chain, system_clock(), pubkey.clone());
        let svc = Arc::new(svc?);
        #[cfg(feature = "e2e-answers")]
        tracing::warn!(
            "TEST BUILD: e2e-answers is compiled in; every puzzle's answer is written to the data directory"
        );
        let shield_key = crate::challenge::ShieldKey::load_or_create(&cfg.data_dir.join(crate::challenge::KEY_FILE));
        svc.set_shield_key(shield_key?);
        ids.iter().for_each(|i| svc.set_key_pubkey(&i.def.id, &i.pubkey()));
        let warnings = svc.settings().warnings(
            cfg.network,
            &cfg.electrum,
            &cfg.electrum_security,
            cfg.platform.as_ref(),
        );
        warnings.iter().for_each(|w| tracing::warn!("{w}"));

        // Look at the proxies before connecting anything, so that no relay is
        // ever reached the wrong way round.
        svc.refresh_pool().await;
        let saved = relay_setup(&svc) != (cfg.relays.clone(), std::collections::BTreeMap::new());
        let mut links = connect(&ids, &cfg, &svc).await?;
        // Saved relays that cannot connect would leave the service unreachable,
        // and a restart would not help: fall back to the environment's.
        if saved && a_link_is_dead(&links).await {
            tracing::warn!("no saved relay connected; using the relays from the environment");
            close_all(&mut links).await;
            links = fall_back(&ids, &cfg, &svc, DEAD_AT_START).await?;
        }
        let relays = svc.settings().relays.len();
        let via_proxy = links.iter().any(|l| l.routes.iter().any(|(_, p)| !p.is_empty()));
        let stop = CancellationToken::new();
        let failed = CancellationToken::new();
        let current = Arc::new(std::sync::Mutex::new(
            links.first().map_or_else(CancellationToken::new, |l| l.cancel.clone()),
        ));
        let paused = svc.is_paused();
        let live = relay_setup(&svc);
        let supervisor = tokio::spawn(supervise(
            svc.clone(),
            ids,
            cfg.clone(),
            (links, live),
            stop.clone(),
            failed.clone(),
            current.clone(),
        ));

        for (key, hex) in &pubkeys {
            fs::write(cfg.data_dir.join(&key.pubkey_file), hex)?;
        }
        let monitor = tokio::spawn(monitor(svc.clone(), None));
        let relay_health = tokio::spawn(relay_health_loop(svc.clone()));
        let proxy_probe = tokio::spawn(crate::nethost::probe_loop(svc.clone(), stop.clone()));
        tracing::info!(%pubkey, network = %cfg.network, relays, via_proxy, paused, "deadhop is serving");
        tracing::info!(address = %svc.first_address()?, "first receive address (index 0): check that your wallet lists it");
        Ok(App {
            svc,
            pubkey,
            admin_pubkey,
            stop,
            failed,
            supervisor,
            monitor,
            relay_health,
            proxy_probe,
            current,
        })
    }

    /// Wait for `shutdown`. If the request loop fails first, that is an
    /// error: the process should exit so that its supervisor restarts it,
    /// rather than stay up while answering nobody.
    pub async fn until(&self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::select! {
            _ = shutdown => Ok(()),
            _ = self.failed.cancelled() => Err(Error::Transport("the request loop stopped unexpectedly".into())),
        }
    }

    /// Stop serving.
    pub async fn stop(self) {
        self.monitor.abort();
        self.relay_health.abort();
        self.stop.cancel();
        let _ = self.supervisor.await;
        let _ = self.proxy_probe.await;
    }
}

/// Run until `shutdown` resolves or the request loop fails.
pub async fn run(cfg: Config, shutdown: impl Future<Output = ()>) -> Result<()> {
    let app = App::start(cfg).await?;
    let outcome = app.until(shutdown).await;
    app.stop().await;
    outcome
}

/// Default log filter. The transport library logs every undecryptable event
/// at error level and the MCP library logs every refused request at warning
/// level. Either would let anyone fill the log by sending junk or requests
/// that are bound to be refused, so both are silent unless asked for with
/// `DEADHOP_LOG`.
pub const DEFAULT_LOG_FILTER: &str = "warn,deadhop=info,contextvm_sdk=off,rmcp=off";

/// The log filter: `DEADHOP_LOG`, or the default when it is unset or blank
/// (container platforms often pass optional variables through empty).
pub fn log_filter(value: Option<String>) -> String {
    match value {
        Some(v) if !v.trim().is_empty() => v,
        _ => DEFAULT_LOG_FILTER.into(),
    }
}

/// Usage text for unknown commands.
pub const USAGE: &str = "usage:
  deadhop                          run the service (configured by DEADHOP_* variables; never set up: wait for them)
  deadhop fingerprint HOST:PORT    print the SHA-256 fingerprint of an Electrum server's TLS certificate
  deadhop pubkey [KEY]             print a public key of the service (hex): invoices (the default), admin, or an added
                                   invoice key's id; the built-in keys are created in DEADHOP_DATA_DIR if needed
  deadhop wallet serve             offline wallet service: generate a wallet on first start, publish its xpub to DEADHOP_XPUB_FILE
  deadhop wallet export            print the wallet's recovery phrase and how to restore it";

/// Read and print the certificate fingerprint of an Electrum server, with the
/// settings that pin it. Trust on first use: compare it with the server.
pub async fn fingerprint(addr: &str, out: &mut dyn Write) -> ExitCode {
    let addr = addr
        .strip_prefix("tls://")
        .or_else(|| addr.strip_prefix("ssl://"))
        .unwrap_or(addr);
    match crate::electrum::fetch_fingerprint(addr, ELECTRUM_TIMEOUT).await {
        Ok(fp) => {
            let text = format!(
                "TLS certificate of {addr}, SHA-256:\n  {fp}\n\nTo pin it:\n  DEADHOP_ELECTRUM=tls://{addr}\n  DEADHOP_ELECTRUM_CERT_SHA256={fp}\n\n\
                 Check it against the certificate on the server first, for example:\n  \
                 openssl x509 -in <fulcrum cert.pem> -noout -fingerprint -sha256\n"
            );
            let _ = out.write_all(text.as_bytes());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("deadhop: cannot read a TLS certificate from {addr}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// What the binary runs: the service, or a helper command.
pub async fn command(
    args: &[String],
    lookup: impl Fn(&str) -> Option<String>,
    shutdown: impl Future<Output = ()>,
) -> ExitCode {
    match args {
        [] => cli(lookup, shutdown).await,
        [cmd, addr] if cmd == "fingerprint" => fingerprint(addr, &mut std::io::stdout()).await,
        [cmd] if cmd == "pubkey" => pubkey(&data_dir(lookup("DEADHOP_DATA_DIR")), INVOICES, &mut stdout()),
        [cmd, key] if cmd == "pubkey" => pubkey(&data_dir(lookup("DEADHOP_DATA_DIR")), key, &mut stdout()),
        [a, b] if a == "wallet" && b == "serve" => keyholder::serve(&lookup, Box::pin(shutdown), &mut stdout()).await,
        [a, b] if a == "wallet" && b == "export" => keyholder::export_command(&lookup, unix_now(), &mut stdout()),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Entry point shared by the binary and the tests.
pub async fn cli(lookup: impl Fn(&str) -> Option<String>, shutdown: impl Future<Output = ()>) -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(log_filter(lookup("DEADHOP_LOG"))))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .try_init();
    let data = data_dir(lookup("DEADHOP_DATA_DIR").filter(|v| !v.trim().is_empty()));
    let public = crate::setup::public_dir(&lookup);
    if let Some(status) = crate::setup::status(&lookup, has_database(&data)) {
        crate::setup::wait(status, public.as_deref(), shutdown, crate::setup::REMIND_EVERY).await;
        return ExitCode::SUCCESS;
    }
    crate::setup::clear(public.as_deref());
    let outcome = match Config::from_lookup(lookup) {
        Ok(cfg) => run(cfg, shutdown).await,
        Err(e) => Err(e),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("deadhop: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{base, load};
    use crate::electrum::testutil::FakeElectrum;
    use crate::pow::leading_zero_bits;
    use crate::service::tests::rig;
    use contextvm_sdk::transport::client::{NostrClientTransport, NostrClientTransportConfig};
    use nostr_relay_builder::MockRelay;
    use nostr_sdk::prelude::{BoxedFuture, NostrSigner, PublicKey, SignerBackend, SignerError, Tag, UnsignedEvent};
    use nostr_sdk::{Keys, ToBech32};

    /// Point the default route at proxy "x" (none: straight) and set (or
    /// clear) what every key's plan decided for it.
    fn set_applied(svc: &Service, a: Option<crate::proxypool::Applied>) {
        let mut st = svc.settings().clone();
        st.proxies.list = a
            .iter()
            .map(|_| crate::settings::ProxyEntry {
                id: "x".into(),
                name: String::new(),
                url: "socks5://127.0.0.1:9".into(),
                i2p: false,
            })
            .collect();
        st.proxies.default = match &a {
            Some(_) => crate::settings::Destination::Proxy("x".into()),
            None => crate::settings::Destination::Direct,
        };
        svc.apply_settings(st);
        // Stored too, so a revert of the relays keeps it.
        let stored = a.as_ref().map(|_| {
            json!({ "proxies": { "list": [{ "id": "x", "url": "socks5://127.0.0.1:9" }], "default": { "proxy": "x" } } })
                .to_string()
        });
        svc.db
            .meta_set(crate::service::META_SETTINGS, stored.as_deref())
            .unwrap();
        svc.pool.lock().unwrap().applied = match a {
            Some(a) => crate::keys::builtin()
                .iter()
                .map(|k| (k.id.to_string(), a.clone()))
                .collect(),
            None => HashMap::new(),
        };
    }
    use rmcp::model::{CallToolRequestParams, CallToolResult};
    use rmcp::service::{RoleClient, RunningService, ServiceError};
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Client signer that mines NIP-13 work into every event it signs, the
    /// same way the dashboard does in the browser.
    #[derive(Debug, Clone)]
    struct MiningSigner {
        keys: Keys,
        bits: u8,
    }

    impl NostrSigner for MiningSigner {
        fn backend(&self) -> SignerBackend<'_> {
            SignerBackend::Keys
        }
        fn get_public_key(&self) -> BoxedFuture<'_, std::result::Result<PublicKey, SignerError>> {
            Box::pin(async move { Ok(self.keys.public_key()) })
        }
        fn sign_event(
            &self,
            unsigned: UnsignedEvent,
        ) -> BoxedFuture<'_, std::result::Result<nostr_sdk::Event, SignerError>> {
            Box::pin(async move {
                let mut nonce = 0u64;
                loop {
                    let mut tags: Vec<Tag> = unsigned.tags.iter().cloned().collect();
                    tags.push(Tag::parse(["nonce".to_string(), nonce.to_string(), self.bits.to_string()]).unwrap());
                    let mut candidate = UnsignedEvent::new(
                        unsigned.pubkey,
                        unsigned.created_at,
                        unsigned.kind,
                        tags,
                        unsigned.content.clone(),
                    );
                    if leading_zero_bits(&candidate.id().to_bytes()) >= u32::from(self.bits) {
                        return candidate.sign_with_keys(&self.keys).map_err(SignerError::backend);
                    }
                    nonce += 1;
                }
            })
        }
        fn nip04_encrypt<'a>(
            &'a self,
            pk: &'a PublicKey,
            content: &'a str,
        ) -> BoxedFuture<'a, std::result::Result<String, SignerError>> {
            self.keys.nip04_encrypt(pk, content)
        }
        fn nip04_decrypt<'a>(
            &'a self,
            pk: &'a PublicKey,
            content: &'a str,
        ) -> BoxedFuture<'a, std::result::Result<String, SignerError>> {
            self.keys.nip04_decrypt(pk, content)
        }
        fn nip44_encrypt<'a>(
            &'a self,
            pk: &'a PublicKey,
            content: &'a str,
        ) -> BoxedFuture<'a, std::result::Result<String, SignerError>> {
            self.keys.nip44_encrypt(pk, content)
        }
        fn nip44_decrypt<'a>(
            &'a self,
            pk: &'a PublicKey,
            content: &'a str,
        ) -> BoxedFuture<'a, std::result::Result<String, SignerError>> {
            self.keys.nip44_decrypt(pk, content)
        }
    }

    struct Stack {
        _relay: MockRelay,
        relay_url: String,
        fake: FakeElectrum,
        dir: tempfile::TempDir,
        admin: Keys,
        env: HashMap<&'static str, String>,
    }

    async fn stack() -> Stack {
        let relay = MockRelay::run().await.unwrap();
        let relay_url = relay.url().await.to_string();
        let fake = FakeElectrum::start().await;
        let dir = tempfile::tempdir().unwrap();
        let admin = Keys::generate();
        let mut env = base();
        env.insert("DEADHOP_RELAYS", relay_url.clone());
        env.insert("DEADHOP_ELECTRUM", fake.addr.clone());
        env.insert(
            "DEADHOP_DATA_DIR",
            dir.path().join("data").to_string_lossy().into_owned(),
        );
        env.insert("DEADHOP_ADMINS", admin.public_key().to_hex());
        env.insert("DEADHOP_PUBLIC_INVOICING", "true".into());
        env.insert("DEADHOP_POW_BITS", "8".into());
        env.insert("DEADHOP_POLL_SECS", "1".into());
        Stack {
            _relay: relay,
            relay_url,
            fake,
            dir,
            admin,
            env,
        }
    }

    type Client = RunningService<RoleClient, ()>;
    const SCHEMA_VIOLATION: i32 = 1;

    fn script_of(address: &str) -> bitcoin::ScriptBuf {
        use std::str::FromStr;
        bitcoin::Address::from_str(address)
            .unwrap()
            .assume_checked()
            .script_pubkey()
    }

    /// Relays keep no ephemeral gift wraps: an `initialize` sent before the
    /// service has subscribed is lost, and it has no timeout of its own. Try
    /// again, a few times, instead of hanging the run.
    async fn connect<S: nostr_sdk::prelude::IntoNostrSigner + Clone>(s: &Stack, server: &str, signer: S) -> Client {
        let (mut client, mut tries) = (None, 0);
        while client.is_none() {
            tries += 1;
            let transport = NostrClientTransport::new(
                signer.clone(),
                NostrClientTransportConfig::default()
                    .with_relay_urls(vec![s.relay_url.clone()])
                    .with_server_pubkey(server)
                    .with_encryption_mode(EncryptionMode::Required)
                    .with_gift_wrap_mode(GiftWrapMode::Ephemeral),
            )
            .await
            .unwrap();
            client = tokio::time::timeout(Duration::from_secs(10), ().serve(transport))
                .await
                .ok();
            assert!(
                client.is_some() || tries < 5,
                "no answer to initialize after {tries} tries"
            );
        }
        client.unwrap().unwrap()
    }

    async fn call(c: &Client, tool: &'static str, args: Value) -> std::result::Result<Value, (i32, String)> {
        let params = CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone());
        // A request sent while the service is between relay links is never answered
        // (relays keep no ephemeral gift wraps). Reads are sent again; anything else
        // fails the test with the tool's name instead of hanging the run
        // (deadhop/server#10).
        let tries = if tool.starts_with("get_") { 6 } else { 1 };
        let (mut reply, mut sent) = (None, 0);
        while reply.is_none() && sent < tries {
            sent += 1;
            reply = tokio::time::timeout(Duration::from_secs(60 / tries), c.call_tool(params.clone()))
                .await
                .ok();
        }
        assert!(reply.is_some(), "no reply to {tool} within 60 s");
        match reply.unwrap() {
            Ok(CallToolResult {
                structured_content: Some(v),
                is_error: Some(false),
                ..
            }) => Ok(v),
            // The MCP layer reports schema violations as a tool-level error result.
            Ok(other) => Err((SCHEMA_VIOLATION, format!("{:?}", other.content))),
            Err(e) => {
                let ServiceError::McpError(e) = e else { panic!("transport failure") };
                Err((
                    e.code.0,
                    e.data
                        .map(|d| d["code"].as_str().unwrap().to_string())
                        .unwrap_or_default(),
                ))
            }
        }
    }

    #[tokio::test]
    async fn mining_signer_behaves_like_a_normal_signer() {
        let keys = Keys::generate();
        let peer = Keys::generate();
        let signer = MiningSigner {
            keys: keys.clone(),
            bits: 6,
        };
        assert!(matches!(signer.backend(), SignerBackend::Keys));
        assert_eq!(signer.get_public_key().await.unwrap(), keys.public_key());
        let unsigned = UnsignedEvent::new(
            keys.public_key(),
            nostr_sdk::Timestamp::now(),
            nostr_sdk::Kind::Custom(25910),
            [],
            "{}",
        );
        let event = signer.sign_event(unsigned).await.unwrap();
        event.verify().unwrap();
        assert!(leading_zero_bits(&event.id.to_bytes()) >= 6);
        let c44 = signer.nip44_encrypt(&peer.public_key(), "hi").await.unwrap();
        assert_eq!(peer.nip44_decrypt(&keys.public_key(), &c44).await.unwrap(), "hi");
        let c44 = peer.nip44_encrypt(&keys.public_key(), "yo").await.unwrap();
        assert_eq!(signer.nip44_decrypt(&peer.public_key(), &c44).await.unwrap(), "yo");
        // Legacy NIP-04 encryption is not compiled in; only NIP-44 is used.
        assert!(signer.nip04_encrypt(&peer.public_key(), "old").await.is_err());
        assert!(signer.nip04_decrypt(&peer.public_key(), "old").await.is_err());
    }

    #[test]
    fn files_named_after_the_old_project_are_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        // Nothing to move, and no backups directory: fine.
        rename_old_files(d).unwrap();
        for f in ["cvmpay.sqlite", "cvmpay.sqlite-wal"] {
            fs::write(d.join(f), f).unwrap();
        }
        fs::create_dir(d.join(BACKUP_DIR)).unwrap();
        for f in ["cvmpay-000000000001-000.sqlite", "cvmpay-notes.txt", "other.sqlite"] {
            fs::write(d.join(BACKUP_DIR).join(f), f).unwrap();
        }
        rename_old_files(d).unwrap();
        assert_eq!(fs::read_to_string(d.join(DB_FILE)).unwrap(), "cvmpay.sqlite");
        assert_eq!(
            fs::read_to_string(d.join("deadhop.sqlite-wal")).unwrap(),
            "cvmpay.sqlite-wal"
        );
        assert!(!d.join("cvmpay.sqlite").exists() && !d.join("deadhop.sqlite-shm").exists());
        let mut left: Vec<_> = fs::read_dir(d.join(BACKUP_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            ["cvmpay-notes.txt", "deadhop-000000000001-000.sqlite", "other.sqlite"]
        );

        // A database under the new name is never replaced by an old one.
        fs::write(d.join("cvmpay.sqlite"), "stale").unwrap();
        rename_old_files(d).unwrap();
        assert_eq!(fs::read_to_string(d.join(DB_FILE)).unwrap(), "cvmpay.sqlite");
        assert!(d.join("cvmpay.sqlite").exists());

        // A rename that fails is an error, not a silent fresh start.
        let locked = tempfile::tempdir().unwrap();
        fs::write(locked.path().join("cvmpay.sqlite"), "").unwrap();
        fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o500)).unwrap();
        assert!(rename_old_files(locked.path()).is_err());
        fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ro = tempfile::tempdir().unwrap();
        fs::create_dir(ro.path().join(BACKUP_DIR)).unwrap();
        fs::write(ro.path().join(BACKUP_DIR).join("cvmpay-1.sqlite"), "").unwrap();
        fs::set_permissions(ro.path().join(BACKUP_DIR), fs::Permissions::from_mode(0o500)).unwrap();
        assert!(rename_old_files(ro.path()).is_err());
        fs::set_permissions(ro.path().join(BACKUP_DIR), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn keys_are_created_private_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let created = load_or_create_keys(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::read_to_string(&path).unwrap().starts_with("nsec1"));
        assert_eq!(load_or_create_keys(&path).unwrap().public_key(), created.public_key());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let e = load_or_create_keys(&path).unwrap_err().to_string();
        assert!(e.contains("accessible by other users"), "{e}");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "not a key").unwrap();
        let e = load_or_create_keys(&path).unwrap_err().to_string();
        assert!(e.contains("does not contain a nostr secret key"), "{e}");

        assert!(load_or_create_keys(&dir.path().join("missing/dir/key")).is_err());
        // A path that runs through a regular file cannot even be looked at.
        assert!(load_or_create_keys(&path.join("key")).is_err());
    }

    #[tokio::test]
    async fn monitor_keeps_polling_through_failures() {
        let r = rig(|_| {}).await;
        r.fake.set(|s| s.error_on.insert("blockchain.headers.subscribe".into()));
        let inv = r.create(5_000);
        let task = tokio::spawn(monitor(r.svc.clone(), Some(Duration::from_millis(10))));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!r.svc.stats(&r.admin()).unwrap().chain_ok);
        r.fake.set(|s| s.error_on.clear());
        let script = script_of(&inv.address);
        r.fake.pay(&script, 5_000, 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        task.abort();
        assert!(r.svc.stats(&r.admin()).unwrap().chain_ok);
        assert_eq!(r.svc.stats(&r.admin()).unwrap().detected, 1);
    }

    /// A relay that accepts TCP connections and then never answers: what a
    /// relay hanging behind a proxy looks like.
    async fn black_hole_relay() -> (String, JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(listener.accept().await.unwrap().0);
            }
        });
        (url, task)
    }

    async fn timed_info(c: &Client) -> Duration {
        let started = std::time::Instant::now();
        call(c, "get_info", json!({})).await.unwrap();
        started.elapsed()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_hanging_relay_never_delays_replies_on_a_working_one() {
        let mut s = stack().await;
        let (hole, _hole_task) = black_hole_relay().await;
        s.env.insert("DEADHOP_RELAYS", format!("{},{hole}", s.relay_url));
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        for round in 0..3 {
            let took = timed_info(&admin).await;
            assert!(took < Duration::from_secs(2), "reply {round} took {took:?}");
        }
        // Right after a restart, too.
        call(&admin, "control_service", json!({ "action": "restart" }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        for round in 0..3 {
            let took = timed_info(&admin).await;
            assert!(
                took < Duration::from_secs(2),
                "reply {round} after the restart took {took:?}"
            );
        }
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_invoice_key_is_added_served_and_archived_while_running() {
        let mut s = stack().await;
        let public = s.dir.path().join("public");
        fs::create_dir(&public).unwrap();
        s.env
            .insert("DEADHOP_PUBLIC_DIR", public.to_string_lossy().into_owned());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let data = s.dir.path().join("data");
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let added = call(
            &admin,
            "add_invoice_key",
            json!({"id": "shop", "label": "Shop", "name": "Corner Shop"}),
        )
        .await
        .unwrap();
        assert_eq!(added["keys"][1]["id"], "shop");
        // The supervisor connects it; the other keys stay up.
        let pubkey_file = data.join("keys/shop.pubkey");
        // (The file exists a moment before its content is written.)
        eventually("the shop key", Duration::from_secs(10), || {
            fs::read_to_string(&pubkey_file).is_ok_and(|t| !t.is_empty())
        })
        .await;
        let shop = fs::read_to_string(&pubkey_file).unwrap();
        let h = health_until(&admin, |h| h["keys"].as_array().unwrap().len() == 3).await;
        assert_eq!(h["keys"][1]["pubkey"], shop);
        let file = public.join(RELAYS_FILE);
        eventually("relays.json names the shop", Duration::from_secs(5), || {
            fs::read_to_string(&file).is_ok_and(|t| t.contains("\"shop\""))
        })
        .await;
        // The command line prints it too, and never makes one up.
        let mut out = Vec::new();
        assert_eq!(pubkey(&data, "shop", &mut out), ExitCode::SUCCESS);
        assert_eq!(String::from_utf8(out).unwrap().trim(), shop);
        assert_eq!(pubkey(&data, "nope", &mut Vec::new()), ExitCode::from(2));
        assert_eq!(pubkey(&data, "Bad_Id", &mut Vec::new()), ExitCode::from(2));
        assert!(!data.join("keys/nope.nsec").exists());

        // A customer of the shop pays through its own npub.
        let customer = connect(
            &s,
            &shop,
            MiningSigner {
                keys: Keys::generate(),
                bits: 8,
            },
        )
        .await;
        assert_eq!(
            call(&customer, "get_info", json!({})).await.unwrap()["name"],
            "Corner Shop"
        );
        let inv = call(&customer, "create_invoice", json!({"amount_sat": 5_000}))
            .await
            .unwrap();
        let listed = call(&admin, "list_invoices", json!({"key": "shop", "with_key": true}))
            .await
            .unwrap();
        assert_eq!(listed["invoices"][0]["id"], inv["id"]);
        assert_eq!(listed["invoices"][0]["key"], "shop");
        let ledger = call(&admin, "list_invoice_keys", json!({})).await.unwrap();
        assert_eq!(ledger["keys"][1]["totals"]["pending"], 1);

        // Archived: it disconnects, the rest stays up, and its invoice stays.
        let renamed = call(&admin, "update_invoice_key", json!({"id": "shop", "label": "The shop"}))
            .await
            .unwrap();
        assert_eq!(renamed["keys"][1]["label"], "The shop");
        call(&admin, "archive_invoice_key", json!({"id": "shop"}))
            .await
            .unwrap();
        let h = health_until(&admin, |h| h["keys"].as_array().unwrap().len() == 2).await;
        assert_eq!(h["keys"][0]["id"], "invoices");
        let listed = call(&admin, "list_invoices", json!({"key": "shop"})).await.unwrap();
        assert_eq!(listed["invoices"].as_array().unwrap().len(), 1);
        drop(customer);
        app.stop().await;

        // After a restart the archived key stays out, and a restored one comes back.
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let h = health_until(&admin, |h| h["keys"].as_array().unwrap().len() == 2).await;
        assert!(h["keys"].as_array().unwrap().iter().all(|k| k["id"] != "shop"));
        call(&admin, "restore_invoice_key", json!({"id": "shop"}))
            .await
            .unwrap();
        let h = health_until(&admin, |h| h["keys"].as_array().unwrap().len() == 3).await;
        assert_eq!(h["keys"][1]["pubkey"], shop);
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_dashboard_is_told_which_relays_each_key_listens_on() {
        let mut s = stack().await;
        let public = s.dir.path().join("public");
        fs::create_dir(&public).unwrap();
        s.env
            .insert("DEADHOP_PUBLIC_DIR", public.to_string_lossy().into_owned());
        // A plain ws:// relay and an overlay address never reach the page.
        s.env.insert(
            "DEADHOP_RELAYS",
            format!("{},wss://relay.invalid,wss://hidden.onion", s.relay_url),
        );
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let file = public.join(RELAYS_FILE);
        eventually("relays.json", Duration::from_secs(5), || file.exists()).await;
        let written: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(
            written,
            json!({ "admin": ["wss://relay.invalid"], "invoices": ["wss://relay.invalid"] })
        );

        // No directory: nothing to do. A directory that cannot be written: only a warning.
        publish_relays(None, &app.svc);
        publish_relays(Some(&public.join("missing")), &app.svc);
        assert!(!public.join("missing").exists());
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn full_stack_over_nostr() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let data = s.dir.path().join("data");
        assert_eq!(fs::read_to_string(data.join(PUBKEY_FILE)).unwrap(), app.pubkey);
        assert_eq!(fs::metadata(&data).unwrap().permissions().mode() & 0o777, 0o700);

        // --- operator ---
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let tools = admin.list_all_tools().await.unwrap();
        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "add_invoice_key",
                "add_operator",
                "archive_invoice_key",
                "backup_database",
                "check_proxy",
                "check_relays",
                "control_service",
                "create_invoice",
                "get_address_gap",
                "get_address_recycling",
                "get_address_story",
                "get_audit_log",
                "get_health",
                "get_info",
                "get_invoice",
                "get_metrics",
                "get_network",
                "get_payment_series",
                "get_privacy_audit",
                "get_relay_history",
                "get_settings",
                "get_shield",
                "get_stats",
                "list_backups",
                "list_invoice_keys",
                "list_invoices",
                "remove_operator",
                "reset_settings",
                "resolve_i2p_name",
                "restore_invoice_key",
                "update_address_pool",
                "update_address_recycling",
                "update_invoice_key",
                "update_network",
                "update_settings",
                "update_shield",
                "wipe_database"
            ]
        );
        for t in &tools {
            assert!(t.output_schema.is_some(), "{} publishes an output schema", t.name);
        }
        let create = tools.iter().find(|t| t.name == "create_invoice").unwrap();
        assert_eq!(create.input_schema["additionalProperties"], json!(false));

        let info = call(&admin, "get_info", json!({})).await.unwrap();
        assert_eq!(
            (
                info["is_admin"].clone(),
                info["network"].clone(),
                info["pow_bits"].clone()
            ),
            (json!(true), json!("regtest"), json!(8))
        );

        // The spam shield's tools, over the wire.
        let shield = call(&admin, "get_shield", json!({})).await.unwrap();
        assert_eq!(
            (shield["status"]["state"].clone(), shield["pool"]["size"].clone()),
            (json!("calm"), json!(0))
        );
        let held = call(&admin, "update_shield", json!({"hold": {"up": true, "for_secs": 60}}))
            .await
            .unwrap();
        assert_eq!(held["status"]["state"], "challenging");
        call(&admin, "update_shield", json!({"release_hold": true}))
            .await
            .unwrap();
        let refused = call(&admin, "update_address_pool", json!({"enabled": true})).await;
        assert!(refused.is_err(), "the pool needs the acknowledgement");
        let gap = call(&admin, "get_address_gap", json!({})).await.unwrap();
        assert_eq!(
            gap,
            json!({"addresses_created": 0, "paid_addresses": 0, "last_paid_index": null, "gap_limit_needed": 1})
        );
        let recycling = call(&admin, "get_address_recycling", json!({})).await.unwrap();
        assert_eq!(
            (
                recycling["settings"]["spam"].clone(),
                recycling["counts"]["handed_out"].clone()
            ),
            (json!(true), json!(0))
        );
        let off = call(&admin, "update_address_recycling", json!({"spam": false}))
            .await
            .unwrap();
        assert_eq!(off["settings"]["spam"], json!(false));
        call(&admin, "update_address_recycling", json!({"spam": true}))
            .await
            .unwrap();
        let story = call(&admin, "get_address_story", json!({"index": 0})).await.unwrap();
        assert_eq!(story, json!({"invoices": [], "queued": null}));

        let inv = call(
            &admin,
            "create_invoice",
            json!({"amount_sat": 25_000, "memo": "table 4"}),
        )
        .await
        .unwrap();
        assert_eq!(inv["status"], "pending");
        let id = inv["id"].as_str().unwrap().to_string();
        let address = inv["address"].as_str().unwrap().to_string();

        // The customer pays; the monitor notices on its own.
        s.fake.pay(&script_of(&address), 25_000, 0);
        // The body runs at least once and the loop ends on its condition, so
        // every line runs however soon the monitor notices: the coverage gate
        // does not depend on timing (no branch is taken only on a slow run).
        let mut status = String::new();
        let mut tries = 0;
        while status != "detected" && tries < 50 {
            tries += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
            status = call(&admin, "get_invoice", json!({"id": id})).await.unwrap()["status"]
                .as_str()
                .unwrap()
                .to_string();
        }
        assert_eq!(status, "detected");

        let list = call(&admin, "list_invoices", json!({"status": "detected"}))
            .await
            .unwrap();
        assert_eq!(list["invoices"][0]["id"], id);
        assert_eq!(list["invoices"][0]["creator"], s.admin.public_key().to_hex());
        let stats = call(&admin, "get_stats", json!({})).await.unwrap();
        assert_eq!(
            (stats["detected"].clone(), stats["chain_ok"].clone()),
            (json!(1), json!(true))
        );

        // Strict typing: unknown fields, wrong types and bad values are refused.
        let (code, why) = call(&admin, "create_invoice", json!({"amount_sat": 25_000, "admin": true}))
            .await
            .unwrap_err();
        assert!(code == SCHEMA_VIOLATION && why.contains("unknown field"), "{why}");
        let (code, why) = call(&admin, "create_invoice", json!({"amount_sat": "lots"}))
            .await
            .unwrap_err();
        assert!(code == SCHEMA_VIOLATION && why.contains("invalid type"), "{why}");
        let (code, why) = call(&admin, "list_invoices", json!({"status": "stolen"}))
            .await
            .unwrap_err();
        assert!(code == SCHEMA_VIOLATION && why.contains("unknown variant"), "{why}");
        assert_eq!(
            call(&admin, "create_invoice", json!({"amount_sat": 1}))
                .await
                .unwrap_err(),
            (-32602, "invalid_params".into())
        );
        assert_eq!(
            call(&admin, "get_invoice", json!({"id": "x"})).await.unwrap_err(),
            (-32602, "invalid_params".into())
        );
        assert_eq!(
            call(&admin, "get_invoice", json!({"id": "0".repeat(32)}))
                .await
                .unwrap_err(),
            (-32002, "not_found".into())
        );

        // --- the two keys keep to their own tools ---
        // The public key serves invoicing and nothing else, even to an operator.
        let on_public = connect(&s, &app.pubkey, s.admin.clone()).await;
        let public_tools = on_public.list_all_tools().await.unwrap();
        let mut public_names: Vec<&str> = public_tools.iter().map(|t| t.name.as_ref()).collect();
        public_names.sort();
        assert_eq!(public_names, ["create_invoice", "get_info", "get_invoice"]);
        assert!(call(&on_public, "get_stats", json!({})).await.is_err());
        assert!(call(&on_public, "update_settings", json!({ "patch": {} }))
            .await
            .is_err());
        assert_eq!(call(&on_public, "get_info", json!({})).await.unwrap()["is_admin"], true);
        // The administration key serves operators only, and says nothing else.
        let stranger = connect(&s, &app.admin_pubkey, Keys::generate()).await;
        assert!(stranger.list_all_tools().await.is_err());
        assert_eq!(
            call(&stranger, "get_info", json!({})).await.unwrap_err(),
            (-32001, "unauthorized".into())
        );
        assert_eq!(
            call(&stranger, "create_invoice", json!({"amount_sat": 5_000}))
                .await
                .unwrap_err(),
            (-32001, "unauthorized".into())
        );
        assert_ne!(app.admin_pubkey, app.pubkey);
        assert_eq!(fs::read_to_string(data.join("admin.pubkey")).unwrap(), app.admin_pubkey);
        for c in [on_public, stranger] {
            let _ = c.cancel().await;
        }

        // --- member of the public who mines proof of work ---
        let miner = connect(
            &s,
            &app.pubkey,
            MiningSigner {
                keys: Keys::generate(),
                bits: 8,
            },
        )
        .await;
        assert_eq!(call(&miner, "get_info", json!({})).await.unwrap()["is_admin"], false);
        let theirs = call(&miner, "create_invoice", json!({"amount_sat": 5_000}))
            .await
            .unwrap();
        assert_eq!(theirs["status"], "pending");
        assert_ne!(theirs["address"], address);
        // They can read an invoice by id but cannot use operator tools.
        assert_eq!(
            call(&miner, "get_invoice", json!({"id": id})).await.unwrap()["memo"],
            "table 4"
        );
        // Operator tools are not even served on the public key.
        assert!(call(&miner, "list_invoices", json!({})).await.is_err());
        assert!(call(&miner, "get_stats", json!({})).await.is_err());

        // --- member of the public without work ---
        let lazy = connect(&s, &app.pubkey, Keys::generate()).await;
        assert_eq!(
            call(&lazy, "create_invoice", json!({"amount_sat": 5_000}))
                .await
                .unwrap_err(),
            (-32003, "pow_rejected".into())
        );

        for c in [admin, miner, lazy] {
            let _ = c.cancel().await;
        }
        app.stop().await;

        // Restart: same identity, same data.
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        assert_eq!(fs::read_to_string(data.join(PUBKEY_FILE)).unwrap(), app.pubkey);
        let admin_caller = crate::service::Caller {
            pubkey: Some(s.admin.public_key().to_hex()),
            event: None,
        };
        assert_eq!(app.svc.stats(&admin_caller).unwrap().next_index, 2);
        app.stop().await;
    }

    /// An anonymous peer whose first message is not a request must not be
    /// able to break the service for everyone else.
    /// Wait until `f` holds for the operator's view of health.
    async fn health_until(c: &Client, f: impl Fn(&Value) -> bool) -> Value {
        let wait = async {
            let mut state: Option<Value> = None;
            while state.is_none() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                // Requests sent while the service is between relay links are never answered.
                let reply = tokio::time::timeout(Duration::from_secs(2), call(c, "get_health", json!({}))).await;
                state = reply.ok().and_then(|r| r.ok()).filter(|h| f(h));
            }
            state
        };
        tokio::time::timeout(Duration::from_secs(30), wait)
            .await
            .expect("health reached the expected state")
            .expect("a state")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn management_over_nostr() {
        let s = stack().await;
        let second = MockRelay::run().await.unwrap();
        let second_url = second.url().await.to_string();
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;

        // Live relay state comes from the relay pool.
        let h = health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        assert_eq!(h["relays"][0]["status"], "connected");
        assert_eq!(h["database"]["ok"], true);

        // Stop and start invoicing; the public is told why it is refused.
        let public = connect(
            &s,
            &app.pubkey,
            MiningSigner {
                keys: Keys::generate(),
                bits: 8,
            },
        )
        .await;
        call(&admin, "control_service", json!({ "action": "stop" }))
            .await
            .unwrap();
        let refused = call(&public, "create_invoice", json!({ "amount_sat": 5000 }))
            .await
            .unwrap_err();
        assert_eq!(refused, (-32006, "paused".to_string()));
        call(&admin, "control_service", json!({ "action": "start" }))
            .await
            .unwrap();
        call(&public, "create_invoice", json!({ "amount_sat": 5000 }))
            .await
            .unwrap();

        // Add a relay: the service reconnects and keeps answering on the old one.
        let v = call(
            &admin,
            "update_settings",
            json!({ "patch": { "relays": [s.relay_url, second_url] } }),
        )
        .await
        .unwrap();
        assert_eq!(v["restart_pending"], true);
        let h = health_until(&admin, |h| {
            h["service"]["restarts"] == 1 && h["relays"].as_array().unwrap().iter().all(|r| r["connected"] == true)
        })
        .await;
        assert_eq!(h["relays"].as_array().unwrap().len(), 2);

        // A list where nothing connects is reverted, so the service stays reachable.
        call(
            &admin,
            "update_settings",
            json!({ "patch": { "relays": ["ws://127.0.0.1:9"] } }),
        )
        .await
        .unwrap();
        let h = health_until(&admin, |h| h["service"]["restarts"] == 2).await;
        assert_eq!(h["relays"].as_array().unwrap().len(), 2, "{h}");
        let log = call(&admin, "get_audit_log", json!({ "limit": 1 })).await.unwrap();
        assert_eq!(log["entries"][0]["action"], "revert_connection");

        // An explicit restart, and a backup over the wire.
        call(&admin, "control_service", json!({ "action": "restart" }))
            .await
            .unwrap();
        health_until(&admin, |h| h["service"]["restarts"] == 3).await;
        // The proxy check and the privacy audit, over the wire.
        let c = call(&admin, "check_proxy", json!({})).await.unwrap();
        assert_eq!(c["status"], "direct");
        // No I2P router proxy is set, so a name lookup is refused (over the wire).
        let refused = call(&admin, "resolve_i2p_name", json!({ "name": "x.i2p" }))
            .await
            .unwrap_err();
        assert_eq!(refused, (-32602, "invalid_params".to_string()));
        // (No background check runs while this one does: it would turn this one away.)
        app.relay_health.abort();
        app.svc
            .relay_health_busy
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let checked = call(&admin, "check_relays", json!({})).await.unwrap();
        assert!(
            checked["relays"]
                .as_array()
                .unwrap()
                .iter()
                .all(|h| h["status"] == "ok"),
            "{checked}"
        );
        // Replies sent through the relay are kept for the history.
        let hist = call(&admin, "get_relay_history", json!({ "window": "15m" }))
            .await
            .unwrap();
        assert_eq!(
            hist["relays"][0]["relay"].as_str().unwrap().trim_end_matches('/'),
            s.relay_url.trim_end_matches('/')
        );
        assert!(hist["relays"][0]["sends"].as_u64().unwrap() >= 1, "{hist}");
        assert_eq!(hist["relays"][0]["send_failures"], 0, "{hist}");
        let n = call(&admin, "get_network", json!({})).await.unwrap();
        assert_eq!(n["chain"], "regtest");
        let n = call(&admin, "update_network", json!({ "patch": { "relay_names": {} } }))
            .await
            .unwrap();
        assert_eq!(n["keys"].as_array().unwrap().len(), 2);
        let a = call(&admin, "get_privacy_audit", json!({})).await.unwrap();
        assert!(a["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "relays_via_proxy"));
        let b = call(&admin, "backup_database", json!({})).await.unwrap();
        assert!(s
            .dir
            .path()
            .join("data/backups")
            .join(b["file"].as_str().unwrap())
            .exists());
        let list = call(&admin, "list_backups", json!({})).await.unwrap();
        assert_eq!(list["backups"][0], b);

        // An operator added by npub can manage too.
        let other = Keys::generate();
        let npub = other.public_key().to_bech32().unwrap();
        call(&admin, "add_operator", json!({ "pubkey": npub, "label": "till" }))
            .await
            .unwrap();
        let v = call(&admin, "reset_settings", json!({})).await.unwrap();
        assert_eq!(v["overridden"].as_array().unwrap().len(), 0);
        let as_other = connect(&s, &app.admin_pubkey, other).await;
        assert!(call(&as_other, "get_metrics", json!({})).await.is_ok());
        assert!(call(&as_other, "get_payment_series", json!({ "range": "week" }))
            .await
            .is_ok());
        assert!(call(&as_other, "get_settings", json!({})).await.is_ok());
        // The public key does not serve it; the administration key refuses the public.
        assert!(call(&public, "get_settings", json!({})).await.is_err());
        let stranger = connect(&s, &app.admin_pubkey, Keys::generate()).await;
        assert_eq!(
            call(&stranger, "get_settings", json!({})).await.unwrap_err(),
            (-32001, "unauthorized".to_string())
        );
        let v = call(&admin, "remove_operator", json!({ "pubkey": npub }))
            .await
            .unwrap();
        assert_eq!(v["operators"].as_array().unwrap().len(), 1);
        // A wipe without confirmation is refused before anything happens.
        assert_eq!(
            call(&admin, "wipe_database", json!({ "confirm": "no" }))
                .await
                .unwrap_err()
                .1,
            "invalid_params"
        );
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_traffic_goes_through_the_proxy() {
        let mut s = stack().await;
        let (port, _proxy) = crate::relay::tests::socks5_proxy(Some(("svc", "pw"))).await;
        s.env
            .insert("DEADHOP_PROXY", format!("socks5://svc:pw@127.0.0.1:{port}"));
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        // The operator connects directly; the service only through the proxy.
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let h = health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        assert_eq!(h["proxy"], format!("socks5://svc:***@127.0.0.1:{port}"));
        assert_eq!(h["proxy_pool"]["state"], "active");
        let v = call(&admin, "get_settings", json!({})).await.unwrap();
        let shown = v["settings"]["proxies"]["list"][0]["url"].as_str().unwrap();
        assert!(!shown.contains("pw@"), "{shown}");

        // A client from before proxy groups is told what replaced what it sends.
        let old = call(
            &admin,
            "update_settings",
            json!({ "patch": { "proxies": { "mode": "failover" } } }),
        )
        .await
        .unwrap_err();
        assert!(old.1.contains("from before proxy groups"), "{old:?}");
        // A proxy that is not there is undone, and the one that worked stays.
        call(
            &admin,
            "update_settings",
            json!({ "patch": { "proxies": { "list": [{ "id": "b", "url": "socks5://127.0.0.1:9" }], "default": { "proxy": "b" } } } }),
        )
        .await
        .unwrap();
        let h = health_until(&admin, |h| {
            h["proxy_pool"]["proxies"][0]["url"] == format!("socks5://svc:***@127.0.0.1:{port}")
                && h["proxy_pool"]["state"] == "active"
        })
        .await;
        assert_eq!(h["proxy"], format!("socks5://svc:***@127.0.0.1:{port}"));
        let log = call(&admin, "get_audit_log", json!({})).await.unwrap();
        assert!(
            log["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["action"] == "revert_proxies"),
            "{log}"
        );
        // No proxy at all is a straight connection, by the operator's choice.
        call(&admin, "update_settings", json!({ "patch": { "proxy": "" } }))
            .await
            .unwrap();
        let h = health_until(&admin, |h| h["proxy"] == "" && h["relays"][0]["connected"] == true).await;
        assert_eq!(h["proxy_pool"]["state"], "direct");
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failover_moves_to_the_next_proxy_and_back_again() {
        let mut s = stack().await;
        let (p1, first) = crate::relay::tests::socks5_proxy(None).await;
        let (p2, _second) = crate::relay::tests::socks5_proxy(None).await;
        s.env.insert("DEADHOP_PROXY", format!("socks5://127.0.0.1:{p1}"));
        s.env.insert("DEADHOP_PROXIES", format!("socks5://127.0.0.1:{p2}"));
        s.env.insert("DEADHOP_PROXY_MODE", "failover".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let h = health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        assert_eq!(h["proxy"], format!("socks5://127.0.0.1:{p1}"), "the first in the list");
        // The first dies: the second takes over.
        first.abort();
        let h = health_until(&admin, |h| {
            h["proxy"] == format!("socks5://127.0.0.1:{p2}") && h["relays"][0]["connected"] == true
        })
        .await;
        assert_eq!(h["proxy_pool"]["reachable"], 1);
        assert_eq!(h["proxy_pool"]["proxies"][0]["reachable"], false);
        assert_eq!(h["proxy_pool"]["active"], h["proxy_pool"]["proxies"][1]["id"]);
        app.stop().await;
    }

    /// When each connection opened, and whether it is still open.
    type Opened = Arc<std::sync::Mutex<Vec<(std::time::Instant, Arc<AtomicBool>)>>>;

    /// A port in front of the relay at `target` that keeps, for every
    /// connection made through it, when it opened and whether it is open.
    async fn tracked(target: &str) -> (String, Opened) {
        let to = nostr_sdk::Url::parse(target).unwrap();
        let to = (to.host_str().unwrap().to_string(), to.port().unwrap());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://127.0.0.1:{}", l.local_addr().unwrap().port());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut a, _) = l.accept().await.unwrap();
                let open = Arc::new(AtomicBool::new(true));
                log.lock().unwrap().push((std::time::Instant::now(), open.clone()));
                let mut b = tokio::net::TcpStream::connect((to.0.as_str(), to.1)).await.unwrap();
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                    open.store(false, Ordering::SeqCst);
                });
            }
        });
        (url, seen)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_switch_reconnects_only_the_relays_it_moves() {
        let mut s = stack().await;
        let other = MockRelay::run().await.unwrap();
        let other_url = other.url().await.to_string();
        // `pinned` goes through Tor by a rule; `pooled` takes the default route.
        let (pinned, pinned_log) = tracked(&s.relay_url).await;
        let (pooled, pooled_log) = tracked(&other_url).await;
        let (p1, first) = crate::relay::tests::socks5_proxy(None).await;
        let (p2, _second) = crate::relay::tests::socks5_proxy(None).await;
        let (tor, _tor) = crate::relay::tests::socks5_proxy(None).await;
        s.env.insert("DEADHOP_RELAYS", format!("{pinned},{pooled}"));
        s.env.insert("DEADHOP_PROXY", format!("socks5://127.0.0.1:{p1}"));
        s.env.insert("DEADHOP_PROXIES", format!("socks5://127.0.0.1:{p2}"));
        s.env.insert("DEADHOP_PROXY_MODE", "failover".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        call(
            &admin,
            "update_settings",
            json!({ "patch": { "proxies": {
                "list": [
                    { "id": "env1", "url": format!("socks5://127.0.0.1:{p1}") },
                    { "id": "env2", "url": format!("socks5://127.0.0.1:{p2}") },
                    { "id": "tor", "url": format!("socks5://127.0.0.1:{tor}") }
                ],
                "rules": [{ "match": [pinned.clone()], "to": { "proxy": "tor" } }]
            } } }),
        )
        .await
        .unwrap();
        health_until(&admin, |h| {
            let routes = h["proxy_pool"]["routes"].as_array().unwrap();
            routes.iter().filter(|r| r["proxy"] == "tor").count() == 2
                && routes.iter().filter(|r| r["proxy"] == "env1").count() == 2
                && h["relays"].as_array().unwrap().iter().all(|r| r["connected"] == true)
        })
        .await;
        app.svc.pool.lock().unwrap().probation = None;
        // Each relay holds one connection per key; the proxy probes open
        // short ones all the time. Take the ones open now...
        let open = |log: &Opened| -> Vec<Arc<AtomicBool>> {
            log.lock()
                .unwrap()
                .iter()
                .filter(|(_, open)| open.load(Ordering::SeqCst))
                .map(|(_, open)| open.clone())
                .collect()
        };
        let still = |conns: &[Arc<AtomicBool>]| conns.iter().filter(|c| c.load(Ordering::SeqCst)).count();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (pinned_before, pooled_before) = (open(&pinned_log), open(&pooled_log));
        assert!(pinned_before.len() >= 2 && pooled_before.len() >= 2);

        // The first proxy dies: the default route moves to the second.
        first.abort();
        health_until(&admin, |h| {
            let routes = h["proxy_pool"]["routes"].as_array().unwrap();
            routes.iter().filter(|r| r["proxy"] == "env2").count() == 2
                && h["relays"].as_array().unwrap().iter().all(|r| r["connected"] == true)
        })
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        // ...the pinned relay kept both of its key connections (probes from
        // then have closed); the pooled one kept none, and has new ones.
        assert_eq!(still(&pinned_before), 2);
        assert_eq!(still(&pooled_before), 0);
        assert!(open(&pooled_log).len() >= 2);
        // Requests still arrive over the moved relay alone. Its new connection
        // may not be subscribed yet, and an ephemeral request sent before that
        // is never answered: try again, a few times.
        let (mut public, mut tries) = (None, 0);
        while public.is_none() {
            tries += 1;
            let transport = NostrClientTransport::new(
                MiningSigner {
                    keys: Keys::generate(),
                    bits: 8,
                },
                NostrClientTransportConfig::default()
                    .with_relay_urls(vec![other_url.clone()])
                    .with_server_pubkey(&app.pubkey)
                    .with_encryption_mode(EncryptionMode::Required)
                    .with_gift_wrap_mode(GiftWrapMode::Ephemeral),
            )
            .await
            .unwrap();
            public = tokio::time::timeout(Duration::from_secs(10), ().serve(transport))
                .await
                .ok();
            assert!(public.is_some() || tries < 5, "no answer after {tries} tries");
        }
        let public: Client = public.unwrap().unwrap();
        assert_eq!(call(&public, "get_info", json!({})).await.unwrap()["is_admin"], false);
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_key_that_loses_its_proxy_does_not_take_the_other_key_down() {
        let mut s = stack().await;
        let (p1, first) = crate::relay::tests::socks5_proxy(None).await;
        let (p2, _second) = crate::relay::tests::socks5_proxy(None).await;
        s.env.insert("DEADHOP_PROXY", format!("socks5://127.0.0.1:{p1}"));
        s.env.insert("DEADHOP_PROXIES", format!("socks5://127.0.0.1:{p2}"));
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        // One proxy for each key.
        call(
            &admin,
            "update_settings",
            json!({ "patch": { "proxies": {
                "list": [
                    { "id": "env1", "url": format!("socks5://127.0.0.1:{p1}") },
                    { "id": "env2", "url": format!("socks5://127.0.0.1:{p2}") }
                ],
                "default": { "proxy": "env1" },
                "default_keys": { "admin": { "proxy": "env2" } }
            } } }),
        )
        .await
        .unwrap();
        let h = health_until(&admin, |h| {
            let lanes = &h["proxy_pool"]["lanes"];
            lanes[0]["active"] == "env1" && lanes[1]["active"] == "env2" && h["relays"][0]["connected"] == true
        })
        .await;
        assert_eq!(h["proxy_pool"]["lanes"][1]["default"], json!({ "proxy": "env2" }));
        let public = connect(
            &s,
            &app.pubkey,
            MiningSigner {
                keys: Keys::generate(),
                bits: 8,
            },
        )
        .await;
        assert_eq!(call(&public, "get_info", json!({})).await.unwrap()["is_admin"], false);

        // (A proxy list changed a moment ago is on probation: it is undone if nothing works.
        // That is its own test; here the assignment stands.)
        app.svc.pool.lock().unwrap().probation = None;
        // The public key's only proxy dies: that key is cut off (kill switch), and the
        // administration key, on its own proxy, carries on.
        first.abort();
        let h = health_until(&admin, |h| h["proxy_pool"]["lanes"][0]["state"] == "offline").await;
        assert_eq!(h["proxy_pool"]["lanes"][1]["state"], "active");
        assert_eq!(app.svc.connection_for("invoices"), crate::proxypool::Connection::Off);
        assert_ne!(app.svc.connection_for("admin"), crate::proxypool::Connection::Off);
        // (The supervisor closes the connection after a short grace.)
        eventually(
            "the cut-off key's connections are closed",
            Duration::from_secs(10),
            || !app.svc.relay_probe.lock().unwrap().contains_key("invoices"),
        )
        .await;
        assert!(app.svc.relay_probe.lock().unwrap().contains_key("admin"));
        let stuck = tokio::time::timeout(Duration::from_secs(3), call(&public, "get_info", json!({}))).await;
        // Nobody answers on a key that is cut off.
        assert!(!matches!(stuck, Ok(Ok(_))));
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_the_public_key_is_ever_announced() {
        let mut s = stack().await;
        s.env.insert("DEADHOP_ANNOUNCE", "true".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let observer = nostr_sdk::Client::default();
        observer.add_relay(&s.relay_url).await.unwrap();
        observer.connect().await;
        let by = |hex: &str| nostr_sdk::Filter::new().author(nostr_sdk::PublicKey::from_hex(hex).unwrap());
        // The announcement goes out as the service starts.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let seen = observer
            .fetch_events(by(&app.pubkey), Duration::from_secs(3))
            .await
            .unwrap()
            .len();
        assert!(seen > 0, "the public key announces itself");
        let hidden = observer
            .fetch_events(by(&app.admin_pubkey), Duration::from_secs(1))
            .await
            .unwrap();
        assert!(hidden.is_empty(), "nothing is published by the administration key");
        observer.disconnect().await;
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_kill_switch_disconnects_every_relay_and_reconnects_when_a_proxy_returns() {
        let mut s = stack().await;
        let (port, proxy) = crate::relay::tests::socks5_proxy(None).await;
        s.env.insert("DEADHOP_PROXY", format!("socks5://127.0.0.1:{port}"));
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        proxy.abort();
        let off = {
            let svc = app.svc.clone();
            async move {
                loop {
                    if svc.pool_health().state == crate::proxypool::PoolState::Offline
                        && !svc.relay_states().await.iter().any(|r| r.connected)
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), off)
            .await
            .expect("offline with no relay connection");
        assert_eq!(app.svc.connection(), crate::proxypool::Connection::Off);
        assert_eq!(app.svc.posture(), crate::proxypool::Posture::Off);
        // A restart while off stays off, and is not a failure.
        app.svc.schedule_restart();
        tokio::time::sleep(RESTART_GRACE * 3).await;
        assert!(!app.failed.is_cancelled());
        assert_eq!(app.svc.connection(), crate::proxypool::Connection::Off);
        // It is not a crash: the service is still there, and comes back with the proxy.
        let (_, _proxy) = crate::relay::tests::socks5_proxy_on(&format!("127.0.0.1:{port}"), None).await;
        let h = health_until(&admin, |h| {
            h["proxy_pool"]["state"] == "active" && h["relays"][0]["connected"] == true
        })
        .await;
        assert_eq!(h["proxy"], format!("socks5://127.0.0.1:{port}"));
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn with_no_proxy_up_the_policy_decides_who_is_served() {
        let mut s = stack().await;
        s.env.insert("DEADHOP_PROXY", "socks5://127.0.0.1:9".into());
        s.env.insert("DEADHOP_PROXY_OFFLINE", "admin_only".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        // The proxy never worked: connected straight, but for operators only.
        assert_eq!(app.svc.posture(), crate::proxypool::Posture::AdminOnly);
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let health = health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        assert_eq!(health["proxy"], "");
        assert_eq!(health["proxy_pool"]["posture"], "admin_only");
        // The public key has no connection at all, so nobody answers there.
        assert_eq!(app.svc.connection_for("invoices"), crate::proxypool::Connection::Off);
        assert_eq!(call(&admin, "get_info", json!({})).await.unwrap()["is_admin"], true);
        app.stop().await;

        let mut s = stack().await;
        s.env.insert("DEADHOP_PROXY", "socks5://127.0.0.1:9".into());
        s.env.insert("DEADHOP_PROXY_OFFLINE", "invoicing_only".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        // Operators are not served (their key has no connection); the public can still invoice.
        assert_eq!(app.svc.connection_for("admin"), crate::proxypool::Connection::Off);
        assert_eq!(app.svc.posture(), crate::proxypool::Posture::InvoicingOnly);
        let public = connect(&s, &app.pubkey, Keys::generate()).await;
        assert_eq!(call(&public, "get_info", json!({})).await.unwrap()["is_admin"], false);
        app.stop().await;

        let mut s = stack().await;
        s.env.insert("DEADHOP_PROXY", "socks5://127.0.0.1:9".into());
        s.env.insert("DEADHOP_PROXY_OFFLINE", "open".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        let public = connect(&s, &app.pubkey, Keys::generate()).await;
        assert!(call(&public, "get_info", json!({})).await.is_ok());
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_transparent_proxy_is_trusted_without_a_single_check() {
        let mut s = stack().await;
        // A dead proxy is listed, and would take the service offline, if it were used.
        s.env.insert("DEADHOP_PROXY", "socks5://127.0.0.1:9".into());
        s.env.insert("DEADHOP_TRANSPARENT_PROXY", "true".into());
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let h = health_until(&admin, |h| h["relays"][0]["connected"] == true).await;
        assert_eq!(h["proxy"], "");
        assert_eq!(h["proxy_pool"]["state"], "transparent");
        assert_eq!(h["proxy_pool"]["proxies"][0]["reachable"], Value::Null, "never probed");
        let a = call(&admin, "get_privacy_audit", json!({})).await.unwrap();
        let via = a["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "relays_via_proxy")
            .unwrap();
        assert_eq!(via["result"], "not_checked");
        assert!(a["checks"].as_array().unwrap().iter().all(|c| c["id"] != "proxy_check"));
        // Asking for a check does not turn into a connection to the proxy either.
        assert_eq!(app.svc.pool_health().proxies[0].checked_at, None);
        app.stop().await;
    }

    #[tokio::test]
    async fn the_fingerprint_command_prints_what_to_pin() {
        let (fake, fp) = FakeElectrum::start_tls().await;
        let mut out = Vec::new();
        let code = fingerprint(&format!("tls://{}", fake.addr), &mut out).await;
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(&format!("DEADHOP_ELECTRUM_CERT_SHA256={fp}")), "{text}");
        assert!(text.contains(&format!("DEADHOP_ELECTRUM=tls://{}", fake.addr)));
        let mut out = Vec::new();
        assert!(fingerprint(&format!("ssl://{}", fake.addr), &mut out).await == ExitCode::SUCCESS);
        let plain = FakeElectrum::start().await;
        let mut out = Vec::new();
        assert!(fingerprint(&plain.addr, &mut out).await == ExitCode::FAILURE);
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn commands_are_dispatched() {
        let none = |_: &str| None;
        let unknown = ["help".to_string()];
        assert!(command(&unknown, none, std::future::ready(())).await == ExitCode::from(2));
        let unknown_wallet = ["wallet".to_string(), "help".to_string()];
        assert!(command(&unknown_wallet, none, std::future::ready(())).await == ExitCode::from(2));
        let dead = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let fp = ["fingerprint".to_string(), dead];
        assert!(command(&fp, none, std::future::ready(())).await == ExitCode::FAILURE);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data").to_string_lossy().into_owned();
        let lookup = |k: &str| (k == "DEADHOP_DATA_DIR").then(|| dir.clone());
        let pk = ["pubkey".to_string()];
        assert!(command(&pk, &lookup, std::future::ready(())).await == ExitCode::SUCCESS);
        let admin_key = ["pubkey".to_string(), "admin".to_string()];
        assert!(command(&admin_key, &lookup, std::future::ready(())).await == ExitCode::SUCCESS);
        let wallet = |sub: &str| ["wallet".to_string(), sub.to_string()];
        assert!(command(&wallet("serve"), &lookup, std::future::ready(())).await == ExitCode::SUCCESS);
        assert!(command(&wallet("export"), &lookup, std::future::ready(())).await == ExitCode::SUCCESS);
        assert!(unix_now() > 1_700_000_000);
    }

    #[tokio::test]
    async fn a_service_never_set_up_waits_for_its_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data").to_string_lossy().into_owned();
        let public = tmp.path().to_string_lossy().into_owned();
        let env = |given: &[(&str, &str)]| {
            let (data, public) = (data.clone(), public.clone());
            let given: Vec<(String, String)> = given.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            move |k: &str| match k {
                "DEADHOP_DATA_DIR" => Some(data.clone()),
                "DEADHOP_PUBLIC_DIR" => Some(public.clone()),
                _ => given.iter().find(|(name, _)| name == k).map(|(_, v)| v.clone()),
            }
        };
        // Nothing set: it waits (until shut down) instead of failing, and
        // tells the dashboard.
        assert!(command(&[], env(&[]), std::future::ready(())).await == ExitCode::SUCCESS);
        let file = tmp.path().join(crate::setup::SETUP_FILE);
        assert!(file.exists());
        fs::remove_file(&file).unwrap();
        // Only the Electrum server, as a node platform sets it: it still
        // waits for someone who may use it.
        let electrum = [("DEADHOP_ELECTRUM", "127.0.0.1:1")];
        assert!(command(&[], env(&electrum), std::future::ready(())).await == ExitCode::SUCCESS);
        assert!(file.exists());
        // Someone who may use it, but no Electrum server: the configuration
        // fails as before, and the dashboard is no longer told to offer the
        // setup.
        let admins = [("DEADHOP_ADMINS", "npub1x")];
        assert!(command(&[], env(&admins), std::future::ready(())).await == ExitCode::FAILURE);
        assert!(!file.exists());
        // A service that was set up once (it has a database) and lost its
        // settings fails too.
        fs::create_dir_all(&data).unwrap();
        fs::write(Path::new(&data).join(DB_FILE), "").unwrap();
        assert!(has_database(Path::new(&data)));
        assert!(command(&[], env(&[]), std::future::ready(())).await == ExitCode::FAILURE);
        assert!(!file.exists());
        fs::remove_file(Path::new(&data).join(DB_FILE)).unwrap();
        fs::write(Path::new(&data).join("cvmpay.sqlite"), "").unwrap();
        assert!(has_database(Path::new(&data)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_database_is_not_reused_with_another_wallet() {
        let mut s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        app.stop().await;
        // The BIP-84 test vector's account key, re-encoded for regtest, is another wallet.
        let phrase = bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let other =
            crate::wallet::encode_account(&crate::wallet::account_from_phrase(&phrase, bitcoin::Network::Regtest));
        s.env.insert("DEADHOP_XPUB", other);
        let e = App::start(load(&s.env).unwrap()).await.err().unwrap().to_string();
        assert!(e.contains("different wallet key"), "{e}");
    }

    #[test]
    fn a_blank_log_filter_means_the_default() {
        assert_eq!(log_filter(None), DEFAULT_LOG_FILTER);
        assert_eq!(log_filter(Some(" ".into())), DEFAULT_LOG_FILTER);
        assert_eq!(log_filter(Some("debug".into())), "debug");
    }

    #[test]
    fn the_public_key_is_printed_and_stable() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let mut first = Vec::new();
        assert!(pubkey(&data, "invoices", &mut first) == ExitCode::SUCCESS);
        let mut second = Vec::new();
        assert!(pubkey(&data, "invoices", &mut second) == ExitCode::SUCCESS);
        let mut admin = Vec::new();
        assert!(pubkey(&data, "admin", &mut admin) == ExitCode::SUCCESS);
        assert_ne!(admin, first, "the administration key is another key");
        let mut nobody = Vec::new();
        assert!(pubkey(&data, "root", &mut nobody) == ExitCode::from(2));
        assert!(nobody.is_empty());
        let text = String::from_utf8(first.clone()).unwrap();
        assert_eq!(first, second, "the identity is created once");
        assert_eq!(text.trim().len(), 64);
        let keys = load_or_create_keys(&data.join(KEY_FILE)).unwrap();
        assert_eq!(text.trim(), keys.public_key().to_hex());
        assert_eq!(fs::metadata(&data).unwrap().permissions().mode() & 0o777, 0o700);
        // A data directory that cannot be created is reported.
        let file = tmp.path().join("file");
        fs::write(&file, "x").unwrap();
        let mut out = Vec::new();
        assert!(pubkey(&file.join("data"), "invoices", &mut out) == ExitCode::FAILURE);
        assert!(out.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_service_runs_against_a_pinned_tls_backend() {
        let mut s = stack().await;
        let (tls, fp) = FakeElectrum::start_tls().await;
        s.env.insert("DEADHOP_ELECTRUM", format!("tls://{}", tls.addr));
        s.env.insert("DEADHOP_ELECTRUM_CERT_SHA256", fp);
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        let h = health_until(&admin, |h| h["chain"]["ok"] == true).await;
        assert_eq!(h["chain"]["transport"], "tls-pinned");
        app.stop().await;
        // A wrong pin keeps the service from starting at all.
        s.env.insert("DEADHOP_ELECTRUM_CERT_SHA256", "00".repeat(32));
        let e = App::start(load(&s.env).unwrap()).await.err().unwrap().to_string();
        assert!(e.contains("pinned fingerprint"), "{e}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn new_relays_are_left_alone_with_the_kill_switch_and_bad_ones_are_reverted() {
        let s = stack().await;
        let cfg = load(&s.env).unwrap();
        let app = App::start(cfg.clone()).await.unwrap();
        let ids = open_identities(&cfg.data_dir, &crate::keys::Registry::default()).unwrap();
        let none = std::collections::BTreeMap::new();
        let other = vec!["ws://127.0.0.1:9".to_string()];
        // Not connected at all (kill switch): a different relay list has nothing to be checked against.
        {
            let mut st = app.svc.settings().clone();
            st.relays = other.clone();
            app.svc.apply_settings(st);
        }
        set_applied(
            &app.svc,
            Some(crate::proxypool::Applied {
                active: None,
                active_url: None,
                state: crate::proxypool::PoolState::Offline,
                next_switch_at: None,
                reachable: 0,
            }),
        );
        assert!(relink(&ids, &cfg, &app.svc, (vec![s.relay_url.clone()], none.clone()))
            .await
            .unwrap()
            .is_empty());
        // A list that cannot even start is reverted to the previous one.
        {
            let mut st = app.svc.settings().clone();
            st.relays = vec!["unusable".into()];
            app.svc.apply_settings(st);
        }
        set_applied(&app.svc, None);
        let mut links = relink(&ids, &cfg, &app.svc, (vec![s.relay_url.clone()], none.clone()))
            .await
            .unwrap();
        assert_eq!(links.len(), 2, "one connection per key");
        assert!(links
            .iter()
            .all(|l| l.routes.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>() == vec![s.relay_url.clone()]));
        close_all(&mut links).await;
        // A proxy that cannot even be used to start is an error, after the revert.
        app.proxy_probe.abort();
        let mut st = app.svc.settings().clone();
        st.relays = other;
        app.svc.apply_settings(st);
        set_applied(
            &app.svc,
            Some(crate::proxypool::Applied {
                active: Some("x".into()),
                active_url: Some("unusable".into()),
                state: crate::proxypool::PoolState::Active,
                next_switch_at: None,
                reachable: 1,
            }),
        );
        assert!(relink(&ids, &cfg, &app.svc, (vec![s.relay_url.clone()], none))
            .await
            .is_err());
        app.stop().await;
    }

    #[test]
    fn the_watchdog_waits_retries_or_falls_back() {
        let long = RELAY_DEAD_AFTER + Duration::from_secs(1);
        assert_eq!(watch_action(true, long, false), Watch::Fine);
        assert_eq!(watch_action(false, Duration::ZERO, false), Watch::Wait);
        assert_eq!(watch_action(false, long, true), Watch::Retry);
        assert_eq!(watch_action(false, long, false), Watch::FallBack);
    }

    #[tokio::test]
    async fn no_link_is_not_a_dead_link() {
        assert!(!a_link_is_dead(&[]).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_switch_that_cannot_connect_stops_the_process() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        app.proxy_probe.abort();
        set_applied(
            &app.svc,
            Some(crate::proxypool::Applied {
                active: Some("x".into()),
                active_url: Some("unusable".into()),
                state: crate::proxypool::PoolState::Active,
                next_switch_at: None,
                reachable: 1,
            }),
        );
        app.svc.pool_switch.notify_one();
        let e = app
            .until(tokio::time::sleep(Duration::from_secs(20)))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("stopped unexpectedly"), "{e}");
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_that_cannot_reconnect_stops_the_process() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        // The new list cannot start and going back fails too (here: the
        // database refuses the revert). The process must exit for its
        // supervisor rather than stay up unreachable.
        app.proxy_probe.abort();
        set_applied(
            &app.svc,
            Some(crate::proxypool::Applied {
                active: Some("x".into()),
                active_url: Some("unusable".into()),
                state: crate::proxypool::PoolState::Active,
                next_switch_at: None,
                reachable: 1,
            }),
        );
        app.svc.db.execute_raw("DROP TABLE meta");
        app.svc.schedule_restart();
        let e = app
            .until(tokio::time::sleep(Duration::from_secs(20)))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("stopped unexpectedly"), "{e}");
        app.stop().await;
    }

    /// Wait until `f` holds, polling.
    async fn eventually(what: &str, limit: Duration, f: impl Fn() -> bool) {
        let wait = async {
            while !f() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let done = tokio::time::timeout(limit, wait).await;
        assert!(done.is_ok(), "timed out waiting for {what}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relays_that_die_after_the_check_are_replaced_by_the_environments() {
        // Issue #6: a new relay list passes the 30-second check, then dies.
        // Every remote fix would travel over those dead relays, so the
        // supervisor goes back to the environment's relays by itself.
        let s = stack().await;
        let second = MockRelay::run().await.unwrap();
        let second_url = second.url().await.to_string();
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let mut moved = app.svc.settings().clone();
        moved.relays = vec![second_url.clone()];
        app.svc.apply_settings(moved);
        app.svc.schedule_restart();
        // Let the new list pass its check before the relay goes away.
        tokio::time::sleep(RESTART_GRACE + Duration::from_secs(1)).await;
        assert_eq!(app.svc.settings().relays, vec![second_url]);
        let restarts = app.svc.restarts.load(std::sync::atomic::Ordering::Relaxed);
        second.shutdown();

        // Wait for the fallback to finish, not only to start: the settings
        // change first, then it is recorded, then the new connections listen.
        // A request sent before that is an ephemeral gift wrap the relay does
        // not keep.
        eventually("the fallback", Duration::from_secs(20), || {
            app.svc.restarts.load(std::sync::atomic::Ordering::Relaxed) > restarts
        })
        .await;
        assert_eq!(app.svc.settings().relays, vec![s.relay_url.clone()]);
        let last = app.svc.db.audit_recent(1).unwrap().remove(0);
        assert_eq!(
            (last.action.as_str(), last.detail.as_str()),
            ("revert_connection", DEAD_RELAYS)
        );
        // Reachable again over the environment's relay.
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        assert_eq!(call(&admin, "get_info", json!({})).await.unwrap()["is_admin"], true);
        app.stop().await;
    }

    #[tokio::test]
    async fn a_change_saved_before_the_supervisor_runs_is_still_checked() {
        // On this single-threaded runtime the supervisor first runs at the
        // test's next await, after the change below: the restart must still
        // see it as new and check it (deadhop/server#10).
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let mut moved = app.svc.settings().clone();
        moved.relays = vec!["ws://127.0.0.1:9".into()];
        app.svc.apply_settings(moved);
        app.svc.schedule_restart();
        let env_relays = vec![s.relay_url.clone()];
        eventually("the revert", Duration::from_secs(20), || {
            app.svc.settings().relays == env_relays
        })
        .await;
        let first = app
            .svc
            .db
            .audit_recent(10)
            .unwrap()
            .into_iter()
            .rev()
            .find(|e| e.action == "revert_connection");
        assert_eq!(first.unwrap().detail, "no relay connected with the new relays");
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_route_move_leaves_new_relays_to_the_restart_that_checks_them() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        // New relays are live and the proxy pool wakes first: it must not
        // connect them, or the restart would find nothing to check and revert.
        let mut moved = app.svc.settings().clone();
        moved.relays = vec!["ws://127.0.0.1:9".into()];
        app.svc.apply_settings(moved);
        app.svc.pool_switch.notify_one();
        tokio::time::sleep(RESTART_GRACE + Duration::from_millis(500)).await;
        app.svc.schedule_restart();
        let env_relays = vec![s.relay_url.clone()];
        eventually("the revert", Duration::from_secs(20), || {
            app.svc.settings().relays == env_relays
        })
        .await;
        // The restart's check undid it (the watchdog would give another
        // reason). Other entries may follow it on a loaded machine.
        let recent = app.svc.db.audit_recent(10).unwrap();
        assert!(
            recent
                .iter()
                .any(|e| e.action == "revert_connection" && e.detail == "no relay connected with the new relays"),
            "{recent:?}"
        );
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fallback_that_cannot_be_recorded_stops_the_process() {
        let s = stack().await;
        let second = MockRelay::run().await.unwrap();
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        let mut moved = app.svc.settings().clone();
        moved.relays = vec![second.url().await.to_string()];
        app.svc.apply_settings(moved);
        app.svc.schedule_restart();
        tokio::time::sleep(RESTART_GRACE + Duration::from_secs(1)).await;
        second.shutdown();
        app.svc.db.execute_raw("DROP TABLE meta");
        let e = app
            .until(tokio::time::sleep(Duration::from_secs(20)))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("stopped unexpectedly"), "{e}");
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dead_environment_relays_are_only_retried() {
        // With nothing better to go back to, the service stays up and the
        // relay pool keeps retrying.
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        s._relay.shutdown();
        // Long enough for the watchdog to give up on them at least once, with
        // room for a slow (instrumented, parallel) test run.
        tokio::time::sleep(RELAY_DEAD_AFTER * 2 + Duration::from_secs(2)).await;
        assert!(!app.failed.is_cancelled());
        assert_eq!(app.svc.settings().relays, vec![s.relay_url.clone()]);
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn saved_relays_that_are_dead_at_startup_give_way_to_the_environments() {
        // Restarting the host is a way back too: saved relays that do not
        // connect at startup are replaced by the environment's.
        let s = stack().await;
        let first = App::start(load(&s.env).unwrap()).await.unwrap();
        first
            .svc
            .revert_connection(
                vec!["ws://127.0.0.1:9".into()],
                Default::default(),
                "test: save a dead relay",
            )
            .unwrap();
        first.stop().await;

        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        assert_eq!(app.svc.settings().relays, vec![s.relay_url.clone()]);
        let last = app.svc.db.audit_recent(1).unwrap().remove(0);
        assert_eq!(last.detail, DEAD_AT_START);
        let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
        assert_eq!(call(&admin, "get_info", json!({})).await.unwrap()["is_admin"], true);
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn survives_a_stray_first_message() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();

        let mut attacker = NostrClientTransport::new(
            Keys::generate(),
            NostrClientTransportConfig::default()
                .with_relay_urls(vec![s.relay_url.clone()])
                .with_server_pubkey(app.pubkey.clone())
                .with_encryption_mode(EncryptionMode::Required)
                .with_gift_wrap_mode(GiftWrapMode::Ephemeral),
        )
        .await
        .unwrap();
        attacker.start().await.unwrap();
        for method in ["notifications/initialized", "notifications/cancelled"] {
            let stray = contextvm_sdk::JsonRpcMessage::Notification(contextvm_sdk::JsonRpcNotification {
                jsonrpc: "2.0".into(),
                method: method.into(),
                params: None,
            });
            attacker.send(&stray).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;

        let honest = tokio::time::timeout(Duration::from_secs(10), async {
            let admin = connect(&s, &app.admin_pubkey, s.admin.clone()).await;
            call(&admin, "get_info", json!({})).await.unwrap()
        })
        .await
        .expect("the service must still answer after a stray first message");
        assert_eq!(honest["is_admin"], true);
        app.stop().await;
    }

    /// A request in a persistent gift wrap (kind 1059), which relays may keep,
    /// gets no answer; the same request in an ephemeral one does.
    #[tokio::test(flavor = "multi_thread")]
    async fn answers_only_ephemeral_gift_wraps() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();

        let transport = NostrClientTransport::new(
            Keys::generate(),
            NostrClientTransportConfig::default()
                .with_relay_urls(vec![s.relay_url.clone()])
                .with_server_pubkey(app.pubkey.clone())
                .with_encryption_mode(EncryptionMode::Required)
                .with_gift_wrap_mode(GiftWrapMode::Persistent),
        )
        .await
        .unwrap();
        // The MCP handshake is the first request: it never gets an answer.
        let persistent = tokio::time::timeout(Duration::from_secs(3), ().serve(transport)).await;
        assert!(persistent.is_err(), "a kind 1059 request must go unanswered");

        let customer = connect(&s, &app.pubkey, Keys::generate()).await;
        assert_eq!(call(&customer, "get_info", json!({})).await.unwrap()["is_admin"], false);
        app.stop().await;
    }

    /// What the service reports in its own handshake is visible to the MCP
    /// layer: the request id, the client name and this crate's version.
    #[tokio::test]
    async fn the_local_handshake_reports_this_service() {
        use crate::handshake::tests::scripted;
        use rmcp::transport::Transport;
        let (inner, _handle) = scripted();
        let mut t = crate::handshake::local(inner);
        let first = serde_json::to_value(t.receive().await.unwrap()).unwrap();
        assert_eq!(
            first,
            json!({
                "jsonrpc": "2.0",
                "id": "deadhop-local-init",
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "deadhop-local", "version": env!("CARGO_PKG_VERSION") }
                }
            })
        );
        assert_eq!(env!("CARGO_PKG_NAME"), "deadhop");
        let second = serde_json::to_value(t.receive().await.unwrap()).unwrap();
        assert_eq!(
            second,
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
        );
    }

    #[tokio::test]
    async fn request_loop_reports_why_it_ended() {
        use crate::handshake::tests::scripted;
        let r = rig(|_| {}).await;

        // Transport closes after a completed handshake.
        let (transport, (tx, sent, _)) = scripted();
        drop(tx);
        let ended = serve(
            PayServer::new(
                r.svc.clone(),
                crate::keys::Registry::default().def(crate::keys::INVOICES).unwrap(),
            ),
            crate::handshake::local(transport),
            CancellationToken::new(),
        )
        .await;
        assert!(
            ended.unwrap().contains("Closed"),
            "serving ended because the transport closed"
        );
        assert!(
            sent.lock().unwrap().is_empty(),
            "the local handshake reply never reaches the network"
        );

        // Without the local handshake, a transport that closes first cannot even start.
        let (transport, (tx, _, _)) = scripted();
        drop(tx);
        assert!(serve(
            PayServer::new(
                r.svc.clone(),
                crate::keys::Registry::default().def(crate::keys::INVOICES).unwrap()
            ),
            transport,
            CancellationToken::new()
        )
        .await
        .is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_ended_request_loop_stops_the_process() {
        let s = stack().await;
        let app = App::start(load(&s.env).unwrap()).await.unwrap();
        // Healthy: waiting ends only when shutdown is requested.
        app.until(tokio::time::sleep(Duration::from_millis(50))).await.unwrap();
        // The loop ends on its own: that is reported as a failure.
        app.current.lock().unwrap().cancel();
        let e = app.until(std::future::pending()).await.unwrap_err();
        assert!(e.to_string().contains("stopped unexpectedly"), "{e}");
        app.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_fails_fast_on_misconfiguration() {
        let s = stack().await;
        let start = |env: HashMap<&'static str, String>| async move {
            App::start(load(&env).unwrap())
                .await
                .err()
                .expect("startup must fail")
                .to_string()
        };

        // Electrum server on another chain.
        s.fake.set(|st| st.genesis = "00".repeat(32));
        assert!(start(s.env.clone()).await.contains("different network"));
        s.fake
            .set(|st| st.genesis = crate::electrum::testutil::REGTEST_GENESIS.into());

        // Electrum server unreachable.
        let mut env = s.env.clone();
        env.insert("DEADHOP_ELECTRUM", "127.0.0.1:1".into());
        assert!(start(env).await.contains("chain backend"));

        // Not an extended public key.
        let mut env = s.env.clone();
        env.insert("DEADHOP_XPUB", "nope".into());
        assert!(start(env).await.contains("DEADHOP_XPUB"));

        // Data directory cannot be created.
        let mut env = s.env.clone();
        let file = s.dir.path().join("file");
        fs::write(&file, "x").unwrap();
        env.insert("DEADHOP_DATA_DIR", file.join("sub").to_string_lossy().into_owned());
        assert!(start(env).await.contains("io:"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn run_and_cli_serve_until_shutdown() {
        let s = stack().await;
        run(load(&s.env).unwrap(), tokio::time::sleep(Duration::from_millis(200)))
            .await
            .unwrap();

        let env = s.env.clone();
        let code = cli(
            move |k| env.get(k).cloned(),
            tokio::time::sleep(Duration::from_millis(200)),
        )
        .await;
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));

        // A configuration error is a failure exit (nothing set at all is setup
        // mode instead: see a_service_never_set_up_waits_for_its_settings).
        let code = cli(
            |k| (k == "DEADHOP_PUBLIC_INVOICING").then(|| "maybe".to_string()),
            std::future::ready(()),
        )
        .await;
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));

        // A startup failure after configuration parsing is also a failure exit.
        let mut env = s.env.clone();
        env.insert("DEADHOP_XPUB", "nope".into());
        let code = cli(move |k| env.get(k).cloned(), std::future::ready(())).await;
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    }
}
