//! Address recycling (see [`crate::recycle`]): the queue in the database, and
//! the service that fills it, checks it and takes from it.

use nostr_sdk::Keys;

use crate::challenge::{work_ok, Challenge, ChallengeAnswer};
use crate::db::{Db, NewInvoice, RecycleCounts, Recycled, Rule, Status};
use crate::electrum::MAX_HISTORY;
use crate::error::{Error, Result};
use crate::recycle::{RecyclePatch, RecycleSettings, META_RECYCLE_SETTINGS, UNPAID_ACK};
use crate::recycletools::{AddressStoryParams, UpdateRecyclingParams};
use crate::service::tests::{public, rig, Rig, T0};
use crate::service::{CreateInvoiceParams, Invoice};
use crate::shieldtools::{Hold, UpdateShieldParams};
use crate::wallet::scripthash;

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

fn env(pairs: &[(&str, &str)]) -> Result<RecycleSettings> {
    RecycleSettings::from_lookup(&|k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()))
}

#[test]
fn settings_from_the_environment() {
    assert_eq!(
        env(&[]).unwrap(),
        RecycleSettings {
            spam: true,
            unpaid: false,
            quarantine_secs: 7 * DAY
        }
    );
    let all = env(&[
        ("DEADHOP_RECYCLE_SPAM", "false"),
        ("DEADHOP_RECYCLE_UNPAID", "true"),
        ("DEADHOP_RECYCLE_UNPAID_ACK", UNPAID_ACK),
        ("DEADHOP_RECYCLE_QUARANTINE_SECS", "86400"),
    ]);
    assert_eq!(
        all.unwrap(),
        RecycleSettings {
            spam: false,
            unpaid: true,
            quarantine_secs: DAY
        }
    );
    // Every unpaid address needs the acknowledgement.
    let e = env(&[("DEADHOP_RECYCLE_UNPAID", "true")]).unwrap_err().to_string();
    assert!(e.contains("DEADHOP_RECYCLE_UNPAID_ACK"), "{e}");
    for bad in ["3600", "nope", "7776001"] {
        let e = env(&[("DEADHOP_RECYCLE_QUARANTINE_SECS", bad)])
            .unwrap_err()
            .to_string();
        assert!(e.contains("DEADHOP_RECYCLE_QUARANTINE_SECS"), "{e}");
    }
    assert!(env(&[("DEADHOP_RECYCLE_SPAM", "maybe")]).is_err());
}

#[test]
fn a_stored_change_goes_over_the_environment() {
    let base = RecycleSettings::default();
    let off = RecyclePatch {
        spam: Some(false),
        unpaid: None,
    };
    assert_eq!(off.apply(&base), RecycleSettings { spam: false, ..base });
    let on = RecyclePatch {
        spam: None,
        unpaid: Some(true),
    };
    assert_eq!(
        off.merge(&on),
        RecyclePatch {
            spam: Some(false),
            unpaid: Some(true)
        }
    );
    assert_eq!(on.merge(&off).spam, Some(false));
}

/// An invoice expiring at `expires_at`, by the shield or not.
fn invoice(db: &Db, id: &str, under_shield: bool, expires_at: u64) -> u32 {
    let new = NewInvoice {
        id,
        amount_sat: 5_000,
        memo: "",
        created_at: expires_at - HOUR,
        expires_at,
        creator: "c",
        key: "invoices",
        before_height: None,
        under_shield,
    };
    db.insert(&new, &|i| Ok(format!("addr{i}"))).unwrap().index
}

fn expire(db: &Db, id: &str) {
    db.update(id, Status::Expired, 0, 0, None).unwrap();
}

#[test]
fn which_addresses_are_queued() {
    let db = Db::open_in_memory().unwrap();
    let e = T0 + HOUR;
    // 0: spam, expired, never paid.
    invoice(&db, "a", true, e);
    expire(&db, "a");
    // 1: a customer's, made while the shield was down.
    invoice(&db, "b", false, e);
    expire(&db, "b");
    // 2: still open.
    invoice(&db, "c", true, e);
    // 3: received something.
    invoice(&db, "d", true, e);
    db.update("d", Status::Expired, 100, 0, None).unwrap();
    // 4: expired later.
    invoice(&db, "f", true, e + 10);
    expire(&db, "f");
    // 5: in the address pool.
    let g = invoice(&db, "g", true, e);
    expire(&db, "g");
    db.execute_raw(&format!(
        "INSERT INTO pool (idx, address, last_used, busy) VALUES ({g}, 'addr{g}', 0, 0)"
    ));
    // 6: a later invoice on the same address is still open.
    let h = invoice(&db, "h", true, e);
    expire(&db, "h");
    invoice(&db, "h2", true, e + 9_000);
    db.execute_raw(&format!("UPDATE invoices SET idx = {h} WHERE id = 'h2'"));

    let now = T0 + DAY;
    assert_eq!(db.recycle_enqueue(Rule::Spam, e, now).unwrap(), 1);
    assert_eq!(
        db.recycle_enqueue(Rule::Unpaid, e, now).unwrap(),
        1,
        "the customer's too"
    );
    // Each rule looks at a window once.
    assert_eq!(db.recycle_enqueue(Rule::Spam, e, now).unwrap(), 0);
    assert_eq!(db.recycle_enqueue(Rule::Spam, e + 10, now).unwrap(), 1);
    assert_eq!(
        db.recycle_candidates(true, false, 50).unwrap(),
        [(0, "addr0".into()), (4, "addr4".into())]
    );
    assert_eq!(
        db.recycle_candidates(true, true, 2).unwrap(),
        [(0, "addr0".into()), (1, "addr1".into())]
    );
    assert_eq!(db.recycle_candidates(false, false, 50).unwrap(), []);
    let (invoices, queued) = db.address_story(0).unwrap();
    assert_eq!(invoices.len(), 1);
    assert_eq!(queued, Some(("spam".into(), None, false)));
    assert_eq!(db.address_story(3).unwrap().1, None);
}

#[test]
fn an_invoice_the_poller_has_not_settled_yet_is_queued_later() {
    // With no late grace, the cut-off can reach an invoice in the very second
    // it expires, before a poll has marked it expired.
    let db = Db::open_in_memory().unwrap();
    let e = T0 + HOUR;
    invoice(&db, "a", true, e);
    assert_eq!(db.recycle_enqueue(Rule::Spam, e, e).unwrap(), 0, "still pending");
    expire(&db, "a");
    assert_eq!(
        db.recycle_enqueue(Rule::Spam, e, e + 1).unwrap(),
        1,
        "the mark waited for it"
    );
    // Settled, the mark moves on: the same window is not looked at again.
    invoice(&db, "b", true, e + 5);
    expire(&db, "b");
    assert_eq!(db.recycle_enqueue(Rule::Spam, e + 10, e + 10).unwrap(), 1);
    assert_eq!(db.recycle_enqueue(Rule::Spam, e + 10, e + 11).unwrap(), 0);
}

#[test]
fn a_new_invoice_takes_the_lowest_address_checked_recently() {
    let db = Db::open_in_memory().unwrap();
    let e = T0 + HOUR;
    for id in ["a", "b", "c"] {
        invoice(&db, id, true, e);
        expire(&db, id);
    }
    db.recycle_enqueue(Rule::Spam, e, T0 + DAY).unwrap();
    db.recycle_checked(1, 100).unwrap();
    db.recycle_checked(2, 200).unwrap();
    let addr = |i: u32| -> Result<String> { Ok(format!("addr{i}")) };
    let new = |id| NewInvoice {
        id,
        amount_sat: 1_000,
        memo: "",
        created_at: T0 + DAY,
        expires_at: T0 + DAY + HOUR,
        creator: "c",
        key: "invoices",
        before_height: Some(94),
        under_shield: false,
    };
    let take = |spam| {
        Some(Recycled {
            spam,
            unpaid: true,
            checked_since: 150,
        })
    };
    // Only the spam rule queued these: with it off, a fresh address.
    let x = db.insert_reusing(&new("x"), &addr, 0, take(false)).unwrap();
    assert_eq!((x.index, x.recycled_from), (3, None));
    // 0 was never checked and 1 too long ago: 2 is taken, and leaves the queue.
    let y = db.insert_reusing(&new("y"), &addr, 0, take(true)).unwrap();
    assert_eq!(
        (
            y.index,
            y.recycled_from.as_deref(),
            y.prior_txids.len(),
            y.before_height
        ),
        (2, Some("c"), 0, Some(94))
    );
    assert_eq!(db.get("y").unwrap().unwrap(), y);
    assert_eq!(db.insert_reusing(&new("z"), &addr, 0, take(true)).unwrap().index, 4);
    assert_eq!(
        db.recycle_counts(Some(150)).unwrap(),
        RecycleCounts {
            handed_out: 1,
            queued: 2,
            armed: 0,
            dropped: 0
        }
    );
    assert_eq!(db.recycle_counts(Some(100)).unwrap().armed, 1);
    assert_eq!(db.recycle_counts(None).unwrap().armed, 0, "no check: nothing is armed");
    assert_eq!(db.recycle_drop(0).unwrap(), "a");
    assert_eq!(db.recycle_counts(None).unwrap().dropped, 1);
    assert_eq!(db.address_story(0).unwrap().1, Some(("spam".into(), None, true)));
}

#[test]
fn a_database_from_0_2_gains_the_recycling_columns_and_its_invoices_stay_put() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("deadhop.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE invoices (id TEXT PRIMARY KEY, idx INTEGER NOT NULL, address TEXT NOT NULL,
             amount_sat INTEGER NOT NULL, memo TEXT NOT NULL, status TEXT NOT NULL,
             received_sat INTEGER NOT NULL DEFAULT 0, confirmed_sat INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, settled_at INTEGER, creator TEXT NOT NULL,
             key TEXT NOT NULL DEFAULT 'invoices', prior_txids TEXT NOT NULL DEFAULT '[]', before_height INTEGER);
             INSERT INTO invoices (id, idx, address, amount_sat, memo, status, created_at, expires_at, creator)
             VALUES ('a', 0, 'addr0', 5, '', 'expired', 1, 2, 'k');",
        )
        .unwrap();
    }
    let db = Db::open(&path).unwrap();
    let a = db.get("a").unwrap().unwrap();
    assert_eq!((a.under_shield, a.recycled_from), (false, None));
    // Not made under the shield: the spam rule leaves it; the opt-in one takes it.
    assert_eq!(db.recycle_enqueue(Rule::Spam, 10, 10).unwrap(), 0);
    assert_eq!(db.recycle_enqueue(Rule::Unpaid, 10, 10).unwrap(), 1);
}

// --- the service ---

fn params(challenge: Option<ChallengeAnswer>) -> CreateInvoiceParams {
    CreateInvoiceParams {
        amount_sat: 5_000,
        memo: None,
        expiry_secs: None,
        key: None,
        challenge,
    }
}

fn challenge_of(r: Result<Invoice>) -> Challenge {
    let Err(Error::Challenge(c)) = r else { panic!("expected a challenge") };
    *c
}

fn work(token: &str, bits: u8) -> String {
    format!("{:x}", (0u64..).find(|n| work_ok(token, *n, bits)).unwrap())
}

fn hold(up: bool) -> UpdateShieldParams {
    UpdateShieldParams {
        hold: Some(Hold { up, for_secs: 600 }),
        ..Default::default()
    }
}

#[tokio::test]
async fn invoices_made_while_the_shield_is_up_are_marked() {
    let r = rig(|c| c.shield.work_bits = 12).await;
    let keys = Keys::generate();
    r.svc.update_shield(&r.admin(), hold(true)).unwrap();
    let c = challenge_of(r.svc.create_invoice(&public(&keys, 4, T0), params(None)));
    let a = ChallengeAnswer {
        nonce: work(&c.token, c.work_bits.unwrap()),
        token: c.token,
        answer: None,
    };
    let spam = r
        .svc
        .create_invoice(&public(&keys, 4, T0 + 1), params(Some(a)))
        .unwrap();
    assert!(r.svc.db.get(&spam.id).unwrap().unwrap().under_shield);
    // Operators never are, and nobody while the shield is down.
    let own = r.create(1_000);
    assert!(!r.svc.db.get(&own.id).unwrap().unwrap().under_shield);
    r.svc.update_shield(&r.admin(), hold(false)).unwrap();
    let calm = r
        .svc
        .create_invoice(&public(&Keys::generate(), 4, T0 + 2), params(None))
        .unwrap();
    assert!(!r.svc.db.get(&calm.id).unwrap().unwrap().under_shield);
}

/// An invoice made under the shield at T0, with a real address.
fn spam(r: &Rig, id: &str) -> u32 {
    let new = NewInvoice {
        id,
        amount_sat: 5_000,
        memo: "",
        created_at: T0,
        expires_at: T0 + HOUR,
        creator: "spammer",
        key: "invoices",
        before_height: None,
        under_shield: true,
    };
    r.svc
        .db
        .insert(&new, &|i| Ok(r.svc.wallet.address(i)?.to_string()))
        .unwrap()
        .index
}

fn address(r: &Rig, index: u32) -> String {
    r.svc.wallet.address(index).unwrap().to_string()
}

fn script(r: &Rig, index: u32) -> bitcoin::ScriptBuf {
    r.svc.wallet.address(index).unwrap().script_pubkey()
}

#[tokio::test]
async fn a_spam_address_goes_to_a_later_invoice_after_the_grace() {
    let r = rig(|_| {}).await;
    spam(&r, "s0");
    spam(&r, "s1");
    // Still within the late grace: nothing is queued.
    r.set_now(T0 + HOUR + DAY - 1);
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.svc.db.recycle_counts(None).unwrap().queued, 0);
    assert_eq!(r.create(1_000).address, address(&r, 2));
    r.set_now(T0 + HOUR + DAY);
    r.svc.poll_once().await.unwrap();
    let v = r.svc.get_address_recycling(&r.admin()).unwrap();
    assert_eq!(
        v.counts,
        RecycleCounts {
            handed_out: 0,
            queued: 2,
            armed: 2,
            dropped: 0
        }
    );
    let story = r
        .svc
        .get_address_story(&r.admin(), AddressStoryParams { index: 0 })
        .unwrap();
    let queued = story.queued.unwrap();
    assert_eq!(
        (queued.rule.as_str(), queued.checked_at, queued.dropped),
        ("spam", Some(T0 + HOUR + DAY), false)
    );
    // The lowest goes first.
    let inv = r.create(1_000);
    assert_eq!(inv.address, address(&r, 0));
    let row = r.svc.db.get(&inv.id).unwrap().unwrap();
    assert_eq!((row.recycled_from.as_deref(), row.prior_txids.len()), (Some("s0"), 0));
    let story = r
        .svc
        .get_address_story(&r.admin(), AddressStoryParams { index: 0 })
        .unwrap();
    assert_eq!(story.invoices.len(), 2);
    assert_eq!(
        (
            story.invoices[0].id.as_str(),
            story.invoices[0].status,
            story.invoices[1].recycled_from.as_deref()
        ),
        ("s0", Status::Expired, Some("s0"))
    );
    assert!(story.queued.is_none());
    assert_eq!(r.svc.get_address_recycling(&r.admin()).unwrap().counts.handed_out, 1);
}

#[tokio::test]
async fn an_address_with_a_payment_is_never_handed_out_again() {
    let r = rig(|_| {}).await;
    for id in ["s0", "s1", "s2"] {
        spam(&r, id);
    }
    // They expire unpaid while watched; past the grace, no longer watched, s0
    // is paid and s1's history becomes too long to read.
    r.set_now(T0 + HOUR + 1);
    r.svc.poll_once().await.unwrap();
    r.set_now(T0 + HOUR + DAY + 1);
    r.fake.pay(&script(&r, 0), 1_000, 0);
    let long: Vec<(String, i64)> = (0..=MAX_HISTORY).map(|i| (format!("{i:064x}"), 10)).collect();
    r.fake.set(|s| s.history.insert(scripthash(&script(&r, 1)), long));
    r.svc.poll_once().await.unwrap();
    let counts = r.svc.get_address_recycling(&r.admin()).unwrap().counts;
    assert_eq!((counts.queued, counts.armed, counts.dropped), (1, 1, 2));
    assert_eq!(r.create(1_000).address, address(&r, 2));
    let log = r.svc.db.audit_recent(10).unwrap();
    assert!(
        log.iter()
            .any(|a| a.actor == "poller" && a.action == "recycle_drop" && a.detail == "index 0, first given to s0"),
        "{log:?}"
    );
}

#[tokio::test]
async fn nothing_is_taken_while_the_chain_cannot_be_read() {
    let r = rig(|_| {}).await;
    spam(&r, "s0");
    r.set_now(T0 + HOUR + DAY + 1);
    r.svc.poll_once().await.unwrap();
    assert!(r.svc.recycled_take().is_some());
    // A poll that reaches the chain but cannot look at the queue.
    r.fake
        .set(|s| s.error_on.insert("blockchain.scripthash.get_history".into()));
    r.svc.poll_once().await.unwrap();
    assert!(r.svc.recycled_take().is_none());
    // A poll that fails as a whole.
    r.fake.set(|s| {
        s.error_on.clear();
        s.error_on.insert("blockchain.headers.subscribe".into());
    });
    assert!(r.svc.poll_once().await.is_err());
    assert!(r.svc.recycled_take().is_none());
    assert_eq!(r.create(1_000).address, address(&r, 1), "a fresh address meanwhile");
    r.fake.set(|s| s.error_on.clear());
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.create(1_000).address, address(&r, 0));
}

#[tokio::test]
async fn every_unpaid_address_waits_the_quarantine() {
    let r = rig(|c| {
        c.recycle.spam = false;
        c.recycle.unpaid = true;
    })
    .await;
    spam(&r, "s0");
    // An hour of expiry, a day of grace, 7 days of quarantine.
    r.set_now(T0 + HOUR + 8 * DAY - 1);
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.create(1_000).address, address(&r, 1));
    r.set_now(T0 + HOUR + 8 * DAY);
    r.svc.poll_once().await.unwrap();
    let story = r
        .svc
        .get_address_story(&r.admin(), AddressStoryParams { index: 0 })
        .unwrap();
    assert_eq!(story.queued.unwrap().rule, "unpaid");
    assert_eq!(r.create(1_000).address, address(&r, 0));
}

#[tokio::test]
async fn the_recycling_tools() {
    let r = rig(|_| {}).await;
    let v = r.svc.get_address_recycling(&r.admin()).unwrap();
    assert_eq!(v.settings, v.defaults);
    assert!(v.settings.spam && !v.settings.unpaid);
    let set = |p: UpdateRecyclingParams| r.svc.update_address_recycling(&r.admin(), p);
    let e = set(UpdateRecyclingParams {
        unpaid: Some(true),
        ..Default::default()
    })
    .unwrap_err();
    assert!(e.to_string().contains(UNPAID_ACK), "{e}");
    let v = set(UpdateRecyclingParams {
        unpaid: Some(true),
        acknowledge: Some(UNPAID_ACK.into()),
        ..Default::default()
    })
    .unwrap();
    assert!(v.settings.spam && v.settings.unpaid);
    let v = set(UpdateRecyclingParams {
        spam: Some(false),
        ..Default::default()
    })
    .unwrap();
    assert!(!v.settings.spam && v.settings.unpaid, "the earlier change stays");
    let last = &r.svc.db.audit_recent(1).unwrap()[0];
    assert_eq!(
        (last.action.as_str(), last.detail.as_str()),
        ("update_address_recycling", "spam on -> off, every unpaid on -> on")
    );
    let empty = r
        .svc
        .get_address_story(&r.admin(), AddressStoryParams { index: 9 })
        .unwrap();
    assert!(empty.invoices.is_empty() && empty.queued.is_none());
}

#[tokio::test]
async fn stored_recycling_settings_are_used_at_start() {
    use crate::service::Service;
    let r = rig(|_| {}).await;
    let restart = |r: &Rig| {
        let db = Db::open_in_memory().unwrap();
        if let Some(v) = r.svc.db.meta_get(META_RECYCLE_SETTINGS).unwrap() {
            db.meta_set(META_RECYCLE_SETTINGS, Some(&v)).unwrap();
        }
        let wallet = crate::wallet::Wallet::new(&r.svc.cfg.xpub, r.svc.cfg.network).unwrap();
        let chain = std::sync::Arc::new(r.fake.client());
        let clock: crate::service::Clock = std::sync::Arc::new(|| T0);
        Service::new(r.svc.cfg.clone(), db, wallet, chain, clock, "s".into()).unwrap()
    };
    r.svc
        .update_address_recycling(
            &r.admin(),
            UpdateRecyclingParams {
                spam: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!restart(&r).recycle_settings().spam);
    // A stored value that cannot be read is not applied.
    r.svc.db.meta_set(META_RECYCLE_SETTINGS, Some("not json")).unwrap();
    assert_eq!(restart(&r).recycle_settings(), r.svc.cfg.recycle);
    assert_eq!(r.svc.stored_recycle_patch(), RecyclePatch::default());
}
