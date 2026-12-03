//! The spam shield, challenges and the address pool as the service runs them.

use nostr_sdk::Keys;

use crate::challenge::{work_ok, Challenge, ChallengeAnswer, ShieldKey, Token};
use crate::error::{Error, Result};
use crate::service::tests::{public, rig, Rig, T0};
use crate::service::{CreateInvoiceParams, Invoice, META_SHIELD_SETTINGS, META_SHIELD_STATE, POOL_MAX_PAYMENTS};
use crate::shield::{Outcome, State};
use crate::shieldsettings::{Mode, PuzzleKind, ShieldPatch, POOL_ACK};
use crate::shieldtools::{Hold, UpdateAddressPoolParams, UpdateShieldParams};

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
    match r {
        Err(Error::Challenge(c)) => *c,
        other => panic!("expected a challenge, got {other:?}"),
    }
}

/// Work of `bits` on `token`, as a client sends it.
fn work(token: &str, bits: u8) -> String {
    let n = (0u64..).find(|n| work_ok(token, *n, bits)).unwrap();
    format!("{n:x}")
}

/// A rig whose shield key the test knows, with light work so tests run fast.
async fn shielded(tweak: impl FnOnce(&mut crate::config::Config)) -> (Rig, ShieldKey) {
    let r = rig(|c| {
        c.shield.work_bits = 12;
        tweak(c);
    })
    .await;
    let key = ShieldKey::generate();
    r.svc.set_shield_key(key.clone());
    (r, key)
}

/// The right answer to a challenge's puzzle, read with the server's key.
fn answer(c: &Challenge, key: &ShieldKey) -> String {
    let t = Token::decode(&c.token, key).unwrap();
    let kind = crate::puzzle::Kind::from_code(t.puzzle).unwrap();
    crate::puzzle::generate(kind, key.puzzle_seed(&t.id)).answer
}

fn counts(r: &Rig) -> crate::shield::Counts {
    r.svc.lock_shield().saved().counts
}

#[tokio::test]
async fn calm_and_under_the_limit_nothing_is_checked() {
    let (r, _) = shielded(|_| {}).await;
    let keys = Keys::generate();
    r.svc.create_invoice(&public(&keys, 4, T0), params(None)).unwrap();
    // An answer nobody asked for is ignored.
    let stray = ChallengeAnswer {
        token: "x".into(),
        nonce: "0".into(),
        answer: None,
    };
    r.svc
        .create_invoice(&public(&keys, 4, T0 + 1), params(Some(stray)))
        .unwrap();
    assert_eq!(counts(&r).challenged, 0);
}

#[tokio::test]
async fn past_the_global_limit_a_check_replaces_the_refusal() {
    let (r, key) = shielded(|c| c.rate_global_per_min = 1).await;
    r.svc
        .create_invoice(&public(&Keys::generate(), 4, T0), params(None))
        .unwrap();
    let keys = Keys::generate();
    let first = public(&keys, 4, T0);
    let c = challenge_of(r.svc.create_invoice(&first, params(None)));
    assert_eq!((c.v, c.work_bits, c.retry), (1, Some(12), false));
    assert_eq!((c.pass_secs, c.pass_invoices), (600, 3));
    assert!(c.puzzle.is_some());
    // The event is used up: sending it again is a replay.
    assert_eq!(
        r.svc.create_invoice(&first, params(None)).unwrap_err().code(),
        "pow_rejected"
    );
    // The work route passes, and gives this key a pass of 3 invoices in all.
    let nonce = work(&c.token, 12);
    let ok = ChallengeAnswer {
        token: c.token.clone(),
        nonce,
        answer: None,
    };
    r.svc
        .create_invoice(&public(&keys, 4, T0 + 1), params(Some(ok.clone())))
        .unwrap();
    r.svc.create_invoice(&public(&keys, 4, T0 + 2), params(None)).unwrap();
    r.svc.create_invoice(&public(&keys, 4, T0 + 3), params(None)).unwrap();
    // The pass is used up; the spent token is no good either.
    let again = challenge_of(r.svc.create_invoice(&public(&keys, 4, T0 + 4), params(Some(ok))));
    assert!(again.retry);
    let c = counts(&r);
    assert_eq!((c.challenged, c.passed_work, c.wrong), (2, 1, 1));
    // The puzzle route passes too, with the right answer and its own work.
    let p = again.puzzle.clone().unwrap();
    let right = ChallengeAnswer {
        token: again.token.clone(),
        nonce: work(&again.token, p.work_bits),
        answer: Some(answer(&again, &key)),
    };
    r.svc
        .create_invoice(&public(&keys, 4, T0 + 5), params(Some(right)))
        .unwrap();
    assert_eq!(counts(&r).passed_puzzle, 1);
}

/// A fresh challenge for `k`, with its own request time.
fn fresh(r: &Rig, k: &Keys, t: &mut u64) -> Challenge {
    *t += 1;
    challenge_of(r.svc.create_invoice(&public(k, 4, *t), params(None)))
}

/// Send `a`; it must come back as a new challenge marked as a retry.
fn refused(r: &Rig, k: &Keys, t: &mut u64, a: ChallengeAnswer) {
    *t += 1;
    let c = challenge_of(r.svc.create_invoice(&public(k, 4, *t), params(Some(a))));
    assert!(c.retry);
}

fn not_enough_work(token: &str, bits: u8) -> String {
    let n = (0u64..).find(|n| !work_ok(token, *n, bits)).unwrap();
    format!("{n:x}")
}

#[tokio::test]
async fn every_way_an_answer_can_be_wrong() {
    let (r, key) = shielded(|c| c.shield.mode = Mode::Always).await;
    let (keys, other) = (Keys::generate(), Keys::generate());
    let t = &mut T0.clone();
    let answer_with = |token: &str, nonce: String, answer: Option<String>| ChallengeAnswer {
        token: token.to_string(),
        nonce,
        answer,
    };
    // Not a token at all.
    refused(&r, &keys, t, answer_with("nope", "0".into(), None));
    // Another key's token.
    let c = fresh(&r, &other, t);
    refused(&r, &keys, t, answer_with(&c.token, work(&c.token, 12), None));
    // A bad nonce, then not enough work.
    let c = fresh(&r, &keys, t);
    refused(&r, &keys, t, answer_with(&c.token, "XYZ".into(), None));
    let c = fresh(&r, &keys, t);
    refused(&r, &keys, t, answer_with(&c.token, not_enough_work(&c.token, 12), None));
    // A wrong answer with enough work, and a right one without.
    let c = fresh(&r, &keys, t);
    let bits = c.puzzle.as_ref().unwrap().work_bits;
    refused(
        &r,
        &keys,
        t,
        answer_with(&c.token, work(&c.token, bits), Some("wrong!".into())),
    );
    let c = fresh(&r, &keys, t);
    let right = answer(&c, &key);
    let bits = c.puzzle.as_ref().unwrap().work_bits;
    refused(
        &r,
        &keys,
        t,
        answer_with(&c.token, not_enough_work(&c.token, bits), Some(right)),
    );
    // Expired.
    let c = fresh(&r, &keys, t);
    *t = T0 + 1_000;
    r.set_now(*t);
    refused(&r, &keys, t, answer_with(&c.token, work(&c.token, 12), None));
    assert_eq!(counts(&r).wrong, 7);
}

#[tokio::test]
async fn routes_the_operator_turned_off() {
    // No work route: an answer without one fails, and puzzles are priced as if it were at 24.
    let (r, key) = shielded(|c| {
        c.shield.mode = Mode::Always;
        c.shield.work_bits = 0;
        c.shield.puzzles = vec![PuzzleKind::Count];
        c.shield.random = false;
    })
    .await;
    let keys = Keys::generate();
    let c = challenge_of(r.svc.create_invoice(&public(&keys, 4, T0), params(None)));
    assert_eq!(c.work_bits, None);
    let p = c.puzzle.clone().unwrap();
    // The rig's events carry only 4 bits, so the guessing bound binds: 21, not 24 - 4.
    assert_eq!((p.kind, p.work_bits), ("count", 21));
    let no_route = ChallengeAnswer {
        token: c.token.clone(),
        nonce: "0".into(),
        answer: None,
    };
    let c2 = challenge_of(r.svc.create_invoice(&public(&keys, 4, T0 + 1), params(Some(no_route))));
    assert!(c2.retry);
    let _ = key;
    // No puzzles: a challenge with the work route only, and an answer has nothing to answer.
    let (r, _) = shielded(|c| {
        c.shield.mode = Mode::Always;
        c.shield.puzzles = Vec::new();
        c.shield.pass_secs = 0;
    })
    .await;
    let c = challenge_of(r.svc.create_invoice(&public(&keys, 4, T0), params(None)));
    assert!(c.puzzle.is_none());
    let guess = ChallengeAnswer {
        token: c.token.clone(),
        nonce: work(&c.token, 12),
        answer: Some("1".into()),
    };
    let c = challenge_of(r.svc.create_invoice(&public(&keys, 4, T0 + 1), params(Some(guess))));
    // Work alone passes; with no pass, the next request is checked again.
    let ok = ChallengeAnswer {
        token: c.token.clone(),
        nonce: work(&c.token, 12),
        answer: None,
    };
    r.svc
        .create_invoice(&public(&keys, 4, T0 + 2), params(Some(ok)))
        .unwrap();
    challenge_of(r.svc.create_invoice(&public(&keys, 4, T0 + 3), params(None)));
}

#[tokio::test]
async fn holds_modes_operators_and_the_backstop() {
    let (r, _) = shielded(|_| {}).await;
    let keys = Keys::generate();
    // Held up: checked. Held down: not, even past the limit.
    let hold = |up| UpdateShieldParams {
        hold: Some(Hold { up, for_secs: 600 }),
        ..Default::default()
    };
    r.svc.update_shield(&r.admin(), hold(true)).unwrap();
    challenge_of(r.svc.create_invoice(&public(&keys, 4, T0), params(None)));
    // Operators are never checked.
    r.create(5_000);
    r.svc.update_shield(&r.admin(), hold(false)).unwrap();
    r.svc.create_invoice(&public(&keys, 4, T0 + 1), params(None)).unwrap();
    // The backstop refuses outright, and counts it.
    let (r, _) = shielded(|c| c.max_open_invoices = 1).await;
    r.create(5_000);
    let e = r.svc.create_invoice(&public(&keys, 4, T0), params(None)).unwrap_err();
    assert_eq!(e.code(), "capacity");
    assert!(!matches!(e, Error::Challenge(_)), "no challenge at the backstop");
    assert_eq!(counts(&r).refused, 1);
}

#[tokio::test]
async fn the_shield_is_detected_saved_and_restored() {
    let (r, _) = shielded(|_| {}).await;
    // Enough watched invoices raise the shield at the next poll, and it is saved.
    let (r2, _) = shielded(|c| c.max_open_invoices = 4).await;
    r2.create(5_000);
    r2.create(5_000);
    r2.svc.poll_once().await.unwrap();
    let saved = r2.svc.db.meta_get(META_SHIELD_STATE).unwrap().unwrap();
    assert!(saved.contains("challenging"));
    assert_eq!(r2.svc.lock_shield().saved().state, State::Challenging);
    // A poll that changes nothing saves nothing new.
    r2.svc.db.meta_set(META_SHIELD_STATE, Some("{}")).unwrap();
    r2.svc.poll_once().await.unwrap();
    assert_eq!(r2.svc.db.meta_get(META_SHIELD_STATE).unwrap().unwrap(), "{}");
    // A database that fails makes the tick fail; the poll goes on to report it.
    r.svc.db.execute_raw("DROP TABLE invoices");
    assert!(r.svc.shield_tick().is_err());
    assert!(r.svc.poll_once().await.is_err());
    // Outcomes count into the same state the dashboard reads.
    r2.svc.lock_shield().count(Outcome::Refused);
    assert_eq!(counts(&r2).refused, 1);
}

#[tokio::test]
async fn stored_shield_settings_and_state_are_used_at_start() {
    use crate::service::Service;
    let r = rig(|_| {}).await;
    let restart = |r: &Rig| {
        let db = crate::db::Db::open_in_memory().unwrap();
        for k in [META_SHIELD_SETTINGS, META_SHIELD_STATE] {
            if let Some(v) = r.svc.db.meta_get(k).unwrap() {
                db.meta_set(k, Some(&v)).unwrap();
            }
        }
        let wallet = crate::wallet::Wallet::new(&r.svc.cfg.xpub, r.svc.cfg.network).unwrap();
        let chain = std::sync::Arc::new(r.fake.client());
        let clock: crate::service::Clock = std::sync::Arc::new(|| T0);
        Service::new(r.svc.cfg.clone(), db, wallet, chain, clock, "s".into()).unwrap()
    };
    r.svc
        .update_shield(
            &r.admin(),
            UpdateShieldParams {
                settings: Some(ShieldPatch {
                    mode: Some(Mode::Always),
                    ..Default::default()
                }),
                hold: Some(Hold {
                    up: false,
                    for_secs: 60,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let s = restart(&r);
    assert_eq!(s.shield_settings().mode, Mode::Always);
    assert!(s.lock_shield().saved().override_.is_some());
    // Stored settings that no longer validate, or cannot be read, are not applied.
    for bad in [r#"{"work_bits": 99}"#, "not json"] {
        r.svc.db.meta_set(META_SHIELD_SETTINGS, Some(bad)).unwrap();
        r.svc.db.meta_set(META_SHIELD_STATE, Some("not json")).unwrap();
        let s = restart(&r);
        assert_eq!(s.shield_settings(), r.svc.cfg.shield);
        assert_eq!(s.lock_shield().saved().state, State::Calm);
    }
}

#[tokio::test]
async fn shield_tools() {
    let r = rig(|_| {}).await;
    let stranger = public(&Keys::generate(), 4, T0);
    assert_eq!(r.svc.get_shield(&stranger).unwrap_err().code(), "unauthorized");
    let v = r.svc.get_shield(&r.admin()).unwrap();
    assert_eq!((v.status.state, v.pool.size, v.pool.stats.members), (State::Calm, 0, 0));
    assert_eq!(v.settings, v.defaults);
    // Settings change, merge, and reset (keeping the pool).
    let set = |p: ShieldPatch| UpdateShieldParams {
        settings: Some(p),
        ..Default::default()
    };
    r.svc
        .update_shield(
            &r.admin(),
            set(ShieldPatch {
                cooldown_secs: Some(120),
                ..Default::default()
            }),
        )
        .unwrap();
    let v = r
        .svc
        .update_shield(
            &r.admin(),
            set(ShieldPatch {
                pass_secs: Some(30),
                ..Default::default()
            }),
        )
        .unwrap();
    assert_eq!((v.settings.cooldown_secs, v.settings.pass_secs), (120, 30));
    let bad = r
        .svc
        .update_shield(
            &r.admin(),
            set(ShieldPatch {
                work_bits: Some(40),
                ..Default::default()
            }),
        )
        .unwrap_err();
    assert!(bad.to_string().contains("work_bits"), "{bad}");
    let pool = r
        .svc
        .update_shield(
            &r.admin(),
            set(ShieldPatch {
                address_pool: Some(9),
                ..Default::default()
            }),
        )
        .unwrap_err();
    assert!(pool.to_string().contains("update_address_pool"));
    // Holds: bounded, and released.
    let too_long = UpdateShieldParams {
        hold: Some(Hold {
            up: true,
            for_secs: 86_401,
        }),
        ..Default::default()
    };
    assert!(r
        .svc
        .update_shield(&r.admin(), too_long)
        .unwrap_err()
        .to_string()
        .contains("for_secs"));
    let up = UpdateShieldParams {
        hold: Some(Hold { up: true, for_secs: 60 }),
        ..Default::default()
    };
    assert_eq!(
        r.svc.update_shield(&r.admin(), up).unwrap().status.state,
        State::Challenging
    );
    let release = UpdateShieldParams {
        release_hold: true,
        ..Default::default()
    };
    assert_eq!(
        r.svc.update_shield(&r.admin(), release).unwrap().status.state,
        State::Calm
    );
    // The pool: only with the acknowledgement, within bounds; off needs nothing.
    let pool = |enabled, size, ack: Option<&str>| UpdateAddressPoolParams {
        enabled,
        size,
        acknowledge: ack.map(String::from),
    };
    let e = r
        .svc
        .update_address_pool(&r.admin(), pool(true, None, None))
        .unwrap_err();
    assert!(e.to_string().contains(POOL_ACK));
    let e = r
        .svc
        .update_address_pool(&r.admin(), pool(true, Some(4), Some(POOL_ACK)))
        .unwrap_err();
    assert!(e.to_string().contains("between 5 and 1000"));
    let v = r
        .svc
        .update_address_pool(&r.admin(), pool(true, None, Some(POOL_ACK)))
        .unwrap();
    assert_eq!(v.pool.size, 20);
    let reset = UpdateShieldParams {
        reset: true,
        ..Default::default()
    };
    let v = r.svc.update_shield(&r.admin(), reset).unwrap();
    assert_eq!((v.settings.cooldown_secs, v.pool.size), (1_800, 20));
    let v = r.svc.update_address_pool(&r.admin(), pool(false, None, None)).unwrap();
    assert_eq!(v.pool.size, 0);
    let log = r.svc.db.audit_recent(20).unwrap();
    let actions: Vec<&str> = log.iter().map(|a| a.action.as_str()).collect();
    for a in [
        "update_shield",
        "hold_shield",
        "release_shield_hold",
        "update_address_pool",
        "reset_shield",
    ] {
        assert!(actions.contains(&a), "{a} audited");
    }
    assert!(log.iter().any(|a| a.detail == "on, 20 addresses"));
    assert!(log.iter().any(|a| a.detail == "off"));
}

#[tokio::test]
async fn pooled_addresses_count_only_their_own_payments() {
    let r = rig(|c| {
        c.shield.address_pool = 5;
        c.late_grace_secs = 60;
    })
    .await;
    let a = r.create(10_000);
    let script = r.svc.wallet.script_for(&a.address).unwrap();
    r.fake.pay(&script, 10_000, 99);
    r.svc.poll_once().await.unwrap();
    // Paid and settled, then the grace passes: the poller records its history and frees it.
    r.set_now(T0 + 61);
    r.svc.poll_once().await.unwrap();
    let b = r.create(7_000);
    assert_eq!(b.address, a.address, "the same address, reused");
    r.svc.poll_once().await.unwrap();
    let row = r.svc.db.get(&b.id).unwrap().unwrap();
    assert_eq!(
        (row.received_sat, row.prior_txids.len()),
        (0, 1),
        "A's payment is not B's"
    );
    r.fake.pay(&script, 7_000, 0);
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.svc.db.get(&b.id).unwrap().unwrap().received_sat, 7_000);
    let stats = r.svc.db.pool_stats().unwrap();
    assert_eq!((stats.members, stats.busy, stats.reused), (1, 1, 1));
}

#[tokio::test]
async fn a_payment_while_an_address_sits_free_is_not_the_next_invoices() {
    let r = rig(|c| {
        c.shield.address_pool = 5;
        c.late_grace_secs = 0;
        c.default_expiry_secs = 60;
    })
    .await;
    let a = r.create(10_000);
    r.set_now(T0 + 61);
    r.svc.poll_once().await.unwrap();
    // Free now. Someone pays the old address; the next poll records it.
    let script = r.svc.wallet.script_for(&a.address).unwrap();
    r.fake.pay(&script, 10_000, 0);
    r.svc.poll_once().await.unwrap();
    let b = r.create(7_000);
    assert_eq!(b.address, a.address);
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.svc.db.get(&b.id).unwrap().unwrap().received_sat, 0);
}

#[tokio::test]
async fn a_pool_address_with_a_long_history_is_retired() {
    let r = rig(|c| {
        c.shield.address_pool = 5;
        c.late_grace_secs = 0;
        c.default_expiry_secs = 60;
    })
    .await;
    let a = r.create(10_000);
    let script = r.svc.wallet.script_for(&a.address).unwrap();
    for _ in 0..POOL_MAX_PAYMENTS {
        r.fake.pay(&script, 1, 99);
    }
    r.set_now(T0 + 61);
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.svc.db.pool_stats().unwrap().retired, 1);
    let b = r.create(7_000);
    assert_ne!(b.address, a.address);
}

#[tokio::test]
async fn nothing_is_freed_when_the_history_cannot_be_read() {
    let r = rig(|c| {
        c.shield.address_pool = 5;
        c.late_grace_secs = 0;
        c.default_expiry_secs = 60;
    })
    .await;
    r.create(10_000);
    // Expire it first, while the backend answers.
    r.set_now(T0 + 61);
    r.fake
        .set(|s| s.error_on.insert("blockchain.scripthash.get_history".into()));
    // The invoice is still watched until the next poll marks it expired.
    let _ = r.svc.poll_once().await;
    r.fake.set(|s| s.error_on.clear());
    r.svc.poll_once().await.unwrap();
    assert_eq!(r.svc.db.pool_stats().unwrap().busy, 0);
    // A failure while releasing is the poll's failure, and frees nothing.
    let r = rig(|c| {
        c.shield.address_pool = 5;
        c.late_grace_secs = 0;
        c.default_expiry_secs = 60;
    })
    .await;
    r.create(10_000);
    r.set_now(T0 + 61);
    r.svc.poll_once().await.unwrap();
    r.svc.db.execute_raw("UPDATE pool SET busy = 1");
    r.fake
        .set(|s| s.error_on.insert("blockchain.scripthash.get_history".into()));
    assert!(r.svc.poll_once().await.is_err());
    assert_eq!(r.svc.db.pool_stats().unwrap().busy, 1);
}

#[test]
#[should_panic(expected = "expected a challenge")]
fn a_refusal_is_not_a_challenge() {
    challenge_of(Err(Error::Capacity));
}

#[test]
fn a_challenge_travels_in_the_capacity_error() {
    let c = Challenge {
        v: 1,
        token: "t".into(),
        expires_at: 9,
        work_bits: Some(24),
        pass_secs: 600,
        pass_invoices: 3,
        retry: false,
        puzzle: None,
    };
    let e = crate::mcp::rpc_error(Error::Challenge(Box::new(c)));
    assert_eq!(e.code.0, -32005);
    let data = e.data.unwrap();
    assert_eq!(data["code"], "capacity");
    assert_eq!(data["challenge"]["work_bits"], 24);
    assert!(data["challenge"].get("puzzle").is_none());
    assert_eq!(e.message, "a check is needed: see data.challenge");
}
