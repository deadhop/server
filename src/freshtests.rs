//! Addresses shared with another wallet (see [`crate::fresh`]).

use std::sync::atomic::Ordering;

use crate::db::{InvoiceRow, Status};
use crate::electrum::{Payment, MAX_HISTORY};
use crate::fresh::{before_height, counts, AHEAD, AHEAD_EVERY_SECS, REORG_MARGIN, SHARED_POINTS};
use crate::service::tests::{rig, Rig, T0};
use crate::service::GetInvoiceParams;
use crate::wallet::scripthash;

fn payment(height: Option<u32>, txid: &str) -> Payment {
    Payment {
        value_sat: 1_000,
        height,
        txid: txid.into(),
    }
}

fn row(before_height: Option<u32>, prior: &[&str]) -> InvoiceRow {
    InvoiceRow {
        id: "i".into(),
        index: 0,
        address: "a".into(),
        amount_sat: 1,
        memo: String::new(),
        status: Status::Pending,
        received_sat: 0,
        confirmed_sat: 0,
        created_at: T0,
        expires_at: T0 + 1,
        settled_at: None,
        creator: "c".into(),
        key: "invoices".into(),
        seq: 1,
        prior_txids: prior.iter().map(|t| t.to_string()).collect(),
        before_height,
        under_shield: false,
        recycled_from: None,
    }
}

#[test]
fn the_cut_stays_a_few_blocks_below_the_tip() {
    assert_eq!(before_height(None), None);
    assert_eq!(before_height(Some(REORG_MARGIN - 1)), None);
    assert_eq!(before_height(Some(100)), Some(100 - REORG_MARGIN));
}

#[test]
fn only_payments_from_after_the_invoice_count() {
    let inv = row(Some(94), &["old"]);
    assert!(!counts(&payment(Some(94), "a"), &inv), "confirmed before the invoice");
    assert!(
        counts(&payment(Some(95), "b"), &inv),
        "a block that may have replaced the tip"
    );
    assert!(counts(&payment(None, "c"), &inv), "unconfirmed");
    assert!(
        !counts(&payment(None, "old"), &inv),
        "an earlier invoice's, on a pooled address"
    );
    // Invoices from before the rule count every payment.
    assert!(counts(&payment(Some(1), "d"), &row(None, &[])));
}

fn script_at(r: &Rig, index: u32) -> bitcoin::ScriptBuf {
    r.svc.wallet.address(index).unwrap().script_pubkey()
}

#[tokio::test]
async fn a_payment_made_before_the_invoice_never_counts_for_it() {
    let r = rig(|_| {}).await;
    // Another wallet on the account was paid at index 0 long ago.
    r.fake.pay(&script_at(&r, 0), 50_000, 40);
    r.svc.poll_once().await.unwrap(); // the poller learns the tip (100)
    let inv = r.create(20_000);
    assert_eq!(inv.address, r.svc.wallet.address(0).unwrap().to_string());
    r.svc.poll_once().await.unwrap();
    let got = r
        .svc
        .get_invoice(&r.admin(), GetInvoiceParams { id: inv.id.clone() })
        .unwrap();
    assert_eq!((got.status.as_str(), got.received_sat), ("pending", 0));

    // The customer's payment counts, even mined into a block at the old tip.
    r.fake.pay(&script_at(&r, 0), 20_000, 100);
    r.fake.set(|s| s.tip = 101);
    r.svc.poll_once().await.unwrap();
    let got = r.svc.get_invoice(&r.admin(), GetInvoiceParams { id: inv.id }).unwrap();
    assert_eq!((got.status.as_str(), got.received_sat), ("confirmed", 20_000));
}

#[tokio::test]
async fn an_invoice_made_before_the_first_poll_counts_every_payment() {
    let r = rig(|_| {}).await;
    r.fake.pay(&script_at(&r, 0), 20_000, 40);
    let inv = r.create(20_000);
    r.svc.poll_once().await.unwrap();
    let got = r.svc.get_invoice(&r.admin(), GetInvoiceParams { id: inv.id }).unwrap();
    assert_eq!(got.received_sat, 20_000);
}

#[tokio::test]
async fn the_audit_says_whether_another_wallet_uses_the_account() {
    let r = rig(|_| {}).await;
    let before = r.svc.privacy_audit(&r.admin()).await.unwrap();
    assert!(
        before.checks.iter().all(|c| c.id != "account_shared"),
        "not listed before the first look"
    );

    r.svc.poll_once().await.unwrap();
    let calm = r.svc.privacy_audit(&r.admin()).await.unwrap();
    let c = calm.checks.iter().find(|c| c.id == "account_shared").unwrap();
    assert_eq!((c.result.as_str(), c.points, c.area.as_str()), ("pass", 0, "exposure"));
    assert_eq!(c.evidence[0], format!("addresses checked   0 to {}", AHEAD - 1));
    assert_eq!((calm.score, calm.total), (before.score, before.total + 1));
    assert_eq!(calm.checked, before.checked + 1);

    // Another wallet hands out index 3 and is paid there; index 5's history is too long to read.
    r.fake.pay(&script_at(&r, 3), 7_000, 0);
    let spam: Vec<(String, i64)> = (0..=MAX_HISTORY).map(|i| (format!("{i:064x}"), 10)).collect();
    r.fake.set(|s| s.history.insert(scripthash(&script_at(&r, 5)), spam));
    // Not looked at again within the hour.
    r.now.fetch_add(AHEAD_EVERY_SECS - 1, Ordering::SeqCst);
    r.svc.poll_once().await.unwrap();
    let still = r.svc.privacy_audit(&r.admin()).await.unwrap();
    assert_eq!(still.score, calm.score);

    r.now.fetch_add(1, Ordering::SeqCst);
    r.svc.poll_once().await.unwrap();
    let shared = r.svc.privacy_audit(&r.admin()).await.unwrap();
    let c = shared.checks.iter().find(|c| c.id == "account_shared").unwrap();
    assert_eq!((c.result.as_str(), c.points), ("to_fix", SHARED_POINTS));
    assert_eq!(c.evidence[1..], ["with payments   3, 5"]);
    assert!(c.fix.as_deref().unwrap().contains("new data directory"));
    assert_eq!(shared.score, calm.score - SHARED_POINTS);
}

#[tokio::test]
async fn a_failed_look_ahead_leaves_the_poll_alone() {
    let r = rig(|_| {}).await;
    // No invoice: the poll asks only for the tip, the look ahead asks for histories.
    r.fake
        .set(|s| s.error_on.insert("blockchain.scripthash.get_history".into()));
    r.svc.poll_once().await.unwrap();
    assert!(r.svc.ahead.lock().unwrap().is_none());
    // Not asked again on the next poll, but an hour later.
    r.fake.set(|s| s.error_on.clear());
    r.svc.poll_once().await.unwrap();
    assert!(r.svc.ahead.lock().unwrap().is_none());
    r.now.fetch_add(AHEAD_EVERY_SECS, Ordering::SeqCst);
    r.svc.poll_once().await.unwrap();
    assert!(r.svc.ahead.lock().unwrap().is_some());
}
