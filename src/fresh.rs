//! Addresses shared with another wallet. When a wallet watches the same
//! account as deadhop, both hand out its addresses and neither knows which the
//! other gave out, so the wallet's own payments can land on an invoice's
//! address. Two defences, neither of which replaces an account used only by
//! deadhop:
//!
//! - an invoice ignores payments confirmed well before it was made (an
//!   account that was in use before deadhop got it);
//! - now and then, the next addresses deadhop will hand out are looked up: a
//!   payment there came from somewhere else, and the privacy audit says so.

use crate::db::InvoiceRow;
use crate::electrum::Payment;
use crate::error::Result;
use crate::privacy::{PrivacyAudit, PrivacyCheck};
use crate::service::Service;

/// Blocks below the tip an invoice still counts payments from. A payment made
/// after the invoice can be mined into a block that replaces the tip, so the
/// cut stays this far below it.
pub const REORG_MARGIN: u32 = 6;
/// How many of the next addresses are looked up.
pub const AHEAD: u32 = 20;
/// How often they are looked up again.
pub const AHEAD_EVERY_SECS: u64 = 3_600;
/// Points the privacy audit takes off when another wallet uses the account.
pub const SHARED_POINTS: u32 = 15;

/// The last look at the next addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AheadCheck {
    pub at: u64,
    /// The first index looked at: the next one deadhop hands out.
    pub from: u32,
    /// Indices among the next [`AHEAD`] that already have payments.
    pub used: Vec<u32>,
}

/// The `before_height` of an invoice made while the chain tip is `tip`.
pub fn before_height(tip: Option<u32>) -> Option<u32> {
    tip?.checked_sub(REORG_MARGIN)
}

/// Whether a payment to an invoice's address counts for that invoice: not one
/// an earlier invoice on a pooled address had, and not one confirmed before
/// the invoice was made.
pub fn counts(p: &Payment, inv: &InvoiceRow) -> bool {
    let earlier = matches!((inv.before_height, p.height), (Some(cut), Some(h)) if h <= cut);
    !earlier && !inv.prior_txids.contains(&p.txid)
}

impl Service {
    /// The chain tip the poller saw last.
    pub(crate) fn last_tip(&self) -> Option<u32> {
        self.chain_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tip
    }

    /// Look up the next [`AHEAD`] addresses, unless that was done in the last
    /// [`AHEAD_EVERY_SECS`].
    pub(crate) async fn check_ahead(&self) -> Result<()> {
        let now = (self.clock)();
        let due = self
            .ahead
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_none_or(|a| now >= a.at + AHEAD_EVERY_SECS);
        if !due {
            return Ok(());
        }
        let from = self.db.next_index()?;
        let mut scripts = Vec::new();
        for index in from..from.saturating_add(AHEAD) {
            scripts.push(self.wallet.address(index)?.script_pubkey());
        }
        let snap = self.chain.snapshot(&scripts).await?;
        let mut used = Vec::new();
        for (index, outcome) in (from..).zip(&snap.payments) {
            // A history the backend will not send (too long) is not a fresh address either.
            if outcome.as_ref().map_or(true, |p| !p.is_empty()) {
                used.push(index);
            }
        }
        if !used.is_empty() {
            tracing::warn!(
                from,
                used = ?used,
                "addresses deadhop has not handed out yet already have payments: another wallet uses this \
                 account, and its payments can count toward invoices. Give deadhop an account of its own"
            );
        }
        *self.ahead.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(AheadCheck { at: now, from, used });
        Ok(())
    }

    /// The privacy audit's finding about the account, once it was looked at.
    pub(crate) fn account_finding(&self) -> Option<PrivacyCheck> {
        let a = self
            .ahead
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        let range = format!("addresses checked   {} to {}", a.from, a.from + AHEAD - 1);
        Some(if a.used.is_empty() {
            PrivacyCheck {
                id: "account_shared".into(),
                area: "exposure".into(),
                title: "No other wallet hands out these addresses".into(),
                result: "pass".into(),
                points: 0,
                summary: format!(
                    "None of the next {AHEAD} addresses deadhop will hand out has received a payment, so no other \
                     wallet seems to be using this account."
                ),
                evidence: vec![range, "with payments   0".into()],
                fix: None,
            }
        } else {
            let mut evidence = vec![range, format!("with payments   {}", a.used.len())];
            evidence.extend(a.used.iter().take(18).map(|i| format!("index {i}   has payments")));
            PrivacyCheck {
                id: "account_shared".into(),
                area: "exposure".into(),
                title: "Another wallet uses this account".into(),
                result: "to_fix".into(),
                points: SHARED_POINTS,
                summary: format!(
                    "{} of the next {AHEAD} addresses deadhop will hand out already have payments. Another wallet \
                     hands out addresses from this account too: its payments can count toward invoices, and \
                     this server sees that wallet's history.",
                    a.used.len()
                ),
                evidence,
                fix: Some(
                    "Give deadhop an account used for nothing else (a new account or a new wallet). A database \
                     keeps the key it started with, so the new key needs a new data directory."
                        .into(),
                ),
            }
        })
    }
}

/// Add the account finding to an audit, scored as the audit scores its own.
pub fn with_account(mut audit: PrivacyAudit, finding: Option<PrivacyCheck>) -> PrivacyAudit {
    if let Some(c) = finding {
        audit.score = audit.score.saturating_sub(c.points);
        audit.checked += 1;
        audit.total += 1;
        audit.checks.push(c);
    }
    audit
}
