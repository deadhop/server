//! The gap limit a wallet on deadhop's account needs. Every invoice takes a
//! new address, paid or not, and a wallet stops looking after a run of unused
//! addresses (its gap limit, usually 20). From the addresses that were paid,
//! the service works out the smallest gap limit that still finds every one it
//! handed out (`get_address_gap`, operators only).
//!
//! A wallet that has found a used address at `p` looks at `p+1 … p+G`, so it
//! finds the next used one, `k`, when `k − p ≤ G`. The answer is the largest
//! such step, counting from −1 and treating the next address to hand out as
//! if it were used, so the wallet also watches every address handed out after
//! the last paid one. Everything that is uncertain errs on the safe side:
//!
//! - only confirmed payments make an address used (an unconfirmed one can
//!   still disappear);
//! - a payment the service never saw (one that came after the late-payment
//!   grace) only adds a used address, which splits a run, so the number is
//!   never too low for the addresses handed out so far;
//! - after a wipe nothing is known to be paid, and the answer is every
//!   address handed out, plus one.
//!
//! It is a tool of its own, not fields of `get_metrics`: released dashboards
//! read those strictly.

use rmcp::schemars::{self, JsonSchema};
use serde::Serialize;

use crate::db::PaidSpread;
use crate::error::Result;
use crate::service::{Caller, Service};

/// Result of `get_address_gap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AddressGap {
    /// Addresses handed out so far: indices 0 up to this number, not included.
    pub addresses_created: u32,
    /// Addresses (indices) with a confirmed payment to an invoice.
    pub paid_addresses: u32,
    /// The highest of those; null until a payment confirms.
    pub last_paid_index: Option<u32>,
    /// The smallest gap limit with which a wallet on this account finds every
    /// address handed out so far, the last paid one and every one after it.
    /// Each new invoice can raise it by one.
    pub gap_limit_needed: u32,
}

/// The answer for `addresses_created` addresses, of which `paid` were paid.
pub fn address_gap(addresses_created: u32, paid: PaidSpread) -> AddressGap {
    // From the last paid address (or from −1) to the next one to hand out.
    let to_next = i64::from(addresses_created) - paid.last.map_or(-1, i64::from);
    let needed = i64::from(paid.widest).max(to_next);
    AddressGap {
        addresses_created,
        paid_addresses: paid.count,
        last_paid_index: paid.last,
        gap_limit_needed: u32::try_from(needed).unwrap_or(u32::MAX),
    }
}

impl Service {
    /// The gap limit a wallet on this account needs (operators only).
    pub fn get_address_gap(&self, caller: &Caller) -> Result<AddressGap> {
        self.read_only(caller)?;
        Ok(address_gap(self.db.next_index()?, self.db.paid_spread()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, NewInvoice, Status};
    use crate::service::tests::{public, rig, T0};

    /// `n` invoices, the ones at `paid` confirmed.
    fn db_with(n: u32, paid: &[u32]) -> Db {
        let db = Db::open_in_memory().unwrap();
        for i in 0..n {
            let id = format!("i{i}");
            let new = NewInvoice {
                id: &id,
                amount_sat: 1_000,
                memo: "",
                created_at: 1,
                expires_at: 2,
                creator: "c",
                key: "invoices",
                before_height: None,
                under_shield: false,
            };
            db.insert(&new, &|i| Ok(format!("addr{i}"))).unwrap();
        }
        for i in paid {
            db.update(&format!("i{i}"), Status::Confirmed, 1_000, 1_000, Some(3))
                .unwrap();
        }
        db
    }

    fn needed(db: &Db) -> AddressGap {
        address_gap(db.next_index().unwrap(), db.paid_spread().unwrap())
    }

    #[test]
    fn the_gap_a_wallet_needs() {
        // (addresses handed out, paid ones, gap limit needed)
        let cases: [(u32, &[u32], u32); 5] = [
            (0, &[], 1),
            // 30 customers walk away, the 31st pays.
            (31, &[30], 31),
            (50, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 41),
            (100, &[5, 60, 61], 55),
            (40, &[39], 40),
        ];
        for (n, paid, want) in cases {
            let g = needed(&db_with(n, paid));
            assert_eq!(g.gap_limit_needed, want, "{n} addresses, paid {paid:?}");
            assert_eq!(g.addresses_created, n);
            assert_eq!(g.paid_addresses as usize, paid.len());
            assert_eq!(g.last_paid_index, paid.last().copied());
        }
    }

    #[test]
    fn a_reused_address_counts_once() {
        let db = db_with(100, &[5, 60, 61]);
        // A second invoice on address 60 (the address pool), paid too.
        db.execute_raw("UPDATE invoices SET idx = 60, status = 'confirmed', confirmed_sat = 7 WHERE id = 'i99'");
        let g = needed(&db);
        assert_eq!((g.paid_addresses, g.gap_limit_needed), (3, 55));
        // The next address to hand out is 100, so 39 are watched after 61.
        assert_eq!(g.last_paid_index, Some(61));
    }

    #[test]
    fn only_confirmed_payments_make_an_address_used() {
        let db = db_with(31, &[]);
        db.update("i10", Status::Detected, 1_000, 0, None).unwrap();
        db.update("i30", Status::Expired, 0, 0, None).unwrap();
        assert_eq!(needed(&db).gap_limit_needed, 32, "nothing is known to be paid");
        db.update("i10", Status::Confirmed, 1_000, 1_000, Some(3)).unwrap();
        assert_eq!(needed(&db).gap_limit_needed, 21);
    }

    #[test]
    fn a_payment_the_service_missed_never_raises_it() {
        // Any extra used address only splits a run.
        let base = needed(&db_with(100, &[5, 60, 61])).gap_limit_needed;
        for extra in [0, 4, 30, 62, 80, 99] {
            let mut paid = vec![5, 60, 61, extra];
            paid.sort_unstable();
            paid.dedup();
            assert!(needed(&db_with(100, &paid)).gap_limit_needed <= base, "paid at {extra}");
        }
    }

    #[test]
    fn a_number_out_of_range_saturates() {
        let g = address_gap(
            u32::MAX,
            PaidSpread {
                count: 0,
                last: None,
                widest: 0,
            },
        );
        assert_eq!(g.gap_limit_needed, u32::MAX);
    }

    #[tokio::test]
    async fn operators_only() {
        let r = rig(|_| {}).await;
        let stranger = public(&nostr_sdk::Keys::generate(), 4, T0);
        assert_eq!(r.svc.get_address_gap(&stranger).unwrap_err().code(), "unauthorized");
        r.create(1_000);
        r.create(2_000);
        let g = r.svc.get_address_gap(&r.admin()).unwrap();
        assert_eq!(
            g,
            AddressGap {
                addresses_created: 2,
                paid_addresses: 0,
                last_paid_index: None,
                gap_limit_needed: 3,
            }
        );
    }
}
