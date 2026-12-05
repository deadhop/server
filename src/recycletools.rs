//! The operator tools of address recycling: `get_address_recycling`,
//! `update_address_recycling` and `get_address_story`. They are tools of their
//! own, so a dashboard older than the server keeps working, and a newer one
//! leaves recycling out on an older server.

use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::db::{RecycleCounts, Status};
use crate::error::{Error, Result};
use crate::recycle::{RecyclePatch, RecycleSettings, UNPAID_ACK};
use crate::service::{Caller, Service};

/// Result of `get_address_recycling` and `update_address_recycling`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RecycleView {
    /// The settings in effect.
    pub settings: RecycleSettings,
    /// The environment's settings.
    pub defaults: RecycleSettings,
    pub counts: RecycleCounts,
}

/// Turn either rule on or off.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRecyclingParams {
    /// Recycle the addresses of invoices made while the shield was up, never paid.
    #[serde(default)]
    pub spam: Option<bool>,
    /// Recycle the address of any invoice never paid, after the quarantine.
    #[serde(default)]
    pub unpaid: Option<bool>,
    /// Needed to turn `unpaid` on: "late-payments-may-count-for-later-orders".
    #[serde(default)]
    pub acknowledge: Option<String>,
}

/// Which address to tell the story of.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressStoryParams {
    /// The address's derivation index.
    pub index: u32,
}

/// One invoice an address was given to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StoryInvoice {
    pub id: String,
    pub amount_sat: u64,
    pub status: Status,
    pub received_sat: u64,
    pub created_at: u64,
    pub expires_at: u64,
    /// The invoice that had the address before this one, when it was recycled.
    pub recycled_from: Option<String>,
}

/// The address's place in the recycling queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct QueuedView {
    /// `spam` or `unpaid`: the rule that queued it.
    pub rule: String,
    /// When it was last found without history.
    pub checked_at: Option<u64>,
    /// It got a payment while waiting: it is never handed out again.
    pub dropped: bool,
}

/// Result of `get_address_story`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AddressStory {
    /// Every invoice the address was given to, oldest first.
    pub invoices: Vec<StoryInvoice>,
    /// Its place in the recycling queue, if it is there.
    pub queued: Option<QueuedView>,
}

impl Service {
    fn recycle_view(&self) -> Result<RecycleView> {
        Ok(RecycleView {
            settings: self.recycle_settings(),
            defaults: self.cfg.recycle,
            counts: self.db.recycle_counts(self.recycle_checked_at())?,
        })
    }

    /// The recycling settings and how it went (operators only).
    pub fn get_address_recycling(&self, caller: &Caller) -> Result<RecycleView> {
        self.read_only(caller)?;
        self.recycle_view()
    }

    /// Turn either rule on or off; every unpaid address needs the acknowledgement.
    pub fn update_address_recycling(&self, caller: &Caller, p: UpdateRecyclingParams) -> Result<RecycleView> {
        let actor = self.admit_change(caller)?;
        if p.unpaid == Some(true) && p.acknowledge.as_deref() != Some(UNPAID_ACK) {
            return Err(Error::InvalidParams(format!(
                "recycling every unpaid address means a payment more than the grace and the quarantine late \
                 counts toward a later invoice; to turn it on anyway, send acknowledge: \"{UNPAID_ACK}\""
            )));
        }
        let before = self.recycle_settings();
        let patch = self.stored_recycle_patch().merge(&RecyclePatch {
            spam: p.spam,
            unpaid: p.unpaid,
        });
        self.store_recycle_patch(&patch)?;
        let after = self.recycle_settings();
        let onoff = |b: bool| if b { "on" } else { "off" };
        let detail = format!(
            "spam {} -> {}, every unpaid {} -> {}",
            onoff(before.spam),
            onoff(after.spam),
            onoff(before.unpaid),
            onoff(after.unpaid)
        );
        self.record(&actor, "update_address_recycling", &detail)?;
        self.recycle_view()
    }

    /// Every invoice an address was given to, and its place in the queue
    /// (operators only).
    pub fn get_address_story(&self, caller: &Caller, p: AddressStoryParams) -> Result<AddressStory> {
        self.read_only(caller)?;
        let (rows, queued) = self.db.address_story(p.index)?;
        Ok(AddressStory {
            invoices: rows
                .into_iter()
                .map(|r| StoryInvoice {
                    id: r.id,
                    amount_sat: r.amount_sat,
                    status: r.status,
                    received_sat: r.received_sat,
                    created_at: r.created_at,
                    expires_at: r.expires_at,
                    recycled_from: r.recycled_from,
                })
                .collect(),
            queued: queued.map(|(rule, checked_at, dropped)| QueuedView {
                rule,
                checked_at,
                dropped,
            }),
        })
    }
}
