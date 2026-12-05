//! Behaviour of the spam shield, checks, the address pool, the gap limit and recycling, written as
//! scenarios (`tests/features/*.feature`). The steps drive the real service
//! with a fake clock and a fake Electrum server.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use cucumber::{given, then, when, World};
use deadhop::challenge::{work_ok, Challenge, ChallengeAnswer, ShieldKey, Token};
use deadhop::config::Config;
use deadhop::db::Db;
use deadhop::error::Error;
use deadhop::service::{Caller, Clock, CreateInvoiceParams, GetInvoiceParams, Invoice, Service};
use deadhop::shield::{Counts, Saved, State};
use deadhop::shieldsettings::POOL_ACK;
use deadhop::shieldtools::UpdateAddressPoolParams;
use deadhop_common::wallet::Wallet;
use deadhop_electrum::testutil::FakeElectrum;
use nostr_sdk::{EventBuilder, Keys, Kind, Tag, Timestamp};

const T0: u64 = 1_700_000_000;
const SERVICE: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const TPUB: &str =
    "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
const GRACE: u64 = 600;

#[derive(World)]
#[world(init = Self::new)]
struct Shop {
    usual: Option<f64>,
    history: Option<u64>,
    mode: String,
    pool: u32,
    svc: Option<Arc<Service>>,
    fake: Option<FakeElectrum>,
    wallet: Wallet,
    now: Arc<AtomicU64>,
    key: ShieldKey,
    admin: Keys,
    customer: Keys,
    salt: u64,
    last: Option<Result<Invoice, Error>>,
    answer: Option<ChallengeAnswer>,
    paid: Option<Invoice>,
    newer: Option<Invoice>,
    refusal: Option<String>,
    /// Recycle every unpaid address (`DEADHOP_RECYCLE_UNPAID`).
    recycle_unpaid: bool,
    /// The invoice whose address may be recycled.
    first: Option<Invoice>,
}

impl fmt::Debug for Shop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shop")
            .field("mode", &self.mode)
            .field("pool", &self.pool)
            .field("now", &self.now)
            .field("last", &self.last)
            .finish()
    }
}

impl Shop {
    fn new() -> Shop {
        Shop {
            usual: None,
            history: None,
            mode: "auto".into(),
            pool: 0,
            svc: None,
            fake: None,
            wallet: Wallet::new(TPUB, bitcoin::Network::Regtest).unwrap(),
            now: Arc::new(AtomicU64::new(T0)),
            key: ShieldKey::generate(),
            admin: Keys::generate(),
            customer: Keys::generate(),
            salt: 0,
            last: None,
            answer: None,
            paid: None,
            newer: None,
            refusal: None,
            recycle_unpaid: false,
            first: None,
        }
    }

    /// The service, built at first use from what the `Given` steps set.
    async fn svc(&mut self) -> Arc<Service> {
        if let Some(s) = &self.svc {
            return s.clone();
        }
        let fake = FakeElectrum::start().await;
        let pool = self.pool.to_string();
        let env = [
            ("DEADHOP_RELAYS", "ws://127.0.0.1:7777".to_string()),
            ("DEADHOP_ELECTRUM", "127.0.0.1:50001".to_string()),
            ("DEADHOP_XPUB", TPUB.to_string()),
            ("DEADHOP_NETWORK", "regtest".to_string()),
            ("DEADHOP_ADMINS", self.admin.public_key().to_hex()),
            ("DEADHOP_PUBLIC_INVOICING", "true".to_string()),
            ("DEADHOP_POW_BITS", "4".to_string()),
            ("DEADHOP_LATE_GRACE_SECS", GRACE.to_string()),
            ("DEADHOP_SHIELD", self.mode.clone()),
            ("DEADHOP_SHIELD_WORK_BITS", "16".to_string()),
            ("DEADHOP_ADDRESS_POOL", pool),
            ("DEADHOP_ADDRESS_POOL_ACK", POOL_ACK.to_string()),
            ("DEADHOP_RECYCLE_UNPAID", self.recycle_unpaid.to_string()),
            ("DEADHOP_RECYCLE_UNPAID_ACK", deadhop::recycle::UNPAID_ACK.to_string()),
        ];
        let cfg = Config::from_lookup(|k| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())).unwrap();
        let db = Db::open_in_memory().unwrap();
        if let Some(per_hour) = self.history {
            // A week of invoices from before the upgrade, and no shield state yet.
            let n = per_hour * 168;
            for i in 0..n {
                let id = format!("{i:032x}");
                let at = T0 - 7 * 86_400 + i * 7 * 86_400 / n;
                let new = deadhop::db::NewInvoice {
                    id: &id,
                    amount_sat: 5_000,
                    memo: "",
                    created_at: at,
                    expires_at: at + 3_600,
                    creator: "past",
                    key: "invoices",
                    before_height: None,
                    under_shield: false,
                };
                db.insert(&new, &|i| Ok(format!("addr{i}"))).unwrap();
                // Long over: the poller marked them expired then.
                db.update(&id, deadhop::db::Status::Expired, 0, 0, None).unwrap();
            }
        }
        if let Some(per_hour) = self.usual {
            let saved = Saved {
                baseline: per_hour,
                baseline_unpaid: 0.4,
                state: State::Calm,
                since: T0,
                quiet_since: None,
                level: 0,
                override_: None,
                counts: Counts::default(),
            };
            db.meta_set("shield_state", Some(&serde_json::to_string(&saved).unwrap()))
                .unwrap();
        }
        let n = self.now.clone();
        let clock: Clock = Arc::new(move || n.load(Ordering::SeqCst));
        let wallet = deadhop::wallet::Wallet::new(TPUB, bitcoin::Network::Regtest).unwrap();
        let svc = Arc::new(Service::new(cfg, db, wallet, Arc::new(fake.client()), clock, SERVICE.into()).unwrap());
        svc.set_shield_key(self.key.clone());
        self.fake = Some(fake);
        self.svc = Some(svc.clone());
        svc
    }

    fn t(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn caller(&mut self, keys: &Keys, bits: u8) -> Caller {
        self.salt += 1;
        let event = EventBuilder::new(
            Kind::Custom(deadhop::pow::CTXVM_KIND),
            format!("{{\"n\":{}}}", self.salt),
        )
        .tag(Tag::parse(["p", SERVICE]).unwrap())
        .custom_created_at(Timestamp::from(self.t()))
        .pow(bits)
        .sign_with_keys(keys)
        .unwrap();
        Caller {
            pubkey: Some(keys.public_key().to_hex()),
            event: Some(event),
        }
    }

    async fn ask(
        &mut self,
        keys: &Keys,
        amount_sat: u64,
        challenge: Option<ChallengeAnswer>,
    ) -> Result<Invoice, Error> {
        let svc = self.svc().await;
        let caller = self.caller(keys, 4);
        let p = CreateInvoiceParams {
            amount_sat,
            memo: None,
            expiry_secs: None,
            key: None,
            challenge,
        };
        svc.create_invoice(&caller, p)
    }

    async fn operator_invoice(&mut self, amount_sat: u64) -> Invoice {
        let admin = self.admin.clone();
        self.ask(&admin, amount_sat, None).await.unwrap()
    }

    fn challenge(&self) -> Challenge {
        match &self.last {
            Some(Err(Error::Challenge(c))) => (**c).clone(),
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    async fn state(&mut self) -> String {
        let svc = self.svc().await;
        let caller = self.caller(&self.admin.clone(), 0);
        let view = svc.get_shield(&caller).unwrap();
        serde_json::to_value(view.status.state)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn poll(&mut self) {
        self.svc().await.poll_once().await.unwrap();
    }

    fn pay(&self, address: &str, sats: u64, height: i64) {
        let script = self.wallet.script_for(address).unwrap();
        self.fake.as_ref().unwrap().pay(&script, sats, height);
    }

    async fn invoice(&mut self, id: &str) -> Invoice {
        let svc = self.svc().await;
        let caller = self.caller(&self.admin.clone(), 0);
        svc.get_invoice(&caller, GetInvoiceParams { id: id.into() }).unwrap()
    }
}

fn work(token: &str, bits: u8) -> String {
    format!("{:x}", (0u64..).find(|n| work_ok(token, *n, bits)).unwrap())
}

// --- the shield ---

#[given(expr = "a shop that usually gets {int} invoices an hour")]
fn usual(w: &mut Shop, n: u64) {
    w.usual = Some(n as f64);
}

#[given(expr = "a shop whose last week averaged {int} invoices an hour")]
fn history(w: &mut Shop, n: u64) {
    w.history = Some(n);
}

#[given(expr = "the shield mode is {string}")]
fn shield_mode(w: &mut Shop, mode: String) {
    w.mode = mode;
}

#[given(expr = "{int} invoices are asked for within {int} minutes by {int} new keys")]
#[when(expr = "{int} invoices are asked for within {int} minutes by {int} new keys")]
async fn flood(w: &mut Shop, n: u64, minutes: u64, keys: u64) {
    assert_eq!(n, keys, "one request per key");
    // From the start of a minute, so "within 1 minute" is one minute of the limiter's.
    let start = w.t().div_ceil(60) * 60;
    for i in 0..n {
        w.now.store(start + i * minutes * 60 / n, Ordering::SeqCst);
        let keys = Keys::generate();
        w.last = Some(w.ask(&keys, 5_000, None).await);
    }
    w.now.store(start + minutes * 60, Ordering::SeqCst);
    w.svc().await.shield_tick().unwrap();
}

#[when(expr = "nothing unusual happens for {int} minutes")]
#[given(expr = "nothing unusual happens for {int} minutes")]
async fn quiet(w: &mut Shop, minutes: u64) {
    let svc = w.svc().await;
    for _ in 0..minutes {
        w.now.fetch_add(60, Ordering::SeqCst);
        svc.shield_tick().unwrap();
    }
}

#[then(expr = "the shield is {string}")]
async fn shield_is(w: &mut Shop, state: String) {
    assert_eq!(w.state().await, state);
}

#[then("a customer asking for an invoice gets a challenge, not a refusal")]
async fn challenged(w: &mut Shop) {
    let keys = w.customer.clone();
    w.last = Some(w.ask(&keys, 5_000, None).await);
    w.challenge();
}

#[then("a customer asking for an invoice gets an invoice")]
async fn served(w: &mut Shop) {
    let keys = w.customer.clone();
    w.ask(&keys, 5_000, None).await.unwrap();
}

#[then(expr = "the last request was refused with {string}")]
fn refused_with(w: &mut Shop, code: String) {
    match &w.last {
        Some(Err(e)) => assert_eq!(e.code(), code),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// --- checks ---

#[when("a customer asks for an invoice")]
async fn customer_asks(w: &mut Shop) {
    let keys = w.customer.clone();
    w.last = Some(w.ask(&keys, 5_000, None).await);
}

#[then("they get a challenge")]
fn gets_challenge(w: &mut Shop) {
    let c = w.challenge();
    assert!(!c.retry);
    assert_eq!(c.work_bits, Some(16));
}

#[when("they answer with work")]
async fn answer_work(w: &mut Shop) {
    let c = w.challenge();
    let a = ChallengeAnswer {
        nonce: work(&c.token, c.work_bits.unwrap()),
        token: c.token,
        answer: None,
    };
    w.answer = Some(a.clone());
    let keys = w.customer.clone();
    w.last = Some(w.ask(&keys, 5_000, Some(a)).await);
}

async fn answer_puzzle_with(w: &mut Shop, right: bool) {
    let c = w.challenge();
    let p = c.puzzle.clone().unwrap();
    let t = Token::decode(&c.token, &w.key).unwrap();
    let kind = deadhop::puzzle::Kind::from_code(t.puzzle).unwrap();
    let answer = if right {
        deadhop::puzzle::generate(kind, w.key.puzzle_seed(&t.id)).answer
    } else {
        "WRONG".into()
    };
    let a = ChallengeAnswer {
        nonce: work(&c.token, p.work_bits),
        token: c.token,
        answer: Some(answer),
    };
    let keys = w.customer.clone();
    w.last = Some(w.ask(&keys, 5_000, Some(a)).await);
}

#[when("they answer the puzzle")]
async fn answer_puzzle(w: &mut Shop) {
    answer_puzzle_with(w, true).await;
}

#[when("they answer the puzzle wrongly")]
async fn answer_puzzle_wrongly(w: &mut Shop) {
    answer_puzzle_with(w, false).await;
}

#[when("they send the same answer again from a new request")]
async fn same_again(w: &mut Shop) {
    // A new key, so no pass applies: only the spent token is tried.
    let keys = Keys::generate();
    let a = w.answer.clone();
    w.last = Some(w.ask(&keys, 5_000, a).await);
}

#[then("they get an invoice")]
fn gets_invoice(w: &mut Shop) {
    match &w.last {
        Some(Ok(_)) => {}
        other => panic!("expected an invoice, got {other:?}"),
    }
}

#[then(expr = "their next {int} invoices need no check")]
async fn passes(w: &mut Shop, n: u64) {
    let keys = w.customer.clone();
    for _ in 0..n {
        w.ask(&keys, 5_000, None).await.unwrap();
    }
}

#[then("the one after that needs a check")]
async fn pass_used_up(w: &mut Shop) {
    let keys = w.customer.clone();
    w.last = Some(w.ask(&keys, 5_000, None).await);
    w.challenge();
}

#[then("they get a new challenge marked as a retry")]
fn retry(w: &mut Shop) {
    assert!(w.challenge().retry);
}

#[when("an app that has not been updated asks for an invoice")]
async fn old_app(w: &mut Shop) {
    customer_asks(w).await;
}

#[then(expr = "it sees the error {string}")]
fn sees(w: &mut Shop, code: String) {
    // All an old app reads is the error's `data.code`.
    let Some(Err(e)) = w.last.take() else { panic!("expected an error") };
    let rpc = deadhop::mcp::rpc_error(e);
    assert_eq!(rpc.data.unwrap()["code"], code);
}

#[when("the operator asks for an invoice")]
async fn operator_asks(w: &mut Shop) {
    let admin = w.admin.clone();
    w.last = Some(w.ask(&admin, 5_000, None).await);
}

// --- the address pool ---

#[when("the operator turns address reuse on without the acknowledgement")]
async fn pool_without_ack(w: &mut Shop) {
    let svc = w.svc().await;
    let caller = w.caller(&w.admin.clone(), 0);
    let p = UpdateAddressPoolParams {
        enabled: true,
        size: Some(20),
        acknowledge: None,
    };
    w.refusal = Some(svc.update_address_pool(&caller, p).unwrap_err().to_string());
}

#[then(expr = "it is refused, naming {string}")]
fn refused_naming(w: &mut Shop, what: String) {
    assert!(w.refusal.as_deref().unwrap().contains(&what));
}

#[given(expr = "address reuse is on with {int} addresses")]
fn pool_on(w: &mut Shop, n: u32) {
    w.pool = n;
}

#[given(expr = "an invoice for {int} sats was paid")]
async fn paid(w: &mut Shop, sats: u64) {
    let inv = w.operator_invoice(sats).await;
    w.pay(&inv.address, sats, 99);
    w.poll().await;
    assert_eq!(w.invoice(&inv.id).await.received_sat, sats);
    w.paid = Some(inv);
}

#[when("the late-payment grace has passed")]
async fn grace_passed(w: &mut Shop) {
    w.now.fetch_add(GRACE + 1, Ordering::SeqCst);
    w.poll().await;
}

#[when(expr = "a new invoice for {int} sats is made")]
async fn new_invoice(w: &mut Shop, sats: u64) {
    let inv = w.operator_invoice(sats).await;
    w.poll().await;
    w.newer = Some(inv);
}

#[then("the new invoice has the same address")]
fn same_address(w: &mut Shop) {
    assert_eq!(w.newer.as_ref().unwrap().address, w.paid.as_ref().unwrap().address);
}

#[then("the new invoice has a different address")]
fn other_address(w: &mut Shop) {
    assert_ne!(w.newer.as_ref().unwrap().address, w.paid.as_ref().unwrap().address);
}

#[then("the earlier payment does not count for it")]
async fn not_counted(w: &mut Shop) {
    let id = w.newer.as_ref().unwrap().id.clone();
    assert_eq!(w.invoice(&id).await.received_sat, 0);
}

#[when(expr = "someone pays {int} sats to the old invoice's address")]
async fn late_payment(w: &mut Shop, sats: u64) {
    let address = w.paid.as_ref().unwrap().address.clone();
    w.pay(&address, sats, 0);
    w.poll().await;
}

#[then(expr = "the new invoice has received {int} sats")]
async fn received(w: &mut Shop, sats: u64) {
    let id = w.newer.as_ref().unwrap().id.clone();
    assert_eq!(w.invoice(&id).await.received_sat, sats);
}

// --- an account of its own ---

#[given(expr = "another wallet on the account was paid {int} sats at the first address long ago")]
async fn paid_long_ago(w: &mut Shop, sats: u64) {
    w.svc().await;
    let address = w.wallet.address(0).unwrap().to_string();
    w.pay(&address, sats, 40);
    // The poller learns the tip (100).
    w.poll().await;
}

#[given(expr = "another wallet on the account was paid {int} sats at the third address")]
async fn paid_ahead(w: &mut Shop, sats: u64) {
    w.svc().await;
    let address = w.wallet.address(2).unwrap().to_string();
    w.pay(&address, sats, 0);
}

#[then("it has the first address")]
fn first_address(w: &mut Shop) {
    assert_eq!(
        w.newer.as_ref().unwrap().address,
        w.wallet.address(0).unwrap().to_string()
    );
}

#[when(expr = "the customer pays {int} sats to it")]
async fn customer_pays(w: &mut Shop, sats: u64) {
    let address = w.newer.as_ref().unwrap().address.clone();
    w.pay(&address, sats, 0);
    w.poll().await;
}

#[when("the poller has looked at the chain")]
async fn looked(w: &mut Shop) {
    w.poll().await;
}

#[then(expr = "the privacy audit finds {string}")]
async fn audit_finds(w: &mut Shop, title: String) {
    let svc = w.svc().await;
    let caller = w.caller(&w.admin.clone(), 0);
    let audit = svc.privacy_audit(&caller).await.unwrap();
    let found = audit.checks.iter().find(|c| c.id == "account_shared").unwrap();
    assert_eq!(found.title, title);
}

// --- the gap limit a wallet needs ---

#[given(expr = "{int} invoices were never paid")]
async fn never_paid(w: &mut Shop, n: u32) {
    for _ in 0..n {
        w.operator_invoice(5_000).await;
    }
}

#[when(expr = "an invoice for {int} sats is paid and confirmed")]
async fn paid_confirmed(w: &mut Shop, sats: u64) {
    let inv = w.operator_invoice(sats).await;
    w.pay(&inv.address, sats, 90);
    w.poll().await;
    assert_eq!(w.invoice(&inv.id).await.confirmed_sat, sats);
}

#[when(expr = "an invoice for {int} sats is paid but not confirmed yet")]
async fn paid_unconfirmed(w: &mut Shop, sats: u64) {
    let inv = w.operator_invoice(sats).await;
    w.pay(&inv.address, sats, 0);
    w.poll().await;
    let seen = w.invoice(&inv.id).await;
    assert_eq!((seen.received_sat, seen.confirmed_sat), (sats, 0));
}

#[then(expr = "a wallet needs a gap limit of {int}")]
async fn gap_needed(w: &mut Shop, n: u32) {
    let svc = w.svc().await;
    let caller = w.caller(&w.admin.clone(), 0);
    assert_eq!(svc.get_address_gap(&caller).unwrap().gap_limit_needed, n);
}

// --- address recycling ---

#[given("every unpaid address is recycled")]
fn recycle_unpaid(w: &mut Shop) {
    w.recycle_unpaid = true;
}

#[given(expr = "an invoice for {int} sats was made and never paid")]
async fn never_paid_one(w: &mut Shop, sats: u64) {
    let inv = w.operator_invoice(sats).await;
    w.first = Some(inv);
}

#[when("that invoice expires unpaid")]
async fn expires_unpaid(w: &mut Shop) {
    let inv = match w.last.take() {
        Some(Ok(inv)) => inv,
        other => panic!("expected an invoice, got {other:?}"),
    };
    w.now.store(inv.expires_at + 1, Ordering::SeqCst);
    w.first = Some(inv);
    w.poll().await;
}

#[when(expr = "the grace and {int} days have passed since it expired")]
async fn grace_and_days(w: &mut Shop, days: u64) {
    let expired = w.first.as_ref().unwrap().expires_at;
    w.now.store(expired + GRACE + days * 86_400, Ordering::SeqCst);
    w.poll().await;
}

#[when(expr = "someone pays {int} sats to the first invoice's address")]
async fn pays_first(w: &mut Shop, sats: u64) {
    let address = w.first.as_ref().unwrap().address.clone();
    w.pay(&address, sats, 0);
}

#[when("the chain cannot be reached for a poll")]
async fn chain_down(w: &mut Shop) {
    let svc = w.svc().await;
    let fake = w.fake.as_ref().unwrap();
    fake.set(|s| s.error_on.insert("blockchain.headers.subscribe".into()));
    assert!(svc.poll_once().await.is_err());
    fake.set(|s| s.error_on.clear());
}

#[then("the new invoice has the first invoice's address")]
fn has_first_address(w: &mut Shop) {
    assert_eq!(w.newer.as_ref().unwrap().address, w.first.as_ref().unwrap().address);
}

#[then("the new invoice has a fresh address")]
fn has_fresh_address(w: &mut Shop) {
    assert_ne!(w.newer.as_ref().unwrap().address, w.first.as_ref().unwrap().address);
}

#[then("the address's story names the first invoice")]
async fn story_names_first(w: &mut Shop) {
    let svc = w.svc().await;
    let caller = w.caller(&w.admin.clone(), 0);
    let address = w.newer.as_ref().unwrap().address.clone();
    let index = (0..100)
        .find(|i| w.wallet.address(*i).unwrap().to_string() == address)
        .unwrap();
    let story = svc
        .get_address_story(&caller, deadhop::recycletools::AddressStoryParams { index })
        .unwrap();
    let first = w.first.as_ref().unwrap().id.clone();
    assert_eq!(story.invoices[0].id, first);
    assert_eq!(story.invoices[1].recycled_from.as_ref(), Some(&first));
}

#[tokio::main]
async fn main() {
    let features = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/features");
    // One scenario at a time: the steps do blocking work that would starve
    // another scenario's fake Electrum server.
    Shop::cucumber()
        .max_concurrent_scenarios(1)
        .fail_on_skipped()
        .run_and_exit(features)
        .await;
}
