//! Challenges: the signed token, the work on it, how much work, and passes.
//!
//! The server stores nothing per challenge. A token carries everything needed
//! to check an answer later, authenticated with a secret only the server
//! holds (`shield.key`); the answer itself is in it only as a keyed tag, so
//! nobody can test answers offline. Work is SHA-256 over the token's bytes
//! and a nonce, so it is bound to one token, which is bound to one key and
//! spent by its first use. See the architecture notes in the docs
//! (Configuration › Spam shield).

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bitcoin::hashes::{hmac, sha256, Hash, HashEngine};
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// How long a challenge may be answered.
pub const TOKEN_LIFE_SECS: u64 = 300;
/// No route ever asks for more work: every deadhop client refuses more by default.
pub const MAX_WORK_BITS: u8 = 28;
/// A solved puzzle saves at most this many bits of work (16×).
pub const PUZZLE_DISCOUNT_BITS: u8 = 4;
/// What the puzzle route is priced against when the work route is off.
pub const DEFAULT_WORK_BITS: u8 = 24;
/// Passes kept at most; the oldest go first.
pub const PASS_CAPACITY: usize = 100_000;
/// The file next to the database that holds the shield's secret.
pub const KEY_FILE: &str = "shield.key";

const PAYLOAD_LEN: usize = 76;
const TOKEN_LEN: usize = PAYLOAD_LEN + 32;

/// The server's secret for tokens and answer tags.
#[derive(Clone)]
pub struct ShieldKey([u8; 32]);

impl ShieldKey {
    /// A fresh random key (kept in memory only).
    pub fn generate() -> ShieldKey {
        let mut k = [0u8; 32];
        getrandom::getrandom(&mut k).expect("operating system randomness is available");
        ShieldKey(k)
    }

    /// Load the key from `path`, creating it (owner-only) on first start.
    /// Losing it only voids the challenges in flight.
    pub fn load_or_create(path: &Path) -> Result<ShieldKey> {
        if let Some(text) = deadhop_common::files::read_private(path)? {
            let bytes = hex::decode(text.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| Error::Config(format!("{} does not hold a 32-byte hex key", path.display())))?;
            return Ok(ShieldKey(bytes));
        }
        let key = ShieldKey::generate();
        deadhop_common::files::create_private(path, &hex::encode(key.0))?;
        Ok(key)
    }

    /// HMAC-SHA256 of the parts, in order.
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut engine = hmac::HmacEngine::<sha256::Hash>::new(&self.0);
        for p in parts {
            engine.input(p);
        }
        hmac::Hmac::<sha256::Hash>::from_engine(engine).to_byte_array()
    }

    /// The tag of `answer` (already normalised) for challenge `id`.
    pub fn answer_tag(&self, id: &[u8; 16], answer: &str) -> [u8; 16] {
        let mac = self.mac(&[b"answer", id, answer.as_bytes()]);
        mac[..16].try_into().expect("16 of 32 bytes")
    }

    /// The seed a challenge's puzzle is drawn from.
    pub fn puzzle_seed(&self, id: &[u8; 16]) -> [u8; 32] {
        self.mac(&[b"puzzle", id])
    }
}

/// What a token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: [u8; 16],
    /// The requester's key (x-only); the token is valid for it alone.
    pub pubkey: [u8; 32],
    pub expires_at: u64,
    /// Work for the work route (0: the route is off).
    pub work_bits: u8,
    /// The puzzle's kind code (0: no puzzle).
    pub puzzle: u8,
    /// Work needed together with an answer.
    pub puzzle_bits: u8,
    pub answer_tag: [u8; 16],
}

impl Token {
    fn payload(&self) -> [u8; PAYLOAD_LEN] {
        let mut p = [0u8; PAYLOAD_LEN];
        p[0] = 1;
        p[1..17].copy_from_slice(&self.id);
        p[17..49].copy_from_slice(&self.pubkey);
        p[49..57].copy_from_slice(&self.expires_at.to_be_bytes());
        p[57] = self.work_bits;
        p[58] = self.puzzle;
        p[59] = self.puzzle_bits;
        p[60..76].copy_from_slice(&self.answer_tag);
        p
    }

    /// The token as sent: base64url of the payload and its MAC.
    pub fn encode(&self, key: &ShieldKey) -> String {
        let payload = self.payload();
        let mac = key.mac(&[&payload]);
        let mut raw = Vec::with_capacity(TOKEN_LEN);
        raw.extend_from_slice(&payload);
        raw.extend_from_slice(&mac);
        URL_SAFE_NO_PAD.encode(raw)
    }

    /// Read a token the server issued. Anything else, or anything changed, is `None`.
    pub fn decode(text: &str, key: &ShieldKey) -> Option<Token> {
        let raw = token_bytes(text)?;
        let (payload, mac) = raw.split_at(PAYLOAD_LEN);
        // Compared in constant time: the MAC is the only secret-derived value a caller sends back.
        let expected = key.mac(&[payload]);
        if payload[0] != 1 || !constant_time_eq(&expected, mac) {
            return None;
        }
        let take = |r: std::ops::Range<usize>| payload[r].to_vec();
        Some(Token {
            id: take(1..17).try_into().ok()?,
            pubkey: take(17..49).try_into().ok()?,
            expires_at: u64::from_be_bytes(take(49..57).try_into().ok()?),
            work_bits: payload[57],
            puzzle: payload[58],
            puzzle_bits: payload[59],
            answer_tag: take(60..76).try_into().ok()?,
        })
    }
}

/// The bytes of a token as sent, if it has the right shape.
pub fn token_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() > 256 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok().filter(|r| r.len() == TOKEN_LEN)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Leading zero bits of a hash.
pub fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    crate::pow::leading_zero_bits(h)
}

/// Whether `nonce` is work of at least `bits` on the token `text`:
/// SHA-256 over the token's bytes, then the nonce as 8 big-endian bytes.
pub fn work_ok(text: &str, nonce: u64, bits: u8) -> bool {
    let Some(raw) = token_bytes(text) else {
        return false;
    };
    let mut engine = sha256::Hash::engine();
    engine.input(&raw);
    engine.input(&nonce.to_be_bytes());
    leading_zero_bits(&sha256::Hash::from_engine(engine).to_byte_array()) >= u32::from(bits)
}

/// Parse a nonce as sent: 1 to 16 lowercase hex characters.
pub fn parse_nonce(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// The work route's bits at escalation `level` (0 when the route is off).
pub fn work_bits(base: u8, level: u8) -> u8 {
    if base == 0 {
        0
    } else {
        base.saturating_add(level).min(MAX_WORK_BITS)
    }
}

/// The puzzle route's bits. A solved puzzle saves at most
/// [`PUZZLE_DISCOUNT_BITS`], and a blind guesser, who succeeds with
/// probability 2^-`entropy` and pays two `pow_bits` events per try, never
/// beats the work route: the least b with
/// 2^e · (2 · 2^pow + 2^b) ≥ 2^target.
pub fn puzzle_bits(base: u8, level: u8, entropy: f64, pow_bits: u8) -> u8 {
    let target = work_bits(if base == 0 { DEFAULT_WORK_BITS } else { base }, level);
    let capped = target.saturating_sub(PUZZLE_DISCOUNT_BITS);
    let need = 2f64.powf(f64::from(target) - entropy) - 2f64.powi(i32::from(pow_bits) + 1);
    let guess = if need <= 1.0 { 0 } else { need.log2().ceil() as u8 };
    capped.max(guess).min(MAX_WORK_BITS)
}

/// Passes: a key that passed a check may create a few more invoices unchecked.
#[derive(Default)]
pub struct Passes {
    by_key: HashMap<String, (u64, u32)>,
    order: VecDeque<String>,
}

impl Passes {
    /// Let `pubkey` create `invoices` more invoices until `until`.
    pub fn grant(&mut self, pubkey: &str, until: u64, invoices: u32) {
        if invoices == 0 {
            return;
        }
        if self.by_key.insert(pubkey.to_string(), (until, invoices)).is_none() {
            self.order.push_back(pubkey.to_string());
        }
        while self.by_key.len() > PASS_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.by_key.remove(&oldest);
            }
        }
    }

    /// Use one invoice of `pubkey`'s pass, if it holds a live one.
    pub fn take(&mut self, pubkey: &str, now: u64) -> bool {
        match self.by_key.get_mut(pubkey) {
            Some((until, left)) if *until >= now && *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }

    /// Passes held now.
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Whether no key holds a pass.
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

/// How a client answers a challenge (`create_invoice`'s `challenge`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChallengeAnswer {
    /// The `token` of the challenge (`data.challenge.token` of the `capacity` error).
    pub token: String,
    /// Work on the token: 1 to 16 lowercase hex characters, a big-endian u64
    /// such that SHA-256(token bytes ‖ nonce) has at least `work_bits` leading
    /// zero bits (the puzzle's own `work_bits` when an answer is given).
    pub nonce: String,
    /// The puzzle's answer; leave out to take the work route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
}

/// A puzzle bitmap on the wire: 2 bits a pixel, 4 to a byte, row-major.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Image {
    pub w: u16,
    pub h: u16,
    pub depth: u8,
    pub px: String,
}

impl Image {
    fn of(b: &crate::puzzle::Bitmap) -> Image {
        Image {
            w: b.w,
            h: b.h,
            depth: 2,
            px: b.base64(),
        }
    }
}

/// How a puzzle is answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Turn {
    pub steps: u8,
}

/// A puzzle on the wire. The server sends no prose: the widget words the
/// instruction in its own language from `kind` (and `of`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PuzzleView {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub of: Option<&'static str>,
    pub work_bits: u8,
    pub input: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn: Option<Turn>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choose: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<Image>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tiles: Option<Vec<Image>>,
}

impl PuzzleView {
    /// The wire form of a generated puzzle.
    pub fn of(p: &crate::puzzle::Puzzle, work_bits: u8) -> PuzzleView {
        use crate::puzzle::Kind;
        let (input, length, turn, choose) = match p.kind {
            Kind::Characters => ("text", Some(5), None, None),
            Kind::Upright => ("turn", None, p.turn_steps.map(|steps| Turn { steps }), None),
            Kind::Odd => ("choose", None, None, Some(2)),
            Kind::Count => ("number", None, None, None),
        };
        PuzzleView {
            kind: p.kind.as_str(),
            of: p.of.as_ref().map(|s| s.as_str()),
            work_bits,
            input,
            length,
            turn,
            choose,
            image: p.image.as_ref().map(Image::of),
            tiles: p.tiles.as_ref().map(|t| t.iter().map(Image::of).collect()),
        }
    }
}

/// A challenge, as sent inside the `capacity` error's `data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Challenge {
    pub v: u8,
    pub token: String,
    pub expires_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_bits: Option<u8>,
    pub pass_secs: u64,
    pub pass_invoices: u32,
    /// True right after a wrong or spent answer.
    pub retry: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub puzzle: Option<PuzzleView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> Token {
        Token {
            id: [7; 16],
            pubkey: [9; 32],
            expires_at: 1_000,
            work_bits: 24,
            puzzle: 4,
            puzzle_bits: 20,
            answer_tag: [3; 16],
        }
    }

    #[test]
    fn tokens_round_trip_and_refuse_any_change() {
        let key = ShieldKey::generate();
        let text = token().encode(&key);
        assert_eq!(text.len(), 144);
        assert_eq!(Token::decode(&text, &key), Some(token()));
        // Another server's key, or any changed byte, and it is not a token.
        assert_eq!(Token::decode(&text, &ShieldKey::generate()), None);
        let raw = token_bytes(&text).unwrap();
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert_eq!(Token::decode(&URL_SAFE_NO_PAD.encode(bad), &key), None, "byte {i}");
        }
        // A version other than 1, even with a valid MAC, is refused.
        let mut payload = token().payload();
        payload[0] = 2;
        let mut v2 = payload.to_vec();
        v2.extend_from_slice(&key.mac(&[&payload]));
        assert_eq!(Token::decode(&URL_SAFE_NO_PAD.encode(v2), &key), None);
        // Wrong shapes.
        assert_eq!(Token::decode("not base64!", &key), None);
        assert_eq!(Token::decode(&URL_SAFE_NO_PAD.encode([0u8; 10]), &key), None);
        assert_eq!(token_bytes(&"A".repeat(257)), None);
        assert!(!constant_time_eq(&[1], &[1, 2]));
    }

    #[test]
    fn answer_tags_and_seeds_depend_on_key_id_and_answer() {
        let (a, b) = (ShieldKey::generate(), ShieldKey::generate());
        assert_eq!(a.answer_tag(&[1; 16], "K7XMP"), a.answer_tag(&[1; 16], "K7XMP"));
        assert_ne!(a.answer_tag(&[1; 16], "K7XMP"), a.answer_tag(&[1; 16], "K7XMR"));
        assert_ne!(a.answer_tag(&[1; 16], "K7XMP"), a.answer_tag(&[2; 16], "K7XMP"));
        assert_ne!(a.answer_tag(&[1; 16], "K7XMP"), b.answer_tag(&[1; 16], "K7XMP"));
        assert_ne!(a.puzzle_seed(&[1; 16]), a.puzzle_seed(&[2; 16]));
    }

    #[test]
    fn the_key_file_is_created_private_and_reused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let first = ShieldKey::load_or_create(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let again = ShieldKey::load_or_create(&path).unwrap();
        assert_eq!(first.0, again.0);
        std::fs::write(&path, "zz").unwrap();
        let e = ShieldKey::load_or_create(&path).err().unwrap().to_string();
        assert!(e.contains("32-byte hex key"), "{e}");
    }

    #[test]
    fn work_is_bound_to_the_token() {
        let key = ShieldKey::generate();
        let text = token().encode(&key);
        // Find work of 8 bits; it must then also count as 0..=8 and not as more than it is.
        let nonce = (0u64..).find(|n| work_ok(&text, *n, 8)).unwrap();
        let raw = token_bytes(&text).unwrap();
        let mut engine = sha256::Hash::engine();
        engine.input(&raw);
        engine.input(&nonce.to_be_bytes());
        let got = leading_zero_bits(&sha256::Hash::from_engine(engine).to_byte_array());
        assert!(got >= 8);
        assert!(work_ok(&text, nonce, got as u8));
        assert!(!work_ok(&text, nonce, got as u8 + 1));
        assert!(work_ok(&text, nonce, 0));
        // The same nonce is not work on another token.
        let other = Token { id: [8; 16], ..token() }.encode(&key);
        assert!(!work_ok("!", nonce, 0));
        assert!((0..64).any(|n| !work_ok(&other, n, 8)));
    }

    #[test]
    fn work_agrees_with_the_client_vectors() {
        // From the clients' vectors.json (generated from @deadhop/client).
        const TOKEN: &str = "CzBVep_E6Q4zWH2ix-wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW-yBFao-02f4jSG2St9wBJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn-kye4TOF2C";
        for (nonce, bits) in [(0x2f, 6), (0x5a, 9), (0x1601, 12), (0xdead_beef, 2), (u64::MAX, 1)] {
            assert!(work_ok(TOKEN, nonce, bits), "{nonce:x}");
            assert!(!work_ok(TOKEN, nonce, bits + 1), "{nonce:x}");
        }
    }

    #[test]
    fn nonces_are_short_lowercase_hex() {
        assert_eq!(parse_nonce("0"), Some(0));
        assert_eq!(parse_nonce("ffffffffffffffff"), Some(u64::MAX));
        assert_eq!(parse_nonce("1a2b"), Some(0x1a2b));
        for bad in ["", "FF", "g", "-1", "11111111111111111", " 1"] {
            assert_eq!(parse_nonce(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_three_rules() {
        // Escalation, capped at 28; off stays off.
        assert_eq!(work_bits(24, 0), 24);
        assert_eq!(work_bits(24, 3), 27);
        assert_eq!(work_bits(24, 200), 28);
        assert_eq!(work_bits(0, 5), 0);
        // At the defaults the 16x cap binds for every kind.
        for e in [22.9, 4.58, 6.04, 3.58] {
            assert_eq!(puzzle_bits(24, 0, e, 20), 20, "entropy {e}");
        }
        // At the ceiling, count's guessing bound binds: 25 rather than 24.
        assert_eq!(puzzle_bits(24, 4, 3.58, 20), 25);
        assert_eq!(puzzle_bits(24, 4, 22.9, 20), 24);
        // With the work route off, puzzles are priced as if it were at 24.
        assert_eq!(puzzle_bits(0, 0, 22.9, 20), 20);
        // Never above the ceiling, even for a hopeless puzzle.
        assert_eq!(puzzle_bits(28, 0, 0.0, 0), 28);
        // Property: never cheaper than the cap, and a guesser never beats working.
        for base in [16u8, 20, 24, 28] {
            for level in 0..6u8 {
                for e10 in 0..240u32 {
                    let e = f64::from(e10) / 10.0;
                    for pow in [0u8, 10, 20] {
                        let b = puzzle_bits(base, level, e, pow);
                        let target = work_bits(base, level);
                        assert!(b >= target.saturating_sub(PUZZLE_DISCOUNT_BITS));
                        assert!(b <= MAX_WORK_BITS);
                        let cost = 2f64.powf(e) * (2.0 * 2f64.powi(pow.into()) + 2f64.powi(b.into()));
                        assert!(b == MAX_WORK_BITS || cost >= 2f64.powi(target.into()) * 0.999_999);
                    }
                }
            }
        }
    }

    #[test]
    fn passes_end_on_time_or_count_and_stay_bounded() {
        let mut p = Passes::default();
        assert!(p.is_empty());
        p.grant("a", 100, 2);
        p.grant("z", 100, 0);
        assert_eq!(p.len(), 1);
        assert!(p.take("a", 100));
        assert!(p.take("a", 50));
        assert!(!p.take("a", 50), "used up");
        p.grant("a", 100, 1);
        assert!(!p.take("a", 101), "expired");
        assert!(!p.take("b", 0));
        for i in 0..PASS_CAPACITY + 5 {
            p.grant(&i.to_string(), 10, 1);
        }
        assert_eq!(p.len(), PASS_CAPACITY);
        assert!(!p.take("a", 0), "the oldest went first");
        assert!(p.take(&(PASS_CAPACITY + 4).to_string(), 0));
    }
}
