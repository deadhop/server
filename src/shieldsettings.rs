//! Settings of the spam shield and the address pool.
//!
//! The environment sets the defaults (`DEADHOP_SHIELD_*`, `DEADHOP_ADDRESS_POOL`)
//! and operators store overrides, as with the other runtime settings. They are
//! kept apart from [`crate::settings::Settings`] and served by their own tools
//! (`get_shield`, `update_shield`, `update_address_pool`), so `get_settings`
//! keeps the shape every dashboard already checks.

use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// When public invoice requests are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Only while spam is seen, and for the cooldown after it.
    Auto,
    /// Every public invoice request.
    Always,
    /// Never: only the limits, which then refuse as they always did.
    Never,
}

/// How far above the shop's usual traffic counts as spam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    Low,
    Normal,
    High,
}

impl Sensitivity {
    /// The multiple of the baseline at which the request rate counts as raised.
    pub fn multiple(self) -> f64 {
        match self {
            Sensitivity::Low => 10.0,
            Sensitivity::Normal => 5.0,
            Sensitivity::High => 3.0,
        }
    }
}

/// A kind of puzzle people may be asked to solve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PuzzleKind {
    Characters,
    Upright,
    Odd,
    Count,
}

impl PuzzleKind {
    /// Every kind, in the order a non-random pick takes them.
    pub const ALL: [PuzzleKind; 4] = [
        PuzzleKind::Characters,
        PuzzleKind::Upright,
        PuzzleKind::Odd,
        PuzzleKind::Count,
    ];

    /// The generator's kind.
    pub fn kind(self) -> crate::puzzle::Kind {
        match self {
            PuzzleKind::Characters => crate::puzzle::Kind::Characters,
            PuzzleKind::Upright => crate::puzzle::Kind::Upright,
            PuzzleKind::Odd => crate::puzzle::Kind::Odd,
            PuzzleKind::Count => crate::puzzle::Kind::Count,
        }
    }

    fn parse(s: &str) -> Option<PuzzleKind> {
        PuzzleKind::ALL.into_iter().find(|k| k.kind().as_str() == s)
    }
}

/// The acknowledgement that turns the address pool on, in the environment
/// (`DEADHOP_ADDRESS_POOL_ACK`) and in `update_address_pool`.
pub const POOL_ACK: &str = "addresses-are-public";

/// Inclusive bounds, shared by the environment and runtime changes.
pub mod bounds {
    pub const COOLDOWN_SECS: (u64, u64) = (60, 86_400);
    pub const PASS_SECS: (u64, u64) = (0, 3_600);
    pub const PASS_INVOICES: (u64, u64) = (1, 100);
    /// Work for the work route, when it is on (0 turns it off).
    pub const WORK_BITS: (u64, u64) = (16, 28);
    /// Addresses in the pool, when it is on (0 turns it off).
    pub const POOL: (u64, u64) = (5, 1_000);
}

/// Every shield setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShieldSettings {
    pub mode: Mode,
    pub sensitivity: Sensitivity,
    /// Quiet seconds before the shield lowers itself.
    pub cooldown_secs: u64,
    /// How long a passed check lets the same key create invoices unchecked (0: never).
    pub pass_secs: u64,
    /// How many invoices a pass covers, at most.
    pub pass_invoices: u32,
    /// The puzzles people may get (none: only the work route).
    pub puzzles: Vec<PuzzleKind>,
    /// Pick a puzzle kind at random for each check (else the first one on).
    pub random: bool,
    /// Work asked for on the work route, in bits (0: no work route). It rises
    /// with pressure, never above 28.
    pub work_bits: u8,
    /// Addresses in the reuse pool (0: every invoice gets a new address).
    pub address_pool: u32,
}

impl Default for ShieldSettings {
    fn default() -> Self {
        ShieldSettings {
            mode: Mode::Auto,
            sensitivity: Sensitivity::Normal,
            cooldown_secs: 1_800,
            pass_secs: 600,
            pass_invoices: 3,
            puzzles: PuzzleKind::ALL.to_vec(),
            random: true,
            work_bits: 24,
            address_pool: 0,
        }
    }
}

fn within(name: &str, v: u64, (min, max): (u64, u64)) -> Result<()> {
    if v < min || v > max {
        return Err(Error::InvalidParams(format!("{name} must be between {min} and {max}")));
    }
    Ok(())
}

impl ShieldSettings {
    /// Check every bound, and that a check always has something to offer.
    pub fn validate(&self) -> Result<()> {
        within("cooldown_secs", self.cooldown_secs, bounds::COOLDOWN_SECS)?;
        within("pass_secs", self.pass_secs, bounds::PASS_SECS)?;
        within("pass_invoices", u64::from(self.pass_invoices), bounds::PASS_INVOICES)?;
        if self.work_bits != 0 {
            within("work_bits", u64::from(self.work_bits), bounds::WORK_BITS)?;
        }
        if self.address_pool != 0 {
            within("address_pool", u64::from(self.address_pool), bounds::POOL)?;
        }
        let mut seen = std::collections::HashSet::new();
        if !self.puzzles.iter().all(|k| seen.insert(*k)) {
            return Err(Error::InvalidParams("puzzles: each kind at most once".into()));
        }
        if self.mode != Mode::Never && self.puzzles.is_empty() && self.work_bits == 0 {
            return Err(Error::InvalidParams(
                "a check must offer a puzzle or the work route: turn one on, or set the mode to never".into(),
            ));
        }
        Ok(())
    }

    /// Read the environment's settings. `get` returns trimmed, non-empty values.
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let d = ShieldSettings::default();
        let cfg = |k: &str, why: String| Error::Config(format!("{k}: {why}"));
        let num = |k: &str, default: u64, (min, max): (u64, u64), zero_ok: bool| -> Result<u64> {
            let v = match get(k) {
                None => return Ok(default),
                Some(s) => s.parse::<u64>().map_err(|_| cfg(k, format!("'{s}' is not a number")))?,
            };
            if (v == 0 && zero_ok) || (min..=max).contains(&v) {
                Ok(v)
            } else {
                let zero = if zero_ok { " (or 0)" } else { "" };
                Err(cfg(k, format!("must be between {min} and {max}{zero}")))
            }
        };
        let mode = match get("DEADHOP_SHIELD").as_deref() {
            None | Some("auto") => Mode::Auto,
            Some("always") => Mode::Always,
            Some("never") => Mode::Never,
            Some(o) => return Err(cfg("DEADHOP_SHIELD", format!("'{o}' is not auto, always or never"))),
        };
        let sensitivity = match get("DEADHOP_SHIELD_SENSITIVITY").as_deref() {
            None | Some("normal") => Sensitivity::Normal,
            Some("low") => Sensitivity::Low,
            Some("high") => Sensitivity::High,
            Some(o) => {
                return Err(cfg(
                    "DEADHOP_SHIELD_SENSITIVITY",
                    format!("'{o}' is not low, normal or high"),
                ))
            }
        };
        let puzzles = match get("DEADHOP_SHIELD_PUZZLES").as_deref() {
            None => d.puzzles.clone(),
            Some("none") => Vec::new(),
            Some(list) => list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    PuzzleKind::parse(s).ok_or_else(|| {
                        cfg(
                            "DEADHOP_SHIELD_PUZZLES",
                            format!("'{s}' is not characters, upright, odd or count"),
                        )
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        };
        let random = match get("DEADHOP_SHIELD_RANDOM") {
            None => d.random,
            Some(s) => crate::config::parse_bool("DEADHOP_SHIELD_RANDOM", &s)?,
        };
        let address_pool = num("DEADHOP_ADDRESS_POOL", 0, bounds::POOL, true)? as u32;
        if address_pool > 0 && get("DEADHOP_ADDRESS_POOL_ACK").as_deref() != Some(POOL_ACK) {
            return Err(Error::Config(format!(
                "DEADHOP_ADDRESS_POOL reuses addresses, which makes your payments public to everyone who \
                 paid one of them. Read https://deadhop.run/docs/configuration#address-reuse, then set \
                 DEADHOP_ADDRESS_POOL_ACK={POOL_ACK} to confirm"
            )));
        }
        let s = ShieldSettings {
            mode,
            sensitivity,
            cooldown_secs: num(
                "DEADHOP_SHIELD_COOLDOWN_SECS",
                d.cooldown_secs,
                bounds::COOLDOWN_SECS,
                false,
            )?,
            pass_secs: num("DEADHOP_SHIELD_PASS_SECS", d.pass_secs, bounds::PASS_SECS, false)?,
            pass_invoices: num(
                "DEADHOP_SHIELD_PASS_INVOICES",
                u64::from(d.pass_invoices),
                bounds::PASS_INVOICES,
                false,
            )? as u32,
            puzzles,
            random,
            work_bits: num(
                "DEADHOP_SHIELD_WORK_BITS",
                u64::from(d.work_bits),
                bounds::WORK_BITS,
                true,
            )? as u8,
            address_pool,
        };
        s.validate().map_err(|e| Error::Config(e.to_string()))?;
        Ok(s)
    }
}

/// A change to the shield settings (`update_shield`). The address pool is
/// not here: it has its own tool, which asks for the acknowledgement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShieldPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<Sensitivity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_invoices: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub puzzles: Option<Vec<PuzzleKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub random: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_bits: Option<u8>,
    /// Stored by `update_address_pool` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub address_pool: Option<u32>,
}

impl ShieldPatch {
    /// `base` with this patch's values over it.
    pub fn apply(&self, base: &ShieldSettings) -> ShieldSettings {
        let b = base.clone();
        ShieldSettings {
            mode: self.mode.unwrap_or(b.mode),
            sensitivity: self.sensitivity.unwrap_or(b.sensitivity),
            cooldown_secs: self.cooldown_secs.unwrap_or(b.cooldown_secs),
            pass_secs: self.pass_secs.unwrap_or(b.pass_secs),
            pass_invoices: self.pass_invoices.unwrap_or(b.pass_invoices),
            puzzles: self.puzzles.clone().unwrap_or(b.puzzles),
            random: self.random.unwrap_or(b.random),
            work_bits: self.work_bits.unwrap_or(b.work_bits),
            address_pool: self.address_pool.unwrap_or(b.address_pool),
        }
    }

    /// This patch, then `later` over it.
    pub fn merge(&self, later: &ShieldPatch) -> ShieldPatch {
        ShieldPatch {
            mode: later.mode.or(self.mode),
            sensitivity: later.sensitivity.or(self.sensitivity),
            cooldown_secs: later.cooldown_secs.or(self.cooldown_secs),
            pass_secs: later.pass_secs.or(self.pass_secs),
            pass_invoices: later.pass_invoices.or(self.pass_invoices),
            puzzles: later.puzzles.clone().or_else(|| self.puzzles.clone()),
            random: later.random.or(self.random),
            work_bits: later.work_bits.or(self.work_bits),
            address_pool: later.address_pool.or(self.address_pool),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load(pairs: &[(&str, &str)]) -> Result<ShieldSettings> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        ShieldSettings::from_lookup(&|k| m.get(k).cloned())
    }

    fn err(pairs: &[(&str, &str)]) -> String {
        load(pairs).unwrap_err().to_string()
    }

    #[test]
    fn defaults_and_every_variable() {
        assert_eq!(load(&[]).unwrap(), ShieldSettings::default());
        let s = load(&[
            ("DEADHOP_SHIELD", "always"),
            ("DEADHOP_SHIELD_SENSITIVITY", "high"),
            ("DEADHOP_SHIELD_COOLDOWN_SECS", "60"),
            ("DEADHOP_SHIELD_PASS_SECS", "0"),
            ("DEADHOP_SHIELD_PASS_INVOICES", "100"),
            ("DEADHOP_SHIELD_PUZZLES", "count, odd,"),
            ("DEADHOP_SHIELD_RANDOM", "false"),
            ("DEADHOP_SHIELD_WORK_BITS", "0"),
            ("DEADHOP_ADDRESS_POOL", "20"),
            ("DEADHOP_ADDRESS_POOL_ACK", POOL_ACK),
        ])
        .unwrap();
        assert_eq!(
            s,
            ShieldSettings {
                mode: Mode::Always,
                sensitivity: Sensitivity::High,
                cooldown_secs: 60,
                pass_secs: 0,
                pass_invoices: 100,
                puzzles: vec![PuzzleKind::Count, PuzzleKind::Odd],
                random: false,
                work_bits: 0,
                address_pool: 20,
            }
        );
        let s = load(&[
            ("DEADHOP_SHIELD", "never"),
            ("DEADHOP_SHIELD_SENSITIVITY", "low"),
            ("DEADHOP_SHIELD_PUZZLES", "none"),
            ("DEADHOP_SHIELD_WORK_BITS", "0"),
        ])
        .unwrap();
        assert_eq!(
            (s.mode, s.sensitivity, s.puzzles.len()),
            (Mode::Never, Sensitivity::Low, 0)
        );
        assert_eq!(
            [Sensitivity::Low, Sensitivity::Normal, Sensitivity::High].map(Sensitivity::multiple),
            [10.0, 5.0, 3.0]
        );
    }

    #[test]
    fn bad_values_are_refused() {
        assert!(err(&[("DEADHOP_SHIELD", "sometimes")]).contains("not auto, always or never"));
        assert!(err(&[("DEADHOP_SHIELD_SENSITIVITY", "max")]).contains("not low, normal or high"));
        assert!(err(&[("DEADHOP_SHIELD_PUZZLES", "question")]).contains("'question' is not"));
        assert!(err(&[("DEADHOP_SHIELD_PUZZLES", "odd,odd")]).contains("each kind at most once"));
        assert!(err(&[("DEADHOP_SHIELD_RANDOM", "maybe")]).contains("DEADHOP_SHIELD_RANDOM"));
        assert!(err(&[("DEADHOP_SHIELD_COOLDOWN_SECS", "59")]).contains("between 60 and 86400"));
        assert!(!err(&[("DEADHOP_SHIELD_COOLDOWN_SECS", "0")]).contains("(or 0)"));
        assert!(err(&[("DEADHOP_SHIELD_WORK_BITS", "29")]).contains("between 16 and 28 (or 0)"));
        assert!(err(&[("DEADHOP_SHIELD_WORK_BITS", "x")]).contains("'x' is not a number"));
        assert!(err(&[("DEADHOP_ADDRESS_POOL", "4"), ("DEADHOP_ADDRESS_POOL_ACK", POOL_ACK)]).contains("between 5"));
        // The pool only with the acknowledgement, spelled exactly.
        assert!(err(&[("DEADHOP_ADDRESS_POOL", "20")]).contains("DEADHOP_ADDRESS_POOL_ACK=addresses-are-public"));
        assert!(err(&[("DEADHOP_ADDRESS_POOL", "20"), ("DEADHOP_ADDRESS_POOL_ACK", "yes")]).contains("public"));
        // A check must offer something, unless checks are off.
        let nothing = [("DEADHOP_SHIELD_PUZZLES", "none"), ("DEADHOP_SHIELD_WORK_BITS", "0")];
        assert!(err(&nothing).contains("must offer a puzzle or the work route"));
    }

    #[test]
    fn runtime_bounds() {
        let ok = ShieldSettings::default();
        for (bad, field) in [
            (
                ShieldSettings {
                    pass_secs: 3_601,
                    ..ok.clone()
                },
                "pass_secs",
            ),
            (
                ShieldSettings {
                    pass_invoices: 0,
                    ..ok.clone()
                },
                "pass_invoices",
            ),
            (
                ShieldSettings {
                    work_bits: 15,
                    ..ok.clone()
                },
                "work_bits",
            ),
            (
                ShieldSettings {
                    address_pool: 1_001,
                    ..ok.clone()
                },
                "address_pool",
            ),
        ] {
            assert!(bad.validate().unwrap_err().to_string().contains(field), "{field}");
        }
    }

    #[test]
    fn patches_apply_and_merge() {
        let base = ShieldSettings::default();
        assert_eq!(ShieldPatch::default().apply(&base), base);
        let first = ShieldPatch {
            mode: Some(Mode::Always),
            work_bits: Some(20),
            address_pool: Some(10),
            ..Default::default()
        };
        let later = ShieldPatch {
            sensitivity: Some(Sensitivity::Low),
            cooldown_secs: Some(120),
            pass_secs: Some(30),
            pass_invoices: Some(1),
            puzzles: Some(vec![PuzzleKind::Upright]),
            random: Some(false),
            work_bits: Some(22),
            ..Default::default()
        };
        let merged = first.merge(&later);
        let s = merged.apply(&base);
        assert_eq!(
            s,
            ShieldSettings {
                mode: Mode::Always,
                sensitivity: Sensitivity::Low,
                cooldown_secs: 120,
                pass_secs: 30,
                pass_invoices: 1,
                puzzles: vec![PuzzleKind::Upright],
                random: false,
                work_bits: 22,
                address_pool: 10,
            }
        );
        assert_eq!(later.merge(&ShieldPatch::default()), later);
        // The puzzle kinds name the generator's kinds.
        let names: Vec<_> = PuzzleKind::ALL.iter().map(|k| k.kind().as_str()).collect();
        assert_eq!(names, ["characters", "upright", "odd", "count"]);
    }
}
