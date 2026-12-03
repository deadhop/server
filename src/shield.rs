//! Spam detection: service-wide signals against the shop's own usual traffic.
//!
//! The server cannot tell senders apart (keys are free, relays hide
//! addresses), so it looks at the whole service: how many verified invoice
//! requests arrive against a baseline it learns in calm hours, how many recent
//! invoices went unpaid, and how much it is watching. When those say spam, the
//! shield goes up and public invoice requests are challenged instead of
//! refused; it lowers itself after a quiet cooldown. While up, the work asked
//! for rises a level each minute that more invoices are admitted than the
//! target. A pure core with the time passed in, so it is tested exactly.

use std::collections::VecDeque;

use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};

use crate::shieldsettings::{Mode, Sensitivity};

/// A shop is never assumed to get fewer requests an hour than this.
pub const FLOOR_PER_HOUR: f64 = 20.0;
/// The baselines halve their memory of an hour in 7 days (168 hours).
const HALF_LIFE_HOURS: f64 = 168.0;
/// Minutes of counts kept (one day).
const KEEP_MINUTES: usize = 1_440;
/// The rate signal looks at this many minutes.
const RATE_MINUTES: u64 = 15;
/// Escalation looks at this many minutes of admitted invoices.
const ADMIT_MINUTES: u64 = 5;
/// Fewest recent invoices the unpaid share is judged on.
const UNPAID_MIN: u64 = 20;
/// Highest escalation level kept (the work itself is capped at 28 bits).
const MAX_LEVEL: u8 = 12;

/// Where the shield is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// No checks.
    Calm,
    /// Every public invoice request without a pass is checked.
    Challenging,
    /// Signals quiet; still checking until the cooldown has passed.
    Cooling,
}

/// An operator's override, until a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Override {
    /// `true`: keep the shield up; `false`: keep it lowered.
    pub up: bool,
    pub until: u64,
}

/// What happened to checked requests since the shield last went up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Counts {
    /// Challenges issued.
    pub challenged: u64,
    /// Passed with a puzzle (and its work).
    pub passed_puzzle: u64,
    /// Passed with work alone.
    pub passed_work: u64,
    /// Wrong, spent or expired answers.
    pub wrong: u64,
    /// Refused at the backstop (watched invoices or the daily cap).
    pub refused: u64,
}

/// One outcome to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Challenged,
    PassedPuzzle,
    PassedWork,
    Wrong,
    Refused,
}

/// What the database tells the shield each tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Inputs {
    /// Invoices created 15 to 75 minutes ago, and how many of them received nothing.
    pub recent: u64,
    pub unpaid: u64,
    /// Watched invoices, and the backstop's limit.
    pub watched: u64,
    pub max_watched: u64,
}

/// The signals as last computed.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, JsonSchema)]
pub struct Signals {
    /// Requests of the last 15 minutes, as an hourly rate, over the baseline.
    pub rate_ratio: f64,
    pub rate_raised: bool,
    /// Share of recent invoices that received nothing (absent with too few).
    pub unpaid_share: Option<f64>,
    pub unpaid_raised: bool,
    pub watched: u64,
    pub watch_raised: bool,
}

/// What survives a restart.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    pub baseline: f64,
    pub baseline_unpaid: f64,
    pub state: State,
    pub since: u64,
    pub quiet_since: Option<u64>,
    pub level: u8,
    pub override_: Option<Override>,
    pub counts: Counts,
}

#[derive(Debug, Clone, Copy)]
struct Minute {
    at: u64,
    attempts: u32,
    admitted: u32,
}

/// One point of the series the dashboard draws: a minute, its verified
/// requests and its admitted invoices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Point {
    pub at: u64,
    pub attempts: u32,
    pub admitted: u32,
}

/// The shield's state for `get_shield`.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct Status {
    /// The state in effect (an override or the mode decides it if set).
    pub state: State,
    /// The detected state, before any override or mode.
    pub detected: State,
    /// When the detected state began.
    pub since: u64,
    /// Escalation level: bits of work added to both routes.
    pub level: u8,
    /// The usual verified requests an hour (at least the floor).
    pub baseline_per_hour: f64,
    pub signals: Signals,
    pub counts: Counts,
    /// An operator's hold, while it lasts.
    #[serde(rename = "hold")]
    pub override_: Option<Override>,
    /// The last 6 hours, a point a minute (minutes with nothing left out).
    pub series: Vec<Point>,
}

/// The detector.
pub struct Shield {
    minutes: VecDeque<Minute>,
    baseline: f64,
    baseline_unpaid: f64,
    hour: u64,
    hour_attempts: u64,
    hour_calm: bool,
    state: State,
    since: u64,
    quiet_since: Option<u64>,
    level: u8,
    level_at: u64,
    override_: Option<Override>,
    counts: Counts,
    signals: Signals,
}

impl Shield {
    /// A new shield, calm, with the baselines at their starting values.
    pub fn new(now: u64) -> Shield {
        Shield::restore(
            Saved {
                baseline: FLOOR_PER_HOUR,
                baseline_unpaid: 0.5,
                state: State::Calm,
                since: now,
                quiet_since: None,
                level: 0,
                override_: None,
                counts: Counts::default(),
            },
            now,
        )
    }

    /// A new shield whose baseline starts at `per_hour` (at least the floor).
    pub fn seeded(now: u64, per_hour: f64) -> Shield {
        let mut s = Shield::new(now);
        s.baseline = per_hour.max(FLOOR_PER_HOUR);
        s
    }

    /// A shield as it was saved.
    pub fn restore(s: Saved, now: u64) -> Shield {
        Shield {
            minutes: VecDeque::new(),
            baseline: s.baseline.max(FLOOR_PER_HOUR),
            baseline_unpaid: s.baseline_unpaid.clamp(0.0, 1.0),
            hour: now / 3_600,
            hour_attempts: 0,
            hour_calm: s.state == State::Calm,
            state: s.state,
            since: s.since,
            quiet_since: s.quiet_since,
            level: s.level,
            level_at: now / 60,
            override_: s.override_,
            counts: s.counts,
            signals: Signals::default(),
        }
    }

    /// What to save.
    pub fn saved(&self) -> Saved {
        Saved {
            baseline: self.baseline,
            baseline_unpaid: self.baseline_unpaid,
            state: self.state,
            since: self.since,
            quiet_since: self.quiet_since,
            level: self.level,
            override_: self.override_,
            counts: self.counts,
        }
    }

    fn minute(&mut self, now: u64) -> &mut Minute {
        let at = now / 60;
        if self.minutes.back().is_none_or(|m| m.at != at) {
            self.minutes.push_back(Minute {
                at,
                attempts: 0,
                admitted: 0,
            });
            while self.minutes.len() > KEEP_MINUTES {
                self.minutes.pop_front();
            }
        }
        self.minutes.back_mut().expect("just pushed")
    }

    /// A verified invoice request arrived.
    pub fn attempt(&mut self, now: u64) {
        self.minute(now).attempts += 1;
        if now / 3_600 == self.hour {
            self.hour_attempts += 1;
        }
    }

    /// An invoice was admitted past a check (or on a pass).
    pub fn admitted(&mut self, now: u64) {
        self.minute(now).admitted += 1;
    }

    /// Count an outcome.
    pub fn count(&mut self, o: Outcome) {
        let c = &mut self.counts;
        match o {
            Outcome::Challenged => c.challenged += 1,
            Outcome::PassedPuzzle => c.passed_puzzle += 1,
            Outcome::PassedWork => c.passed_work += 1,
            Outcome::Wrong => c.wrong += 1,
            Outcome::Refused => c.refused += 1,
        }
    }

    /// Requests in the minutes after `from` (a minute index).
    fn since_minute(&self, from: u64, admitted: bool) -> u64 {
        self.minutes
            .iter()
            .filter(|m| m.at > from)
            .map(|m| u64::from(if admitted { m.admitted } else { m.attempts }))
            .sum()
    }

    fn usual(&self) -> f64 {
        self.baseline.max(FLOOR_PER_HOUR)
    }

    /// Recompute the signals and move the state. Returns whether anything
    /// worth saving changed.
    pub fn tick(&mut self, now: u64, inputs: Inputs, sensitivity: Sensitivity, cooldown_secs: u64) -> bool {
        let mut changed = false;
        let k = sensitivity.multiple();
        let minute = now / 60;

        // An hour ended: a calm one teaches the baselines.
        let hour = now / 3_600;
        if hour != self.hour {
            if self.hour_calm && hour == self.hour + 1 {
                let alpha = 1.0 - 0.5f64.powf(1.0 / HALF_LIFE_HOURS);
                self.baseline += alpha * (self.hour_attempts as f64 - self.baseline);
                self.baseline = self.baseline.max(FLOOR_PER_HOUR);
                if let Some(share) = self.signals.unpaid_share {
                    self.baseline_unpaid += alpha * (share - self.baseline_unpaid);
                }
            }
            self.hour = hour;
            self.hour_attempts = 0;
            self.hour_calm = self.state == State::Calm;
            changed = true;
        }

        let rate = self.since_minute(minute.saturating_sub(RATE_MINUTES), false) as f64 * (60.0 / RATE_MINUTES as f64);
        let rate_ratio = rate / self.usual();
        let unpaid_share = (inputs.recent >= UNPAID_MIN).then(|| inputs.unpaid as f64 / inputs.recent as f64);
        let unpaid_raised = unpaid_share.is_some_and(|s| s >= 0.9 && s >= self.baseline_unpaid + 0.3);
        let watch_raised = inputs.max_watched > 0 && inputs.watched * 2 >= inputs.max_watched;
        self.signals = Signals {
            rate_ratio,
            rate_raised: rate_ratio >= k,
            unpaid_share,
            unpaid_raised,
            watched: inputs.watched,
            watch_raised,
        };
        // The unpaid share lags (it judges invoices 15 to 75 minutes old), so
        // it only confirms a rise; staying up needs a signal of now.
        let any = self.signals.rate_raised || watch_raised;
        let up = (self.signals.rate_raised && unpaid_raised) || rate_ratio >= 2.0 * k || watch_raised;

        let before = (self.state, self.level);
        match self.state {
            State::Calm if up => {
                self.state = State::Challenging;
                self.since = now;
                self.quiet_since = None;
                self.counts = Counts::default();
                self.level_at = minute;
            }
            State::Challenging if !any => {
                self.state = State::Cooling;
                self.quiet_since = Some(now);
            }
            State::Cooling if any => {
                self.state = State::Challenging;
                self.quiet_since = None;
            }
            State::Cooling if self.quiet_since.is_some_and(|q| now.saturating_sub(q) >= cooldown_secs) => {
                self.state = State::Calm;
                self.since = now;
                self.quiet_since = None;
                self.level = 0;
            }
            _ => {}
        }
        // An hour the operator held lowered still teaches: they judged the traffic real.
        let held_down = self.override_.is_some_and(|o| !o.up && o.until >= now);
        if self.state != State::Calm && !held_down {
            self.hour_calm = false;
        }
        if self.state != State::Calm {
            // Escalation: once a minute, against the admitted rate.
            if minute > self.level_at {
                self.level_at = minute;
                let admitted = self.since_minute(minute.saturating_sub(ADMIT_MINUTES), true) as f64
                    * (60.0 / ADMIT_MINUTES as f64);
                let target = k * self.usual();
                if admitted > target {
                    self.level = (self.level + 1).min(MAX_LEVEL);
                } else if admitted < target / 2.0 {
                    self.level = self.level.saturating_sub(1);
                }
            }
        }
        if self.override_.is_some_and(|o| o.until < now) {
            self.override_ = None;
            changed = true;
        }
        changed || before != (self.state, self.level)
    }

    /// Whether requests are checked now, under `mode`.
    pub fn up(&self, now: u64, mode: Mode) -> bool {
        match mode {
            Mode::Always => true,
            Mode::Never => false,
            Mode::Auto => match self.override_.filter(|o| o.until >= now) {
                Some(o) => o.up,
                None => self.state != State::Calm,
            },
        }
    }

    /// The escalation level in effect (0 while lowered by an override).
    pub fn level(&self, now: u64, mode: Mode) -> u8 {
        if self.up(now, mode) {
            self.level
        } else {
            0
        }
    }

    /// Keep the shield up (`up`) or lowered until `until`; `None` clears it.
    pub fn set_override(&mut self, o: Option<Override>) {
        self.override_ = o;
    }

    /// The state as `get_shield` shows it.
    pub fn status(&self, now: u64, mode: Mode) -> Status {
        let from = (now / 60).saturating_sub(360);
        let effective = if self.up(now, mode) {
            if self.state == State::Calm {
                State::Challenging
            } else {
                self.state
            }
        } else {
            State::Calm
        };
        Status {
            state: effective,
            detected: self.state,
            since: self.since,
            level: self.level(now, mode),
            baseline_per_hour: self.usual(),
            signals: self.signals,
            counts: self.counts,
            override_: self.override_.filter(|o| o.until >= now),
            series: self
                .minutes
                .iter()
                .filter(|m| m.at > from)
                .map(|m| Point {
                    at: m.at * 60,
                    attempts: m.attempts,
                    admitted: m.admitted,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000 * 3_600;
    const N: Sensitivity = Sensitivity::Normal;

    fn quiet() -> Inputs {
        Inputs {
            recent: 0,
            unpaid: 0,
            watched: 0,
            max_watched: 5_000,
        }
    }

    /// `n` requests spread over the minute starting at `t`.
    fn burst(s: &mut Shield, t: u64, n: u32) {
        for i in 0..n {
            s.attempt(t + u64::from(i) % 60);
        }
    }

    #[test]
    fn a_confirmed_flood_raises_it_and_quiet_lowers_it_after_the_cooldown() {
        let mut s = Shield::new(T0);
        assert!(!s.up(T0, Mode::Auto));
        // 10 requests a minute = 600/h, 30x the floor: severe on its own.
        for m in 0..5 {
            burst(&mut s, T0 + m * 60, 10);
        }
        assert!(s.tick(T0 + 299, quiet(), N, 1_800));
        assert_eq!(s.status(T0 + 299, Mode::Auto).state, State::Challenging);
        assert!(s.up(T0 + 299, Mode::Auto));
        // Still raised, in the same minute: nothing changes.
        assert!(!s.tick(T0 + 299, quiet(), N, 1_800));
        // Fifteen quiet minutes later the rate signal falls: cooling.
        s.tick(T0 + 20 * 60, quiet(), N, 1_800);
        assert_eq!(s.saved().state, State::Cooling);
        assert!(s.up(T0 + 20 * 60, Mode::Auto), "cooling still checks");
        // Spam returns during cooling: back to challenging.
        burst(&mut s, T0 + 21 * 60, 200);
        s.tick(T0 + 21 * 60 + 59, quiet(), N, 1_800);
        assert_eq!(s.saved().state, State::Challenging);
        // Quiet again, then the cooldown passes: calm, level reset.
        s.tick(T0 + 40 * 60, quiet(), N, 1_800);
        assert_eq!(s.saved().state, State::Cooling);
        s.tick(T0 + 69 * 60, quiet(), N, 1_800);
        assert_eq!(s.saved().state, State::Cooling, "29 minutes is not 30");
        s.tick(T0 + 70 * 60, quiet(), N, 1_800);
        assert_eq!((s.saved().state, s.saved().level), (State::Calm, 0));
    }

    #[test]
    fn a_moderate_rise_needs_the_unpaid_signal_too() {
        let mut s = Shield::new(T0);
        // 2 a minute over 15 minutes = 120/h: 6x the floor (at least 5x, under 10x).
        for m in 0..15 {
            burst(&mut s, T0 + m * 60, 2);
        }
        let t = T0 + 15 * 60;
        s.tick(t, quiet(), N, 1_800);
        assert!(s.status(t, Mode::Auto).signals.rate_raised);
        assert_eq!(s.saved().state, State::Calm, "rate alone, below severe");
        // Too few recent invoices to judge the unpaid share.
        let few = Inputs {
            recent: 19,
            unpaid: 19,
            ..quiet()
        };
        s.tick(t, few, N, 1_800);
        assert_eq!(s.status(t, Mode::Auto).signals.unpaid_share, None);
        // 95 % unpaid confirms it.
        let fake = Inputs {
            recent: 40,
            unpaid: 38,
            ..quiet()
        };
        s.tick(t, fake, N, 1_800);
        assert_eq!(s.saved().state, State::Challenging);
        // Low sensitivity needs 10x.
        let mut low = Shield::new(T0);
        for m in 0..15 {
            burst(&mut low, T0 + m * 60, 2);
        }
        low.tick(t, fake, Sensitivity::Low, 1_800);
        assert_eq!(low.saved().state, State::Calm);
    }

    #[test]
    fn watch_load_raises_it_alone() {
        let mut s = Shield::new(T0);
        s.tick(
            T0,
            Inputs {
                watched: 2_499,
                ..quiet()
            },
            N,
            1_800,
        );
        assert_eq!(s.saved().state, State::Calm);
        s.tick(
            T0,
            Inputs {
                watched: 2_500,
                ..quiet()
            },
            N,
            1_800,
        );
        assert_eq!(s.saved().state, State::Challenging);
        let none = Inputs {
            max_watched: 0,
            ..quiet()
        };
        let mut t = Shield::new(T0);
        t.tick(T0, none, N, 1_800);
        assert_eq!(t.saved().state, State::Calm);
    }

    #[test]
    fn the_baseline_learns_only_in_calm_hours() {
        let mut s = Shield::new(T0);
        // A calm hour of 60 requests (1 a minute: 3x, below normal's 5x).
        for m in 0..60 {
            burst(&mut s, T0 + m * 60, 1);
            s.tick(T0 + m * 60 + 30, quiet(), N, 1_800);
        }
        assert_eq!(s.saved().state, State::Calm);
        s.tick(T0 + 3_600, quiet(), N, 1_800);
        let learned = s.saved().baseline;
        assert!(learned > FLOOR_PER_HOUR && learned < 21.0, "{learned}");
        // An hour with the shield up teaches nothing.
        s.set_override(None);
        s.tick(
            T0 + 3_600,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        for m in 0..60 {
            burst(&mut s, T0 + 3_600 + m * 60, 50);
        }
        s.tick(
            T0 + 7_200,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        assert_eq!(s.saved().baseline, learned);
        // A gap of more than an hour teaches nothing either.
        let mut g = Shield::new(T0);
        burst(&mut g, T0, 5);
        g.tick(T0 + 3 * 3_600, quiet(), N, 1_800);
        assert_eq!(g.saved().baseline, FLOOR_PER_HOUR);
        // The unpaid baseline moves with a calm hour's share.
        let mut u = Shield::new(T0);
        u.tick(
            T0,
            Inputs {
                recent: 30,
                unpaid: 3,
                ..quiet()
            },
            N,
            1_800,
        );
        u.tick(T0 + 3_600, quiet(), N, 1_800);
        assert!(u.saved().baseline_unpaid < 0.5);
    }

    #[test]
    fn escalation_follows_the_admitted_rate() {
        let mut s = Shield::new(T0);
        s.tick(
            T0,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        assert_eq!(s.level(T0, Mode::Auto), 0);
        // 10 admitted a minute = 600/h, over the target 5 x 20 = 100/h.
        for m in 1..=20u64 {
            let t = T0 + m * 60;
            for _ in 0..10 {
                s.admitted(t);
            }
            s.tick(
                t,
                Inputs {
                    watched: 5_000,
                    ..quiet()
                },
                N,
                1_800,
            );
        }
        assert_eq!(s.level(T0 + 1_200, Mode::Auto), MAX_LEVEL, "capped");
        // Nothing admitted: the level comes down a step a minute.
        let t = T0 + 30 * 60;
        s.tick(
            t,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        assert_eq!(s.saved().level, MAX_LEVEL - 1);
        // Between half the target and the target (60/h: 5 in 5 minutes) it holds.
        for _ in 0..5 {
            s.admitted(t + 61);
        }
        s.tick(
            t + 61,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        assert_eq!(s.saved().level, MAX_LEVEL - 1);
        // Lowered by an override, no extra work is asked.
        s.set_override(Some(Override {
            up: false,
            until: t + 3_600,
        }));
        assert_eq!(s.level(t + 61, Mode::Auto), 0);
    }

    #[test]
    fn a_seeded_baseline_and_hours_held_lowered_teach() {
        assert_eq!(Shield::seeded(T0, 150.0).saved().baseline, 150.0);
        assert_eq!(Shield::seeded(T0, 3.0).saved().baseline, FLOOR_PER_HOUR);
        // Up on watch load, but held lowered by the operator for the hour: it learns.
        let mut s = Shield::new(T0);
        s.set_override(Some(Override {
            up: false,
            until: T0 + 7_200,
        }));
        for m in 0..60 {
            burst(&mut s, T0 + m * 60, 5);
            s.tick(
                T0 + m * 60 + 30,
                Inputs {
                    watched: 5_000,
                    ..quiet()
                },
                N,
                1_800,
            );
        }
        assert_eq!(s.saved().state, State::Challenging);
        s.tick(
            T0 + 3_600,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        assert!(s.saved().baseline > FLOOR_PER_HOUR);
    }

    #[test]
    fn modes_and_overrides() {
        let mut s = Shield::new(T0);
        assert!(s.up(T0, Mode::Always));
        assert!(!s.up(T0, Mode::Never));
        assert_eq!(s.status(T0, Mode::Always).state, State::Challenging);
        s.set_override(Some(Override {
            up: true,
            until: T0 + 60,
        }));
        assert!(s.up(T0 + 60, Mode::Auto));
        assert_eq!(s.status(T0, Mode::Auto).override_.map(|o| o.up), Some(true));
        assert!(!s.up(T0 + 61, Mode::Auto), "expired");
        assert_eq!(s.status(T0 + 61, Mode::Auto).override_, None);
        // A tick forgets an expired override and says so.
        assert!(s.tick(T0 + 61, quiet(), N, 1_800));
        assert_eq!(s.saved().override_, None);
        s.set_override(Some(Override {
            up: false,
            until: T0 + 600,
        }));
        s.tick(
            T0 + 61,
            Inputs {
                watched: 5_000,
                ..quiet()
            },
            N,
            1_800,
        );
        assert!(!s.up(T0 + 62, Mode::Auto));
        assert_eq!(s.status(T0 + 62, Mode::Auto).state, State::Calm);
        assert_eq!(s.status(T0 + 62, Mode::Auto).detected, State::Challenging);
    }

    #[test]
    fn counts_series_and_restore() {
        let mut s = Shield::new(T0);
        for o in [
            Outcome::Challenged,
            Outcome::PassedPuzzle,
            Outcome::PassedWork,
            Outcome::Wrong,
            Outcome::Refused,
        ] {
            s.count(o);
        }
        assert_eq!(
            s.saved().counts,
            Counts {
                challenged: 1,
                passed_puzzle: 1,
                passed_work: 1,
                wrong: 1,
                refused: 1
            }
        );
        // A day and more of minutes: only a day is kept, 6 hours shown.
        for m in 0..(KEEP_MINUTES as u64 + 10) {
            s.attempt(T0 + m * 60);
        }
        s.admitted(T0 + (KEEP_MINUTES as u64 + 9) * 60);
        assert_eq!(s.minutes.len(), KEEP_MINUTES);
        let now = T0 + (KEEP_MINUTES as u64 + 9) * 60;
        let st = s.status(now, Mode::Auto);
        assert_eq!(st.series.len(), 360);
        assert_eq!(st.series.last().unwrap().admitted, 1);
        assert_eq!(st.baseline_per_hour, FLOOR_PER_HOUR);
        // Saved and restored, it is the same shield; odd saved values are tamed.
        let saved = s.saved();
        assert_eq!(Shield::restore(saved.clone(), now).saved(), saved);
        let odd = Saved {
            baseline: 1.0,
            baseline_unpaid: 3.0,
            ..saved
        };
        let r = Shield::restore(odd, now).saved();
        assert_eq!((r.baseline, r.baseline_unpaid), (FLOOR_PER_HOUR, 1.0));
    }
}
