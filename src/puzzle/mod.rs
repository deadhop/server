//! Small bitmap captcha puzzles: everything a client gets is pixels, at 2 bits per pixel.
//!
//! Grey levels: 0 background, 1 noise, 2 secondary ink, 3 ink. Generation is a pure function of
//! the kind and a 32-byte seed.

mod canvas;
mod characters;
mod count;
mod odd;
mod rng;
mod upright;

use base64::Engine;
use rng::Rng;

/// The kinds of puzzle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Read five distorted characters.
    Characters,
    /// Turn a rotated picture upright.
    Upright,
    /// Pick the two tiles out of twelve that differ.
    Odd,
    /// Count the filled shapes of one kind.
    Count,
}

impl Kind {
    /// Every kind, in code order.
    pub const ALL: [Kind; 4] = [Kind::Characters, Kind::Upright, Kind::Odd, Kind::Count];

    /// The kind's name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Characters => "characters",
            Kind::Upright => "upright",
            Kind::Odd => "odd",
            Kind::Count => "count",
        }
    }

    /// The kind named `s` (as [`Kind::as_str`] gives it).
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// A one-byte code, 1..=4 in [`Kind::ALL`] order.
    pub fn code(self) -> u8 {
        self as u8 + 1
    }

    /// The kind with code `c`.
    pub fn from_code(c: u8) -> Option<Kind> {
        Kind::ALL.get(usize::from(c).wrapping_sub(1)).copied()
    }

    /// log2 of the number of possible answers: what one blind guess is worth.
    pub fn entropy_bits(self) -> f64 {
        match self {
            Kind::Characters => 5.0 * 24f64.log2(),
            Kind::Upright => 24f64.log2(),
            Kind::Odd => 66f64.log2(),
            Kind::Count => 12f64.log2(),
        }
    }
}

/// A 2-bit greyscale image: 4 pixels per byte, row-major, most significant bits first, rows not padded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitmap {
    /// Width in pixels.
    pub w: u16,
    /// Height in pixels.
    pub h: u16,
    /// `ceil(w * h / 4)` bytes; pixel `i` is bits `6 - 2 * (i % 4)` and up of byte `i / 4`.
    pub px: Vec<u8>,
}

impl Bitmap {
    /// The packed pixels in standard base64 (with padding).
    pub fn base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.px)
    }

    /// The grey level 0..=3 at (x, y); 0 outside the image.
    pub fn get(&self, x: u16, y: u16) -> u8 {
        if x >= self.w || y >= self.h {
            return 0;
        }
        let i = usize::from(y) * usize::from(self.w) + usize::from(x);
        self.px.get(i / 4).map_or(0, |b| (b >> (6 - 2 * (i % 4))) & 3)
    }
}

/// The shape a [`Kind::Count`] puzzle asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A circle.
    Circle,
    /// A square.
    Square,
    /// A triangle.
    Triangle,
}

impl Shape {
    /// The shape's name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Shape::Circle => "circle",
            Shape::Square => "square",
            Shape::Triangle => "triangle",
        }
    }
}

/// A generated puzzle: what to show, and the answer to expect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Puzzle {
    /// The kind of puzzle.
    pub kind: Kind,
    /// The picture (characters 200x72, upright 160x160, count 200x100).
    pub image: Option<Bitmap>,
    /// For [`Kind::Odd`]: twelve 48x48 tiles.
    pub tiles: Option<Vec<Bitmap>>,
    /// For [`Kind::Count`]: the shape to count.
    pub of: Option<Shape>,
    /// For [`Kind::Upright`]: the number of clockwise steps in a full turn (24).
    pub turn_steps: Option<u8>,
    /// The expected answer, as [`normalise`] gives it.
    pub answer: String,
}

/// Generates a puzzle of `kind`, fully determined by `seed`.
pub fn generate(kind: Kind, seed: [u8; 32]) -> Puzzle {
    let mut rng = Rng::new(seed, kind.code());
    let mut p = Puzzle {
        kind,
        image: None,
        tiles: None,
        of: None,
        turn_steps: None,
        answer: String::new(),
    };
    match kind {
        Kind::Characters => {
            let (image, answer) = characters::draw(&mut rng);
            (p.image, p.answer) = (Some(image), answer);
        }
        Kind::Upright => {
            let (image, _, answer) = upright::draw(&mut rng);
            (p.image, p.turn_steps, p.answer) = (Some(image), Some(upright::STEPS), answer.to_string());
        }
        Kind::Odd => {
            let (tiles, _, odd) = odd::draw(&mut rng);
            (p.tiles, p.answer) = (Some(tiles), format!("{},{}", odd.0, odd.1));
        }
        Kind::Count => {
            let (image, of, n, _) = count::draw(&mut rng);
            (p.image, p.of, p.answer) = (Some(image), Some(of), n.to_string());
        }
    }
    p
}

/// A non-negative decimal integer with nothing else in it.
fn number(s: &str) -> Option<u32> {
    s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse().ok()).flatten()
}

/// Brings a typed answer to the form of [`Puzzle::answer`]; `None` if it can't be a valid answer.
pub fn normalise(kind: Kind, raw: &str) -> Option<String> {
    let squeezed: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    match kind {
        Kind::Characters => {
            let s = squeezed.to_ascii_uppercase();
            (s.len() == 5 && s.bytes().all(|b| characters::ALPHABET.contains(&b))).then_some(s)
        }
        Kind::Upright => number(&squeezed).map(|n| (n % u32::from(upright::STEPS)).to_string()),
        Kind::Odd => {
            let mut v = squeezed.split(',').map(number).collect::<Option<Vec<u32>>>()?;
            v.sort_unstable();
            (v.len() == 2 && v[0] != v[1] && v[1] < 12).then(|| format!("{},{}", v[0], v[1]))
        }
        Kind::Count => number(raw.trim()).filter(|&n| n <= 99).map(|n| n.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn seed(i: u32) -> [u8; 32] {
        std::array::from_fn(|j| (i >> (8 * (j % 4))) as u8 ^ (j / 4) as u8)
    }

    #[test]
    fn kinds_round_trip() {
        for (i, k) in Kind::ALL.into_iter().enumerate() {
            let got = (k.code(), Kind::from_code(k.code()), Kind::parse(k.as_str()));
            assert_eq!(got, (i as u8 + 1, Some(k), Some(k)));
        }
        assert_eq!(Kind::ALL.map(Kind::as_str), ["characters", "upright", "odd", "count"]);
        let none = (Kind::from_code(0), Kind::from_code(5), Kind::parse("Odd"));
        assert_eq!(none, (None, None, None));
        let bits = Kind::ALL.map(|k| (k.entropy_bits() * 1000.0).round());
        assert_eq!(bits, [22925.0, 4585.0, 6044.0, 3585.0]);
        let shapes = [Shape::Circle, Shape::Square, Shape::Triangle].map(Shape::as_str);
        assert_eq!(shapes, ["circle", "square", "triangle"]);
        assert_eq!(Kind::ALL.iter().collect::<HashSet<_>>().len(), 4);
        assert_eq!(characters::FONT.split('|').count(), characters::ALPHABET.len());
    }

    #[test]
    fn packing_has_no_row_padding() {
        let mut c = canvas::Canvas::new(5, 3);
        c.dot((2.5, 1.5), 0.4, 3);
        c.dot((4.5, 2.5), 0.4, 2);
        c.dot((-9.0, -9.0), 0.4, 3);
        let b = c.bitmap();
        let got = (b.w, b.h, b.px.clone(), b.base64());
        assert_eq!(got, (5, 3, vec![0, 3, 0, 8], "AAMACA==".into()));
        let px = [b.get(2, 1), b.get(4, 2), b.get(0, 0), b.get(5, 0), b.get(0, 3)];
        assert_eq!(px, [3, 2, 0, 0, 0]);
    }

    #[test]
    fn normalise_accepts_and_rejects() {
        let good = [
            (Kind::Characters, " ac d\te7 ", "ACDE7"),
            (Kind::Upright, " 2 5 ", "1"),
            (Kind::Upright, "4294967295", "15"),
            (Kind::Odd, " 11 , 0", "0,11"),
            (Kind::Count, " 099\n", "99"),
        ];
        for (kind, raw, answer) in good {
            assert_eq!(normalise(kind, raw).as_deref(), Some(answer));
        }
        let bad = [
            (Kind::Characters, &["ACDE", "ACDEFH", "ACDE0", "ACDEB", "ACDÉ7", ""][..]),
            (Kind::Upright, &["", "-1", "+5", "1.0", "x", "4294967296"]),
            (Kind::Odd, &["3", "3,3", "3,12", "1,2,3", "a,1", "", ",", "-1,2"]),
            (Kind::Count, &["100", "1 2", "", "-3", "+3", "three"]),
        ];
        for (kind, raws) in bad {
            assert!(raws.iter().all(|raw| normalise(kind, raw).is_none()));
        }
    }

    #[test]
    fn every_puzzle_is_small_and_answers_itself() {
        let seeds: Vec<[u8; 32]> = [[0; 32], [0xFF; 32]].into_iter().chain((0..2000).map(seed)).collect();
        for kind in Kind::ALL {
            for s in &seeds {
                let p = generate(kind, *s);
                let bitmaps = p.image.iter().chain(p.tiles.iter().flatten());
                let size: usize = bitmaps.map(|b| b.base64().len()).sum();
                assert!(size <= 12_000);
                assert_eq!(normalise(kind, &p.answer).as_ref(), Some(&p.answer));
                let shown = (
                    p.image.map(|b| (b.w, b.h)),
                    p.tiles.map(|t| t.len()),
                    p.of.is_some(),
                    p.turn_steps,
                );
                let expected = match kind {
                    Kind::Characters => (Some((200, 72)), None, false, None),
                    Kind::Upright => (Some((160, 160)), None, false, Some(24)),
                    Kind::Odd => (None, Some(12), false, None),
                    Kind::Count => (Some((200, 100)), None, true, None),
                };
                assert_eq!(shown, expected);
            }
        }
    }

    #[test]
    fn deterministic_and_seed_sensitive() {
        for kind in Kind::ALL {
            let p = generate(kind, seed(7));
            assert_eq!(p, generate(kind, seed(7)));
            assert_eq!(format!("{p:?}"), format!("{:?}", p.clone()));
            let mut flipped = seed(7);
            flipped[31] ^= 1;
            assert!(p != generate(kind, seed(8)) && p != generate(kind, flipped));
        }
    }

    #[test]
    fn answers_match_what_is_drawn() {
        let mut seen: [HashSet<usize>; 5] = Default::default();
        for i in 0..2000 {
            let rng = |kind: Kind| Rng::new(seed(i), kind.code());
            seen[0].extend(generate(Kind::Characters, seed(i)).answer.bytes().map(usize::from));

            let (_, object, turn) = upright::draw(&mut rng(Kind::Upright));
            seen[1].insert(object * 100 + usize::from(turn));

            let (tiles, ids, (a, b)) = odd::draw(&mut rng(Kind::Odd));
            assert!(tiles.iter().all(|t| (t.w, t.h, t.px.len()) == (48, 48, 576)));
            let copies = |j: usize| ids.iter().filter(|&&x| x == ids[j]).count();
            let odd: Vec<usize> = (0..12).filter(|&j| copies(j) == 2).collect();
            assert_eq!(odd, vec![a, b]);
            assert_eq!(ids.iter().map(|id| id / 2).collect::<HashSet<_>>().len(), 1);
            seen[2].insert(ids[a]);

            let (_, of, n, items) = count::draw(&mut rng(Kind::Count));
            assert_eq!(items.iter().filter(|(s, filled)| *s == of && *filled).count(), n);
            assert!(items.iter().filter(|(s, _)| *s != of).count() >= 5);
            seen[3].insert(n);
            let kinds: HashSet<&str> = items.iter().map(|(s, _)| (*s).as_str()).collect();
            seen[4].insert(kinds.len());
        }
        let turns: HashSet<usize> = seen[1].iter().map(|t| t % 100).collect();
        let objects: HashSet<usize> = seen[1].iter().map(|t| t / 100).collect();
        let lens = [seen[0].len(), turns.len(), objects.len(), seen[2].len()];
        assert_eq!(lens, [24, 24, 8, 10]);
        let counts = (seen[3].iter().min(), seen[3].iter().max(), seen[3].len());
        assert_eq!(counts, (Some(&3), Some(&14), 12));
        assert_eq!(seen[4], HashSet::from([2, 3]));
    }
}
