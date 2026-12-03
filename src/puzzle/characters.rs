//! Five distorted characters from a stroke font.

use super::canvas::{Canvas, Tf, P};
use super::rng::Rng;
use super::Bitmap;
use std::f32::consts::TAU;

/// The symbols, chosen so that no two are easily confused once distorted.
pub(super) const ALPHABET: &[u8; 24] = b"ACDEFHJKLMNPRTUVWXY34679";

/// Strokes per symbol (in [`ALPHABET`] order, separated by `|`), on a grid 0..=6 wide and 0..=9 high (y down):
/// each stroke is a run of two-digit points `xy`; a leading `~` smooths it into a curve.
pub(super) const FONT: &str =
    "093069 1656|~615010010108195968|00306267390900|60000969 0454|600009 0454|0009 6069 0464|\
    ~6067591907 2060|0009 6006 2469|000969|0900366069|09006960|09004061644505|09004061644505 3569|0060 3039|\
    ~000719596760|003960|0019335960|0069 6009|003460 3439|~012050624424 ~446668491908|59500666|\
    ~50210407294967553406|006049 2464|~19486562402002143563";

/// Chaikin corner cutting, keeping both ends.
fn smooth(pts: &[P]) -> Vec<P> {
    let mut out = vec![pts[0]];
    for s in pts.windows(2) {
        let (a, b) = (s[0], s[1]);
        out.push((0.75 * a.0 + 0.25 * b.0, 0.75 * a.1 + 0.25 * b.1));
        out.push((0.25 * a.0 + 0.75 * b.0, 0.25 * a.1 + 0.75 * b.1));
    }
    out.push(pts[pts.len() - 1]);
    out
}

/// One symbol (index into [`ALPHABET`]), distorted at random, as strokes around the origin.
fn glyph(rng: &mut Rng, g: usize) -> Vec<Vec<P>> {
    let h = rng.range(32.0, 40.0);
    let scale = (h * rng.range(0.5, 0.6), h);
    let tf = Tf::new((0.0, 0.0), scale, rng.range(-25.0, 25.0), rng.range(-0.15, 0.15));
    let strokes = FONT.split('|').nth(g).unwrap_or_default().split_whitespace();
    strokes
        .map(|stroke| {
            let digits = stroke.trim_start_matches('~').as_bytes().as_chunks::<2>().0;
            let pts: Vec<P> = digits
                .iter()
                .map(|&[x, y]| (f32::from(x - b'0') / 6.0 - 0.5, f32::from(y - b'0') / 9.0 - 0.5))
                .collect();
            let pts = if stroke.starts_with('~') {
                smooth(&smooth(&pts))
            } else {
                pts
            };
            tf.map(&pts)
        })
        .collect()
}

/// The horizontal extent of some strokes.
fn span(strokes: &[Vec<P>]) -> (f32, f32) {
    let xs = strokes.iter().flatten().map(|p| p.0);
    (xs.clone().fold(f32::MAX, f32::min), xs.fold(f32::MIN, f32::max))
}

/// Returns the image and its five symbols.
pub(super) fn draw(rng: &mut Rng) -> (Bitmap, String) {
    let mut c = Canvas::new(200, 72);
    let (mut answer, mut glyphs) = (String::new(), Vec::new());
    for _ in 0..5 {
        let g = rng.below(ALPHABET.len());
        answer.push(char::from(ALPHABET[g]));
        glyphs.push((glyph(rng, g), rng.range(2.0, 2.8), rng.ink(), rng.range(-4.0, 4.0)));
    }
    // Side by side by their actual widths; the gaps shrink only if they would not fit.
    let ink: f32 = glyphs.iter().map(|(s, r, ..)| span(s).1 - span(s).0 + 2.0 * r).sum();
    let gap = rng.range(4.0, 10.0).min((188.0 - ink) / 4.0);
    let mut x = (200.0 - ink - 4.0 * gap) / 2.0;
    for (strokes, r, level, dy) in &glyphs {
        let (lo, hi) = span(strokes);
        for s in strokes {
            let pts: Vec<P> = s.iter().map(|p| (p.0 - lo + r + x, p.1 + 36.0 + dy)).collect();
            c.path(&pts, *r, *level);
        }
        x += hi - lo + 2.0 * r + gap;
    }
    // Two sine-ish curves across the whole image: one in the noise level, one thin at an ink level.
    let r = rng.range(1.0, 1.6);
    for (r, level) in [(r, 1), (r - 0.1, rng.ink())] {
        let (y0, y1, amp) = (rng.range(12.0, 60.0), rng.range(12.0, 60.0), rng.range(4.0, 12.0));
        let (freq, phase) = (rng.range(0.6, 1.6) * TAU, rng.range(0.0, TAU));
        let curve = |t: f32| (t * 210.0 - 5.0, y0 + (y1 - y0) * t + amp * (freq * t + phase).sin());
        c.path(&(0..=40).map(|i| curve(i as f32 / 40.0)).collect::<Vec<P>>(), r, level);
    }
    let wave = |rng: &mut Rng, n: usize, amp: f32| {
        let (len, phase, amp) = (rng.range(40.0, 90.0), rng.range(0.0, TAU), rng.range(amp / 2.0, amp));
        let at = |i: usize| amp * (i as f32 / len * TAU + phase).sin();
        (0..n).map(at).collect::<Vec<f32>>()
    };
    let (dx, dy) = (wave(rng, 72, 3.0), wave(rng, 200, 4.0));
    let mut c = c.warp(&dx, &dy);
    c.speckle(rng, 500, 1);
    (c.bitmap(), answer)
}
