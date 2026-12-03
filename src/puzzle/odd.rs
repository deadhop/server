//! Twelve tiles: ten of one shape and two of a similar but different one.

use super::canvas::{disc, poly, rect, star, Canvas, Pen, P};
use super::rng::Rng;
use super::Bitmap;

/// Shapes that look alike at a glance but differ on a second look, in pairs (2i, 2i + 1).
pub(super) const PAIRS: usize = 5;

/// The shape as one or more polygons of radius about 1.
fn shape(id: usize) -> Vec<Vec<P>> {
    let a = 0.3;
    vec![match id {
        0 => star(5, 0.42),
        1 => star(6, 0.5),
        2 => poly(4),
        3 => poly(5),
        4 => poly(3).into_iter().map(|(x, y)| (x, y + 0.2)).collect(),
        5 => vec![(0.0, -0.8), (0.9, 0.7), (0.0, 0.2), (-0.9, 0.7)],
        6 => disc((0.0, 0.0), 0.9),
        7 => poly(6),
        8 => return vec![rect(-a, -1.0, a, 1.0).into(), rect(-1.0, -a, 1.0, a).into()],
        _ => return vec![rect(-a, -1.0, a, a).into(), rect(-1.0, -a, 1.0, a).into()],
    }]
}

fn tile(rng: &mut Rng, id: usize) -> Bitmap {
    let mut c = Canvas::new(48, 48);
    c.speckle(rng, 60, 1);
    let s = rng.range(14.0, 19.0);
    let at = (24.0 + rng.range(-3.0, 3.0), 24.0 + rng.range(-3.0, 3.0));
    let level = rng.ink();
    let mut pen = Pen::new(&mut c, at, (s, s), rng.range(0.0, 360.0), 0.0);
    shape(id).iter().for_each(|pts| pen.fill(pts, level));
    c.bitmap()
}

/// Returns the tiles, the shape of each, and the two odd positions (in order).
pub(super) fn draw(rng: &mut Rng) -> (Vec<Bitmap>, [usize; 12], (usize, usize)) {
    let pair = 2 * rng.below(PAIRS);
    let flip = usize::from(rng.coin());
    let (common, odd) = (pair + flip, pair + 1 - flip);
    let a = rng.below(12);
    let b = (a + 1 + rng.below(11)) % 12;
    let mut ids = [common; 12];
    (ids[a], ids[b]) = (odd, odd);
    let tiles = ids.iter().map(|&id| tile(rng, id)).collect();
    (tiles, ids, (a.min(b), a.max(b)))
}
