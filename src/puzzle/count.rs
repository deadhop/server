//! Count the filled shapes of one kind among hollow ones and other kinds.

use super::canvas::{disc, poly, Canvas, Pen, P};
use super::rng::Rng;
use super::{Bitmap, Shape};

const SHAPES: [Shape; 3] = [Shape::Circle, Shape::Square, Shape::Triangle];
/// The shapes sit one per 25x25 cell, so they never overlap or leave the image.
const CELL: f32 = 25.0;

/// The outline, centred, and its radius: the three have about the same area at the same size.
fn outline(shape: &Shape) -> (Vec<P>, f32) {
    let (pts, r) = match shape {
        Shape::Circle => (disc((0.0, 0.0), 1.0), 1.0),
        Shape::Square => (poly(4), 1.25),
        Shape::Triangle => (poly(3), 1.45),
    };
    (pts.into_iter().map(|(x, y)| (x * r, y * r)).collect(), r)
}

/// Returns the image, the shape asked about, how many filled ones of it there are, and every
/// shape drawn (with whether it is filled).
pub(super) fn draw(rng: &mut Rng) -> (Bitmap, Shape, usize, Vec<(Shape, bool)>) {
    let mut c = Canvas::new(200, 100);
    c.speckle(rng, 300, 1);
    let of = SHAPES[rng.below(3)];
    let n = 3 + rng.below(12);
    let others: Vec<&Shape> = SHAPES.iter().filter(|s| **s != of).take(1 + rng.below(2)).collect();
    let mut items = vec![(of, true); n];
    items.extend((0..1 + rng.below(3)).map(|_| (of, false)));
    items.extend((0..5 + rng.below(8)).map(|_| (*others[rng.below(others.len())], rng.coin())));
    let mut cells: Vec<(usize, usize)> = (0..8).flat_map(|x| (0..4).map(move |y| (x, y))).collect();
    rng.shuffle(&mut cells);
    for (item, &(cx, cy)) in items.iter().zip(&cells) {
        let (pts, reach) = outline(&item.0);
        let size = (rng.range(6.5, 7.5) * if item.1 { 1.0 } else { 1.08 }).min((CELL / 2.0 - 1.5) / reach);
        let slack = CELL / 2.0 - 1.5 - size * reach;
        let (x, y) = ((cx as f32 + 0.5) * CELL, (cy as f32 + 0.5) * CELL);
        let at = (x + rng.range(-slack, slack), y + rng.range(-slack, slack));
        let level = rng.ink();
        let mut pen = Pen::new(&mut c, at, (size, size), rng.range(0.0, 360.0), 0.0);
        match item.1 {
            true => pen.fill(&pts, level),
            false => pen.ring(&pts, 1.2, level),
        }
    }
    let (at, len) = ((rng.range(20.0, 180.0), rng.range(15.0, 85.0)), rng.range(30.0, 50.0));
    c.scribble(rng, at, len);
    (c.bitmap(), of, n, items)
}
