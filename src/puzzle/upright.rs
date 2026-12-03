//! An everyday object turned by a multiple of 15 degrees.

use super::canvas::{arc, disc, rect, Canvas, Pen};
use super::rng::Rng;
use super::Bitmap;

/// Clockwise steps in a full turn.
pub(super) const STEPS: u8 = 24;

/// Each object is drawn upright in a box of -1..1 (y down) and must be clearly the right way up.
const OBJECTS: [fn(&mut Pen); 8] = [house, cup, tree, bottle, bell, umbrella, lamp, person];
const W: f32 = 3.5;

fn house(p: &mut Pen) {
    p.ring(&rect(-0.6, -0.1, 0.6, 0.9), W, 3);
    p.fill(&[(-0.85, -0.05), (0.0, -0.85), (0.85, -0.05)], 3);
    p.fill(&rect(0.35, -0.75, 0.55, -0.4), 3);
    p.fill(&rect(-0.15, 0.4, 0.15, 0.9), 2);
    p.fill(&rect(-0.45, 0.1, -0.25, 0.3), 2);
}

fn cup(p: &mut Pen) {
    p.ring(&[(-0.6, -0.4), (0.6, -0.4), (0.45, 0.55), (-0.45, 0.55)], W, 3);
    p.line(&arc((0.58, 0.05), (0.3, 0.25), -0.25, 0.25, 12), W, 3);
    p.line(&[(-0.85, 0.75), (0.85, 0.75)], W, 3);
    for x in [-0.25, 0.1] {
        p.line(&[(x, -0.55), (x + 0.1, -0.7), (x, -0.85), (x + 0.1, -1.0)], 2.0, 2);
    }
}

fn tree(p: &mut Pen) {
    p.fill(&rect(-0.12, 0.45, 0.12, 0.95), 2);
    for (y, w) in [(0.5, 0.75), (0.1, 0.6), (-0.3, 0.45)] {
        p.fill(&[(-w, y), (0.0, y - 0.65), (w, y)], 3);
    }
}

fn bottle(p: &mut Pen) {
    let outline = [(-0.38, 0.95), (0.38, 0.95), (0.38, -0.1), (0.13, -0.45), (0.13, -0.8)];
    let mut pts: Vec<_> = outline.iter().map(|&(x, y)| (-x, y)).collect();
    pts.extend(outline.iter().rev());
    p.ring(&pts, W, 3);
    p.fill(&rect(-0.17, -0.98, 0.17, -0.8), 3);
    p.fill(&rect(-0.38, 0.2, 0.38, 0.6), 2);
}

fn bell(p: &mut Pen) {
    let side = [(0.8, 0.5), (0.55, 0.3), (0.5, -0.2), (0.3, -0.55), (0.0, -0.62)];
    let mut pts: Vec<_> = side.to_vec();
    pts.extend(side.iter().rev().map(|&(x, y)| (-x, y)));
    p.fill(&pts, 2);
    p.ring(&pts, W, 3);
    p.fill(&disc((0.0, 0.72), 0.17), 3);
    p.line(&arc((0.0, -0.75), (0.15, 0.15), 0.0, 1.0, 16), W * 0.7, 3);
}

fn umbrella(p: &mut Pen) {
    let mut canopy = arc((0.0, 0.0), (0.9, 0.8), 0.5, 1.0, 20);
    for i in 0..4 {
        let x = 0.9 - 0.45 * i as f32;
        canopy.extend(arc((x - 0.225, 0.0), (0.225, 0.12), 0.0, -0.5, 6));
    }
    p.fill(&canopy, 3);
    p.line(&[(0.0, -0.8), (0.0, -0.98)], W, 3);
    p.line(&[(0.0, 0.0), (0.0, 0.7)], W, 3);
    p.line(&arc((-0.2, 0.7), (0.2, 0.2), 0.0, 0.5, 10), W, 3);
}

fn lamp(p: &mut Pen) {
    p.fill(&[(-0.3, -0.85), (0.3, -0.85), (0.6, -0.25), (-0.6, -0.25)], 3);
    p.line(&[(0.0, -0.25), (0.0, 0.75)], W, 3);
    p.fill(&[(-0.3, 0.75), (0.3, 0.75), (0.5, 0.95), (-0.5, 0.95)], 3);
    p.line(&[(0.35, -0.25), (0.35, 0.1)], 1.5, 2);
}

fn person(p: &mut Pen) {
    p.fill(&disc((0.0, -0.72), 0.2), 3);
    p.line(&[(0.0, -0.5), (0.0, 0.25)], W, 3);
    p.line(&[(-0.55, -0.05), (0.0, -0.35), (0.55, -0.05)], W, 3);
    p.line(&[(-0.35, 0.95), (0.0, 0.25), (0.35, 0.95)], W, 3);
}

/// Returns the image, the object drawn, and the clockwise steps that make it upright again.
pub(super) fn draw(rng: &mut Rng) -> (Bitmap, usize, u8) {
    let mut c = Canvas::new(160, 160);
    c.speckle(rng, 400, 1);
    let (object, k) = (rng.below(OBJECTS.len()), rng.below(usize::from(STEPS)) as u8);
    let s = rng.range(56.0, 66.0);
    let mut pen = Pen::new(&mut c, (80.0, 80.0), (s, s), f32::from(k) * 15.0, 0.0);
    OBJECTS[object](&mut pen);
    // One thin stroke in a corner, clear of the object, pointing anywhere.
    let a = (45.0 + 90.0 * rng.below(4) as f32 + rng.range(-6.0, 6.0)).to_radians();
    let (d, len) = (rng.range(88.0, 93.0), rng.range(18.0, 26.0));
    c.scribble(rng, (80.0 + d * a.cos(), 80.0 + d * a.sin()), len);
    (c.bitmap(), object, (STEPS - k) % STEPS)
}
