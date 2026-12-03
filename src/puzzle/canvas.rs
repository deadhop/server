//! A tiny rasteriser: grey levels 0..=3 combined by maximum, thick lines, filled polygons.

use super::rng::Rng;
use super::Bitmap;
use std::f32::consts::TAU;

pub(super) type P = (f32, f32);

pub(super) struct Canvas {
    w: usize,
    h: usize,
    px: Vec<u8>,
}

impl Canvas {
    pub(super) fn new(w: usize, h: usize) -> Self {
        let px = vec![0; w * h];
        Canvas { w, h, px }
    }

    fn index(&self, x: i32, y: i32) -> Option<usize> {
        let (x, y) = (usize::try_from(x).ok()?, usize::try_from(y).ok()?);
        (x < self.w && y < self.h).then_some(y * self.w + x)
    }

    fn put(&mut self, x: i32, y: i32, level: u8) {
        if let Some(i) = self.index(x, y) {
            self.px[i] = self.px[i].max(level);
        }
    }

    /// A filled disc of radius `r` around `c`.
    pub(super) fn dot(&mut self, c: P, r: f32, level: u8) {
        for y in (c.1 - r).floor() as i32..=(c.1 + r).ceil() as i32 {
            for x in (c.0 - r).floor() as i32..=(c.0 + r).ceil() as i32 {
                let (dx, dy) = (x as f32 + 0.5 - c.0, y as f32 + 0.5 - c.1);
                if dx * dx + dy * dy <= r * r {
                    self.put(x, y, level);
                }
            }
        }
    }

    /// A polyline of thickness `2r` with round caps and joins.
    pub(super) fn path(&mut self, pts: &[P], r: f32, level: u8) {
        for s in pts.windows(2) {
            let (a, b) = (s[0], s[1]);
            let n = ((b.0 - a.0).hypot(b.1 - a.1) / 0.7).ceil().max(1.0) as usize;
            for i in 0..=n {
                let t = i as f32 / n as f32;
                self.dot((a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t), r, level);
            }
        }
    }

    /// Fills a polygon (even-odd rule) by scanlines through pixel centres.
    pub(super) fn fill(&mut self, pts: &[P], level: u8) {
        let ys = pts.iter().map(|p| p.1);
        let (lo, hi) = (ys.clone().fold(f32::MAX, f32::min), ys.fold(f32::MIN, f32::max));
        let mut xs = Vec::new();
        for y in lo.floor().max(0.0) as i32..=hi.ceil().min(self.h as f32) as i32 {
            let yc = y as f32 + 0.5;
            xs.clear();
            for (i, a) in pts.iter().enumerate() {
                let b = pts[(i + 1) % pts.len()];
                if (a.1 <= yc) != (b.1 <= yc) {
                    xs.push(a.0 + (yc - a.1) / (b.1 - a.1) * (b.0 - a.0));
                }
            }
            xs.sort_by(f32::total_cmp);
            for &[x0, x1] in xs.as_chunks::<2>().0 {
                for x in (x0 - 0.5).ceil() as i32..=(x1 - 0.5).floor() as i32 {
                    self.put(x, y, level);
                }
            }
        }
    }

    /// `n` random single pixels of `level`.
    pub(super) fn speckle(&mut self, rng: &mut Rng, n: usize, level: u8) {
        for _ in 0..n {
            let (x, y) = (rng.below(self.w), rng.below(self.h));
            self.put(x as i32, y as i32, level);
        }
    }

    /// A short, gently bent stroke about `len` long through `c`, in a random direction, at an ink level.
    pub(super) fn scribble(&mut self, rng: &mut Rng, c: P, len: f32) {
        let ((s, co), bend) = (rng.range(0.0, TAU).sin_cos(), rng.range(-0.4, 0.4) * len);
        let k = |t: f32| bend * (t * t - 0.25);
        let at = |t: f32| (c.0 + co * len * t - s * k(t), c.1 + s * len * t + co * k(t));
        let pts: Vec<P> = (0..=12).map(|i| at(i as f32 / 12.0 - 0.5)).collect();
        let (r, level) = (rng.range(0.9, 1.3), rng.ink());
        self.path(&pts, r, level);
    }

    /// Resamples the image: pixel (x, y) takes the source pixel at (x + dx[y], y + dy[x]).
    pub(super) fn warp(&self, dx: &[f32], dy: &[f32]) -> Canvas {
        let mut out = Canvas::new(self.w, self.h);
        for (y, ox) in dx.iter().enumerate().take(self.h) {
            for (x, oy) in dy.iter().enumerate().take(self.w) {
                let src = self.index((x as f32 + ox).round() as i32, (y as f32 + oy).round() as i32);
                out.px[y * self.w + x] = src.map_or(0, |i| self.px[i]);
            }
        }
        out
    }

    /// Packs into 2 bits per pixel, MSB first, rows not padded.
    pub(super) fn bitmap(&self) -> Bitmap {
        let mut px = vec![0u8; self.px.len().div_ceil(4)];
        for (i, &l) in self.px.iter().enumerate() {
            px[i / 4] |= (l & 3) << (6 - 2 * (i % 4));
        }
        let (w, h) = (self.w as u16, self.h as u16);
        Bitmap { w, h, px }
    }
}

/// An affine map: scale, then shear, then rotate (clockwise, degrees), then move.
pub(super) struct Tf {
    m: [f32; 4],
    t: P,
}

impl Tf {
    pub(super) fn new(t: P, scale: P, degrees: f32, shear: f32) -> Self {
        let (s, c) = degrees.to_radians().sin_cos();
        let (sx, sy) = scale;
        let m = [c * sx, (c * shear - s) * sy, s * sx, (s * shear + c) * sy];
        Tf { m, t }
    }

    pub(super) fn map(&self, pts: &[P]) -> Vec<P> {
        let (m, t) = (self.m, self.t);
        pts.iter()
            .map(|p| (t.0 + m[0] * p.0 + m[1] * p.1, t.1 + m[2] * p.0 + m[3] * p.1))
            .collect()
    }
}

/// Draws unit-space shapes onto a canvas through a [`Tf`].
pub(super) struct Pen<'a> {
    canvas: &'a mut Canvas,
    tf: Tf,
}

impl<'a> Pen<'a> {
    pub(super) fn new(canvas: &'a mut Canvas, t: P, scale: P, degrees: f32, shear: f32) -> Self {
        let tf = Tf::new(t, scale, degrees, shear);
        Pen { canvas, tf }
    }

    pub(super) fn fill(&mut self, pts: &[P], level: u8) {
        let pts = self.tf.map(pts);
        self.canvas.fill(&pts, level);
    }

    pub(super) fn line(&mut self, pts: &[P], r: f32, level: u8) {
        let pts = self.tf.map(pts);
        self.canvas.path(&pts, r, level);
    }

    /// The closed outline of a polygon.
    pub(super) fn ring(&mut self, pts: &[P], r: f32, level: u8) {
        let mut pts = self.tf.map(pts);
        pts.push(pts[0]);
        self.canvas.path(&pts, r, level);
    }
}

/// Points on a circle around `c` from `a0` to `a1` (turns, clockwise from the right), both ends included.
pub(super) fn arc(c: P, r: P, a0: f32, a1: f32, n: usize) -> Vec<P> {
    (0..=n)
        .map(|i| {
            let a = (a0 + (a1 - a0) * i as f32 / n as f32) * TAU;
            (c.0 + r.0 * a.cos(), c.1 + r.1 * a.sin())
        })
        .collect()
}

/// A star with `n` points of radius 1, the first pointing up; `inner` is the radius between points.
pub(super) fn star(n: usize, inner: f32) -> Vec<P> {
    (0..2 * n)
        .map(|i| {
            let a = (i as f32 / (2 * n) as f32 - 0.25) * TAU;
            let r = if i % 2 == 0 { 1.0 } else { inner };
            (r * a.cos(), r * a.sin())
        })
        .collect()
}

/// A regular polygon with `n` corners of radius 1, the first pointing up.
pub(super) fn poly(n: usize) -> Vec<P> {
    star(n, (std::f32::consts::PI / n as f32).cos())
}

/// A circle of radius `r` around `c`, as a polygon.
pub(super) fn disc(c: P, r: f32) -> Vec<P> {
    poly(24).into_iter().map(|(x, y)| (c.0 + x * r, c.1 + y * r)).collect()
}

pub(super) fn rect(x0: f32, y0: f32, x1: f32, y1: f32) -> [P; 4] {
    [(x0, y0), (x1, y0), (x1, y1), (x0, y1)]
}
