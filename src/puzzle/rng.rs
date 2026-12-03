//! xoshiro256** seeded from the 32-byte puzzle seed through splitmix64.

pub(super) struct Rng([u64; 4]);

impl Rng {
    /// A generator for one seed; `salt` keeps the kinds independent for the same seed.
    pub(super) fn new(seed: [u8; 32], salt: u8) -> Self {
        let mut x = u64::from(salt).wrapping_mul(0xA076_1D64_78BD_642F);
        let mut s = [0u64; 4];
        for (w, chunk) in s.iter_mut().zip(seed.as_chunks::<8>().0) {
            x ^= u64::from_le_bytes(*chunk);
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *w = z ^ (z >> 31);
        }
        Rng(s)
    }

    pub(super) fn next(&mut self) -> u64 {
        let s = &mut self.0;
        let r = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        r
    }

    /// Uniform in `[a, b)`.
    pub(super) fn range(&mut self, a: f32, b: f32) -> f32 {
        a + (b - a) * ((self.next() >> 40) as f32 / (1u64 << 24) as f32)
    }

    /// Uniform in `0..n` (`n` is always small and non-zero here).
    pub(super) fn below(&mut self, n: usize) -> usize {
        (((self.next() >> 32) * n as u64) >> 32) as usize
    }

    pub(super) fn coin(&mut self) -> bool {
        self.next() >> 63 == 1
    }

    /// Ink level 2 or 3, so that grey level says nothing about meaning.
    pub(super) fn ink(&mut self) -> u8 {
        2 + u8::from(self.coin())
    }

    pub(super) fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i + 1));
        }
    }
}
