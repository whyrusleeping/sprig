//! CPU-specific code. This is the only module in the crate that may use
//! `unsafe`; the rest of the crate denies it.
//!
//! A [`Level`] names a set of instructions that the running CPU has. It
//! can only be made by [`Level::detect`] and [`Level::all`], which ask the
//! CPU first, so holding one is the proof that its instructions exist.
//! Three things are built on it:
//!
//! - [`Level::keccak`], the Keccak-f\[1600\] permutation of one state;
//! - [`Level::keccak_x8`], the same permutation of eight states at once,
//!   one state per 64-bit element of a vector;
//! - [`Level::run`], which runs a [`Kernel`]: code written once against
//!   the vector operations of [`Simd`] and compiled for each level.
//!
//! Every level computes the same function. The `unsafe` blocks are of
//! three kinds only:
//!
//! - calls of a `#[target_feature]` function made after matching on a
//!   `Level` that proves the features are present;
//! - calls of vector intrinsics in the [`Simd`] implementations, whose
//!   values ([`Avx2`], [`Avx512`]) are made only inside such functions;
//! - unaligned vector loads and stores on `[u64; N]` arrays of exactly
//!   the vector's size.

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;
use std::sync::OnceLock;

/// Eight 64-bit words that are handled alike: one for each of the eight
/// states of [`Level::keccak_x8`].
pub(crate) type Wide = [u64; 8];

/// The vector operations of a level, on [`Wide`]s held in registers.
/// Every operation acts on the eight words separately.
pub(crate) trait Simd: Copy {
    /// A `Wide` in registers.
    type V: Copy;
    /// Whether a `V` is one register or two. Where it is eight words, a
    /// kernel does better to work in memory, a pair of `Wide`s at a
    /// time, than to hold several in variables.
    const VECTORS: bool;
    fn load(self, from: &Wide) -> Self::V;
    fn store(self, to: &mut Wide, v: Self::V);
    /// `word` in all eight places.
    fn splat(self, word: u64) -> Self::V;
    fn xor(self, a: Self::V, b: Self::V) -> Self::V;
    fn and(self, a: Self::V, b: Self::V) -> Self::V;
    /// Every word shifted left by `n < 64` bits.
    fn shl(self, a: Self::V, n: u32) -> Self::V;
    /// Every word shifted right by `n < 64` bits.
    fn shr(self, a: Self::V, n: u32) -> Self::V;
}

/// Code to be compiled once per level and run by [`Level::run`] with
/// that level's [`Simd`]. Implementations mark `run`, and what it calls
/// in its inner loops, `#[inline(always)]`: the vector operations become
/// single instructions only where they are inlined into the level's
/// entry point. Anything not inlined still runs correctly.
pub(crate) trait Kernel {
    type Output;
    fn run<S: Simd>(self, simd: S) -> Self::Output;
}

/// [`Simd`] for any CPU: loops over the eight words.
#[derive(Clone, Copy)]
pub(crate) struct Portable;

impl Simd for Portable {
    type V = Wide;
    const VECTORS: bool = false;

    #[inline(always)]
    fn load(self, from: &Wide) -> Wide {
        *from
    }

    #[inline(always)]
    fn store(self, to: &mut Wide, v: Wide) {
        *to = v;
    }

    #[inline(always)]
    fn splat(self, word: u64) -> Wide {
        [word; 8]
    }

    #[inline(always)]
    fn xor(self, mut a: Wide, b: Wide) -> Wide {
        for (a, b) in a.iter_mut().zip(b) {
            *a ^= b;
        }
        a
    }

    #[inline(always)]
    fn and(self, mut a: Wide, b: Wide) -> Wide {
        for (a, b) in a.iter_mut().zip(b) {
            *a &= b;
        }
        a
    }

    #[inline(always)]
    fn shl(self, mut a: Wide, n: u32) -> Wide {
        for word in &mut a {
            *word <<= n;
        }
        a
    }

    #[inline(always)]
    fn shr(self, mut a: Wide, n: u32) -> Wide {
        for word in &mut a {
            *word >>= n;
        }
        a
    }
}

/// [`Simd`] with AVX2: a `Wide` is two 256-bit vectors. A value of this
/// type exists only inside `run_avx2`, which a `Level` that found AVX2
/// calls, so its methods may use AVX2 intrinsics.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
pub(crate) struct Avx2(());

#[cfg(target_arch = "x86_64")]
impl Simd for Avx2 {
    type V = [__m256i; 2];
    const VECTORS: bool = true;

    #[inline(always)]
    fn load(self, from: &Wide) -> Self::V {
        let (lo, hi) = from.split_at(4);
        // SAFETY: AVX2 is present (see `Avx2`). `lo` and `hi` are 32
        // readable bytes each, and the loads are unaligned.
        unsafe {
            [
                _mm256_loadu_si256(lo.as_ptr().cast()),
                _mm256_loadu_si256(hi.as_ptr().cast()),
            ]
        }
    }

    #[inline(always)]
    fn store(self, to: &mut Wide, v: Self::V) {
        let (lo, hi) = to.split_at_mut(4);
        // SAFETY: AVX2 is present (see `Avx2`). `lo` and `hi` are 32
        // writable bytes each, and the stores are unaligned.
        unsafe {
            _mm256_storeu_si256(lo.as_mut_ptr().cast(), v[0]);
            _mm256_storeu_si256(hi.as_mut_ptr().cast(), v[1]);
        }
    }

    #[inline(always)]
    fn splat(self, word: u64) -> Self::V {
        // SAFETY: AVX2 is present (see `Avx2`).
        [unsafe { _mm256_set1_epi64x(word as i64) }; 2]
    }

    #[inline(always)]
    fn xor(self, a: Self::V, b: Self::V) -> Self::V {
        // SAFETY: AVX2 is present (see `Avx2`).
        unsafe { [_mm256_xor_si256(a[0], b[0]), _mm256_xor_si256(a[1], b[1])] }
    }

    #[inline(always)]
    fn and(self, a: Self::V, b: Self::V) -> Self::V {
        // SAFETY: AVX2 is present (see `Avx2`).
        unsafe { [_mm256_and_si256(a[0], b[0]), _mm256_and_si256(a[1], b[1])] }
    }

    #[inline(always)]
    fn shl(self, a: Self::V, n: u32) -> Self::V {
        // SAFETY: AVX2 is present (see `Avx2`).
        unsafe {
            let n = _mm_cvtsi32_si128(n as i32);
            [_mm256_sll_epi64(a[0], n), _mm256_sll_epi64(a[1], n)]
        }
    }

    #[inline(always)]
    fn shr(self, a: Self::V, n: u32) -> Self::V {
        // SAFETY: AVX2 is present (see `Avx2`).
        unsafe {
            let n = _mm_cvtsi32_si128(n as i32);
            [_mm256_srl_epi64(a[0], n), _mm256_srl_epi64(a[1], n)]
        }
    }
}

/// [`Simd`] with AVX-512: a `Wide` is one 512-bit vector. A value of
/// this type exists only inside `run_avx512`, which a `Level` that found
/// AVX-512F calls, so its methods may use AVX-512F intrinsics.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
pub(crate) struct Avx512(());

#[cfg(target_arch = "x86_64")]
impl Simd for Avx512 {
    type V = __m512i;
    const VECTORS: bool = true;

    #[inline(always)]
    fn load(self, from: &Wide) -> __m512i {
        // SAFETY: AVX-512F is present (see `Avx512`). `from` is 64
        // readable bytes, and the load is unaligned.
        unsafe { _mm512_loadu_si512(from.as_ptr().cast()) }
    }

    #[inline(always)]
    fn store(self, to: &mut Wide, v: __m512i) {
        // SAFETY: AVX-512F is present (see `Avx512`). `to` is 64
        // writable bytes, and the store is unaligned.
        unsafe { _mm512_storeu_si512(to.as_mut_ptr().cast(), v) }
    }

    #[inline(always)]
    fn splat(self, word: u64) -> __m512i {
        // SAFETY: AVX-512F is present (see `Avx512`).
        unsafe { _mm512_set1_epi64(word as i64) }
    }

    #[inline(always)]
    fn xor(self, a: __m512i, b: __m512i) -> __m512i {
        // SAFETY: AVX-512F is present (see `Avx512`).
        unsafe { _mm512_xor_si512(a, b) }
    }

    #[inline(always)]
    fn and(self, a: __m512i, b: __m512i) -> __m512i {
        // SAFETY: AVX-512F is present (see `Avx512`).
        unsafe { _mm512_and_si512(a, b) }
    }

    #[inline(always)]
    fn shl(self, a: __m512i, n: u32) -> __m512i {
        // SAFETY: AVX-512F is present (see `Avx512`).
        unsafe { _mm512_sll_epi64(a, _mm_cvtsi32_si128(n as i32)) }
    }

    #[inline(always)]
    fn shr(self, a: __m512i, n: u32) -> __m512i {
        // SAFETY: AVX-512F is present (see `Avx512`).
        unsafe { _mm512_srl_epi64(a, _mm_cvtsi32_si128(n as i32)) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Portable,
    /// AVX2, BMI1 and BMI2.
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// AVX-512 F, VL, BW and DQ, with everything in `Avx2`.
    #[cfg(target_arch = "x86_64")]
    Avx512,
}

/// A set of instructions the running CPU supports. See the module
/// documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Level(Kind);

impl Level {
    /// Code for any CPU.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const PORTABLE: Level = Level(Kind::Portable);

    /// The best level the running CPU supports.
    pub fn detect() -> Level {
        static BEST: OnceLock<Level> = OnceLock::new();
        *BEST.get_or_init(|| {
            *Self::all()
                .last()
                .expect("the portable level always exists")
        })
    }

    /// Every level the running CPU supports, slowest first.
    pub fn all() -> Vec<Level> {
        #[allow(unused_mut)]
        let mut levels = vec![Level(Kind::Portable)];
        #[cfg(target_arch = "x86_64")]
        {
            let avx2 = is_x86_feature_detected!("avx2")
                && is_x86_feature_detected!("bmi1")
                && is_x86_feature_detected!("bmi2");
            if avx2 {
                levels.push(Level(Kind::Avx2));
            }
            let avx512 = avx2
                && is_x86_feature_detected!("avx512f")
                && is_x86_feature_detected!("avx512vl")
                && is_x86_feature_detected!("avx512bw")
                && is_x86_feature_detected!("avx512dq");
            if avx512 {
                levels.push(Level(Kind::Avx512));
            }
        }
        levels
    }

    /// Runs `kernel` compiled for this level's instructions.
    #[inline]
    pub fn run<F: Kernel>(self, kernel: F) -> F::Output {
        match self.0 {
            Kind::Portable => kernel.run(Portable),
            // SAFETY: a `Level` of this kind exists only if `all` found
            // the features that `run_avx2` enables.
            #[cfg(target_arch = "x86_64")]
            Kind::Avx2 => unsafe { run_avx2(kernel) },
            // SAFETY: as above, for `run_avx512`.
            #[cfg(target_arch = "x86_64")]
            Kind::Avx512 => unsafe { run_avx512(kernel) },
        }
    }

    /// Applies Keccak-f\[1600\] to `st`, lanes in the order of FIPS 202
    /// (`st[x + 5y]`).
    #[inline]
    pub fn keccak(self, st: &mut [u64; 25]) {
        match self.0 {
            Kind::Portable => keccak_scalar(st),
            // SAFETY: a `Level` of this kind exists only if `all` found
            // the features that `keccak_bmi` enables.
            #[cfg(target_arch = "x86_64")]
            Kind::Avx2 => unsafe { keccak_bmi(st) },
            // SAFETY: as above, for `keccak_avx512vl`.
            #[cfg(target_arch = "x86_64")]
            Kind::Avx512 => unsafe { keccak_avx512vl(st) },
        }
    }

    /// Applies Keccak-f\[1600\] to eight states: state `s` is
    /// `st[0][s], st[1][s], ..., st[24][s]`.
    #[inline]
    pub fn keccak_x8(self, st: &mut [[u64; 8]; 25]) {
        match self.0 {
            Kind::Portable => {
                for s in 0..8 {
                    let mut one: [u64; 25] = std::array::from_fn(|i| st[i][s]);
                    keccak_scalar(&mut one);
                    for (lane, v) in st.iter_mut().zip(one) {
                        lane[s] = v;
                    }
                }
            }
            // SAFETY: a `Level` of this kind exists only if `all` found
            // the features that `keccak_x8_avx2` enables.
            #[cfg(target_arch = "x86_64")]
            Kind::Avx2 => unsafe { keccak_x8_avx2(st) },
            // SAFETY: as above, for `keccak_x8_avx512`.
            #[cfg(target_arch = "x86_64")]
            Kind::Avx512 => unsafe { keccak_x8_avx512(st) },
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn run_avx2<F: Kernel>(kernel: F) -> F::Output {
    kernel.run(Avx2(()))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq,avx2,bmi1,bmi2")]
fn run_avx512<F: Kernel>(kernel: F) -> F::Output {
    kernel.run(Avx512(()))
}

/// The round constants of Keccak-f\[1600\] (FIPS 202, section 3.2.5).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// One round of Keccak-f\[1600\] on the 25 lanes `$a`, for any lane type.
/// The caller supplies the lane operations as macros: `$xor!(a, b)`,
/// `$xor5!(a, b, c, d, e)`, `$rol!(a, n)` (rotate left by the literal
/// `n`), `$chi!(a, b, c)` for `a ^ (!b & c)`, and `$splat!(c)` to make a
/// lane from the round constant.
///
/// Theta computes the column parities `c` and the mix `d`. Rho and pi are
/// merged: `b[y + 5((2x + 3y) % 5)]` is `a[x + 5y] ^ d[x]` rotated by
/// rho's offset for `(x, y)`. Chi and iota then write `$a` from `b`.
macro_rules! keccak_round {
    ($a:ident, $rc:expr, $xor:ident, $xor5:ident, $rol:ident, $chi:ident, $splat:ident) => {{
        let c0 = $xor5!($a[0], $a[5], $a[10], $a[15], $a[20]);
        let c1 = $xor5!($a[1], $a[6], $a[11], $a[16], $a[21]);
        let c2 = $xor5!($a[2], $a[7], $a[12], $a[17], $a[22]);
        let c3 = $xor5!($a[3], $a[8], $a[13], $a[18], $a[23]);
        let c4 = $xor5!($a[4], $a[9], $a[14], $a[19], $a[24]);
        let d0 = $xor!(c4, $rol!(c1, 1));
        let d1 = $xor!(c0, $rol!(c2, 1));
        let d2 = $xor!(c1, $rol!(c3, 1));
        let d3 = $xor!(c2, $rol!(c4, 1));
        let d4 = $xor!(c3, $rol!(c0, 1));

        let b0 = $xor!($a[0], d0);
        let b1 = $rol!($xor!($a[6], d1), 44);
        let b2 = $rol!($xor!($a[12], d2), 43);
        let b3 = $rol!($xor!($a[18], d3), 21);
        let b4 = $rol!($xor!($a[24], d4), 14);
        let b5 = $rol!($xor!($a[3], d3), 28);
        let b6 = $rol!($xor!($a[9], d4), 20);
        let b7 = $rol!($xor!($a[10], d0), 3);
        let b8 = $rol!($xor!($a[16], d1), 45);
        let b9 = $rol!($xor!($a[22], d2), 61);
        let b10 = $rol!($xor!($a[1], d1), 1);
        let b11 = $rol!($xor!($a[7], d2), 6);
        let b12 = $rol!($xor!($a[13], d3), 25);
        let b13 = $rol!($xor!($a[19], d4), 8);
        let b14 = $rol!($xor!($a[20], d0), 18);
        let b15 = $rol!($xor!($a[4], d4), 27);
        let b16 = $rol!($xor!($a[5], d0), 36);
        let b17 = $rol!($xor!($a[11], d1), 10);
        let b18 = $rol!($xor!($a[17], d2), 15);
        let b19 = $rol!($xor!($a[23], d3), 56);
        let b20 = $rol!($xor!($a[2], d2), 62);
        let b21 = $rol!($xor!($a[8], d3), 55);
        let b22 = $rol!($xor!($a[14], d4), 39);
        let b23 = $rol!($xor!($a[15], d0), 41);
        let b24 = $rol!($xor!($a[21], d1), 2);

        $a[0] = $xor!($chi!(b0, b1, b2), $splat!($rc));
        $a[1] = $chi!(b1, b2, b3);
        $a[2] = $chi!(b2, b3, b4);
        $a[3] = $chi!(b3, b4, b0);
        $a[4] = $chi!(b4, b0, b1);
        $a[5] = $chi!(b5, b6, b7);
        $a[6] = $chi!(b6, b7, b8);
        $a[7] = $chi!(b7, b8, b9);
        $a[8] = $chi!(b8, b9, b5);
        $a[9] = $chi!(b9, b5, b6);
        $a[10] = $chi!(b10, b11, b12);
        $a[11] = $chi!(b11, b12, b13);
        $a[12] = $chi!(b12, b13, b14);
        $a[13] = $chi!(b13, b14, b10);
        $a[14] = $chi!(b14, b10, b11);
        $a[15] = $chi!(b15, b16, b17);
        $a[16] = $chi!(b16, b17, b18);
        $a[17] = $chi!(b17, b18, b19);
        $a[18] = $chi!(b18, b19, b15);
        $a[19] = $chi!(b19, b15, b16);
        $a[20] = $chi!(b20, b21, b22);
        $a[21] = $chi!(b21, b22, b23);
        $a[22] = $chi!(b22, b23, b24);
        $a[23] = $chi!(b23, b24, b20);
        $a[24] = $chi!(b24, b20, b21);
    }};
}

/// Keccak-f\[1600\] on one state with 64-bit integer operations.
#[inline(always)]
fn keccak_scalar(st: &mut [u64; 25]) {
    macro_rules! xor {
        ($x:expr, $y:expr) => {
            $x ^ $y
        };
    }
    macro_rules! xor5 {
        ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
            $a ^ $b ^ $c ^ $d ^ $e
        };
    }
    macro_rules! rol {
        ($x:expr, $n:literal) => {
            ($x).rotate_left($n)
        };
    }
    macro_rules! chi {
        ($x:expr, $y:expr, $z:expr) => {
            $x ^ (!$y & $z)
        };
    }
    macro_rules! splat {
        ($c:expr) => {
            $c
        };
    }
    let mut s = *st;
    for rc in ROUND_CONSTANTS {
        keccak_round!(s, rc, xor, xor5, rol, chi, splat);
    }
    *st = s;
}

/// [`keccak_scalar`] compiled with BMI1's and-not instruction.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi1,bmi2")]
fn keccak_bmi(st: &mut [u64; 25]) {
    keccak_scalar(st)
}

/// Keccak-f\[1600\] on one state, each lane in the low half of a 128-bit
/// register, for AVX-512's rotate and three-input logic instructions.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vl")]
fn keccak_avx512vl(st: &mut [u64; 25]) {
    macro_rules! xor {
        ($x:expr, $y:expr) => {
            _mm_xor_si128($x, $y)
        };
    }
    // Truth table 0x96 is `a ^ b ^ c`.
    macro_rules! xor5 {
        ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
            _mm_ternarylogic_epi64::<0x96>(_mm_ternarylogic_epi64::<0x96>($a, $b, $c), $d, $e)
        };
    }
    macro_rules! rol {
        ($x:expr, $n:literal) => {
            _mm_rol_epi64::<$n>($x)
        };
    }
    // Truth table 0xd2 is `a ^ (!b & c)`.
    macro_rules! chi {
        ($x:expr, $y:expr, $z:expr) => {
            _mm_ternarylogic_epi64::<0xd2>($x, $y, $z)
        };
    }
    macro_rules! splat {
        ($c:expr) => {
            _mm_cvtsi64_si128($c as i64)
        };
    }
    let mut s = [_mm_setzero_si128(); 25];
    for (v, &lane) in s.iter_mut().zip(st.iter()) {
        *v = _mm_cvtsi64_si128(lane as i64);
    }
    for rc in ROUND_CONSTANTS {
        keccak_round!(s, rc, xor, xor5, rol, chi, splat);
    }
    for (lane, &v) in st.iter_mut().zip(s.iter()) {
        *lane = _mm_cvtsi128_si64(v) as u64;
    }
}

/// Keccak-f\[1600\] on eight states, one per element of a 512-bit vector.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
fn keccak_x8_avx512(st: &mut [[u64; 8]; 25]) {
    macro_rules! xor {
        ($x:expr, $y:expr) => {
            _mm512_xor_si512($x, $y)
        };
    }
    macro_rules! xor5 {
        ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
            _mm512_ternarylogic_epi64::<0x96>(_mm512_ternarylogic_epi64::<0x96>($a, $b, $c), $d, $e)
        };
    }
    macro_rules! rol {
        ($x:expr, $n:literal) => {
            _mm512_rol_epi64::<$n>($x)
        };
    }
    macro_rules! chi {
        ($x:expr, $y:expr, $z:expr) => {
            _mm512_ternarylogic_epi64::<0xd2>($x, $y, $z)
        };
    }
    macro_rules! splat {
        ($c:expr) => {
            _mm512_set1_epi64($c as i64)
        };
    }
    let mut s = [_mm512_setzero_si512(); 25];
    for (v, lane) in s.iter_mut().zip(st.iter()) {
        // SAFETY: `lane` is 64 readable bytes, and the load is unaligned.
        *v = unsafe { _mm512_loadu_si512(lane.as_ptr().cast()) };
    }
    for rc in ROUND_CONSTANTS {
        keccak_round!(s, rc, xor, xor5, rol, chi, splat);
    }
    for (lane, &v) in st.iter_mut().zip(s.iter()) {
        // SAFETY: `lane` is 64 writable bytes, and the store is unaligned.
        unsafe { _mm512_storeu_si512(lane.as_mut_ptr().cast(), v) };
    }
}

/// Keccak-f\[1600\] on eight states, as two passes over four states, one
/// per element of a 256-bit vector.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn keccak_x8_avx2(st: &mut [[u64; 8]; 25]) {
    macro_rules! xor {
        ($x:expr, $y:expr) => {
            _mm256_xor_si256($x, $y)
        };
    }
    macro_rules! xor5 {
        ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
            _mm256_xor_si256(
                _mm256_xor_si256(_mm256_xor_si256($a, $b), _mm256_xor_si256($c, $d)),
                $e,
            )
        };
    }
    macro_rules! rol {
        ($x:expr, $n:literal) => {{
            let v = $x;
            _mm256_or_si256(
                _mm256_slli_epi64::<$n>(v),
                _mm256_srli_epi64::<{ 64 - $n }>(v),
            )
        }};
    }
    macro_rules! chi {
        ($x:expr, $y:expr, $z:expr) => {
            _mm256_xor_si256($x, _mm256_andnot_si256($y, $z))
        };
    }
    macro_rules! splat {
        ($c:expr) => {
            _mm256_set1_epi64x($c as i64)
        };
    }
    for half in [0, 4] {
        let mut s = [_mm256_setzero_si256(); 25];
        for (v, lane) in s.iter_mut().zip(st.iter()) {
            let four: &[u64; 4] = lane[half..half + 4].try_into().expect("four words");
            // SAFETY: `four` is 32 readable bytes, and the load is unaligned.
            *v = unsafe { _mm256_loadu_si256(four.as_ptr().cast()) };
        }
        for rc in ROUND_CONSTANTS {
            keccak_round!(s, rc, xor, xor5, rol, chi, splat);
        }
        for (lane, &v) in st.iter_mut().zip(s.iter()) {
            let four: &mut [u64; 4] = (&mut lane[half..half + 4]).try_into().expect("four words");
            // SAFETY: `four` is 32 writable bytes, and the store is unaligned.
            unsafe { _mm256_storeu_si256(four.as_mut_ptr().cast(), v) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keccak-f\[1600\] straight from FIPS 202 section 3.2, one step
    /// mapping at a time, as an independent check on the merged rounds.
    fn keccak_by_the_book(st: &mut [u64; 25]) {
        for rc in ROUND_CONSTANTS {
            // Theta.
            let c: [u64; 5] =
                std::array::from_fn(|x| st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]);
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    st[x + 5 * y] ^= d;
                }
            }
            // Rho and pi, following the lane at (1, 0) around its cycle.
            let (mut x, mut y) = (1, 0);
            let mut moving = st[x + 5 * y];
            for t in 0..24u32 {
                (x, y) = (y, (2 * x + 3 * y) % 5);
                let offset = ((t + 1) * (t + 2) / 2) % 64;
                moving = std::mem::replace(&mut st[x + 5 * y], moving.rotate_left(offset));
            }
            // Chi.
            for y in 0..5 {
                let row: [u64; 5] = std::array::from_fn(|x| st[x + 5 * y]);
                for x in 0..5 {
                    st[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            // Iota.
            st[0] ^= rc;
        }
    }

    fn sample(seed: u64) -> [u64; 25] {
        let mut z = seed;
        std::array::from_fn(|_| {
            z = z
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(0x1234_5678_9abc_def1);
            z ^ (z >> 29)
        })
    }

    #[test]
    fn permutation_of_zero_state_matches_published_value() {
        // First lanes of Keccak-f[1600] applied to the all-zero state
        // (the Keccak team's KeccakF-1600-IntermediateValues.txt).
        let mut st = [0u64; 25];
        keccak_by_the_book(&mut st);
        assert_eq!(st[0], 0xf125_8f79_40e1_dde7);
        assert_eq!(st[1], 0x84d5_ccf9_33c0_478a);
        assert_eq!(st[24], 0xeaf1_ff7b_5cec_a249);
    }

    #[test]
    fn every_level_computes_the_same_permutation() {
        assert_eq!(Level::all()[0], Level::PORTABLE);
        for level in Level::all() {
            for seed in 0..4 {
                let states: [[u64; 25]; 8] = std::array::from_fn(|s| sample(8 * seed + s as u64));
                let want = states.map(|mut st| {
                    keccak_by_the_book(&mut st);
                    st
                });
                for s in 0..8 {
                    let mut one = states[s];
                    level.keccak(&mut one);
                    assert_eq!(one, want[s], "{level:?}");
                }
                let mut eight: [[u64; 8]; 25] =
                    std::array::from_fn(|i| std::array::from_fn(|s| states[s][i]));
                level.keccak_x8(&mut eight);
                for s in 0..8 {
                    let got: [u64; 25] = std::array::from_fn(|i| eight[i][s]);
                    assert_eq!(got, want[s], "{level:?}, state {s}");
                }
            }
        }
    }

    #[test]
    fn vector_operations_agree_at_every_level() {
        /// Every operation of `Simd`, folded into one `Wide`.
        struct Mix<'a>(&'a [Wide]);
        impl Kernel for Mix<'_> {
            type Output = Wide;
            #[inline(always)]
            fn run<S: Simd>(self, s: S) -> Wide {
                let mut acc = s.splat(0x0123_4567_89ab_cdef);
                for (i, wide) in self.0.iter().enumerate() {
                    let v = s.load(wide);
                    let n = (7 * i as u32 + 1) % 64;
                    acc = s.xor(s.shl(acc, n), s.and(s.xor(acc, v), s.shr(v, 63 - n)));
                    acc = s.xor(acc, s.shr(acc, 29));
                }
                let mut out = [0; 8];
                s.store(&mut out, acc);
                out
            }
        }
        let data: Vec<Wide> = (0..40)
            .map(|i| std::array::from_fn(|k| sample(8 * i + k as u64)[3]))
            .collect();
        let want = Mix(&data).run(Portable);
        assert_ne!(want, [0; 8]);
        for level in Level::all() {
            assert_eq!(level.run(Mix(&data)), want, "{level:?}");
        }
        // The portable operations are the definition.
        let (a, b) = (data[0], data[1]);
        let s = Portable;
        for k in 0..8 {
            assert_eq!(s.xor(a, b)[k], a[k] ^ b[k]);
            assert_eq!(s.and(a, b)[k], a[k] & b[k]);
            assert_eq!(s.shl(a, 13)[k], a[k] << 13);
            assert_eq!(s.shr(a, 13)[k], a[k] >> 13);
            assert_eq!(s.splat(7)[k], 7);
        }
    }
}
