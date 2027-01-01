// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Specialized FIPS 202 SHA3-256 batch scanner for PoS election inputs:
//! `vrf_output[0..32] || nonce.to_be_bytes()[0..8]` (40 bytes total).
//!
//! Uses 4-way AVX2 on `x86_64` (runtime-dispatched), 2-way NEON on `aarch64`,
//! and falls back to `HashValue::sha3_256_of` (`tiny_keccak`) for tail nonces
//! and non-SIMD targets. Zero external dependencies and zero raw pointer
//! arithmetic.

use diem_crypto::HashValue;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const RC: [u64; 24] = [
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

/// FIPS 202 SHA3 domain separator `0x06` placed immediately after the 40-byte
/// election input (at byte offset 40, the start of lane 5).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SHA3_PAD_START: u64 = 0x0000_0000_0000_0006;

/// Final `0x80` padding bit at the end of the 136-byte SHA3-256 rate (byte 135,
/// the MSB of lane 16).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SHA3_PAD_END: u64 = 0x8000_0000_0000_0000;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! keccak_f1600 {
    ($a:ident, $xor:ident, $andnot:ident, $rotl:ident, $splat:ident) => {{
        for &rc in &RC {
            // Theta
            let c0 = $xor!(
                $xor!($xor!($a[0], $a[5]), $xor!($a[10], $a[15])),
                $a[20]
            );
            let c1 = $xor!(
                $xor!($xor!($a[1], $a[6]), $xor!($a[11], $a[16])),
                $a[21]
            );
            let c2 = $xor!(
                $xor!($xor!($a[2], $a[7]), $xor!($a[12], $a[17])),
                $a[22]
            );
            let c3 = $xor!(
                $xor!($xor!($a[3], $a[8]), $xor!($a[13], $a[18])),
                $a[23]
            );
            let c4 = $xor!(
                $xor!($xor!($a[4], $a[9]), $xor!($a[14], $a[19])),
                $a[24]
            );

            let d0 = $xor!(c4, $rotl!(c1, 1));
            let d1 = $xor!(c0, $rotl!(c2, 1));
            let d2 = $xor!(c1, $rotl!(c3, 1));
            let d3 = $xor!(c2, $rotl!(c4, 1));
            let d4 = $xor!(c3, $rotl!(c0, 1));

            $a[0] = $xor!($a[0], d0);
            $a[5] = $xor!($a[5], d0);
            $a[10] = $xor!($a[10], d0);
            $a[15] = $xor!($a[15], d0);
            $a[20] = $xor!($a[20], d0);

            $a[1] = $xor!($a[1], d1);
            $a[6] = $xor!($a[6], d1);
            $a[11] = $xor!($a[11], d1);
            $a[16] = $xor!($a[16], d1);
            $a[21] = $xor!($a[21], d1);

            $a[2] = $xor!($a[2], d2);
            $a[7] = $xor!($a[7], d2);
            $a[12] = $xor!($a[12], d2);
            $a[17] = $xor!($a[17], d2);
            $a[22] = $xor!($a[22], d2);

            $a[3] = $xor!($a[3], d3);
            $a[8] = $xor!($a[8], d3);
            $a[13] = $xor!($a[13], d3);
            $a[18] = $xor!($a[18], d3);
            $a[23] = $xor!($a[23], d3);

            $a[4] = $xor!($a[4], d4);
            $a[9] = $xor!($a[9], d4);
            $a[14] = $xor!($a[14], d4);
            $a[19] = $xor!($a[19], d4);
            $a[24] = $xor!($a[24], d4);

            // Rho and Pi
            let b0 = $a[0];
            let b10 = $rotl!($a[1], 1);
            let b20 = $rotl!($a[2], 62);
            let b5 = $rotl!($a[3], 28);
            let b15 = $rotl!($a[4], 27);
            let b16 = $rotl!($a[5], 36);
            let b1 = $rotl!($a[6], 44);
            let b11 = $rotl!($a[7], 6);
            let b21 = $rotl!($a[8], 55);
            let b6 = $rotl!($a[9], 20);
            let b7 = $rotl!($a[10], 3);
            let b17 = $rotl!($a[11], 10);
            let b2 = $rotl!($a[12], 43);
            let b12 = $rotl!($a[13], 25);
            let b22 = $rotl!($a[14], 39);
            let b23 = $rotl!($a[15], 41);
            let b8 = $rotl!($a[16], 45);
            let b18 = $rotl!($a[17], 15);
            let b3 = $rotl!($a[18], 21);
            let b13 = $rotl!($a[19], 8);
            let b14 = $rotl!($a[20], 18);
            let b24 = $rotl!($a[21], 2);
            let b9 = $rotl!($a[22], 61);
            let b19 = $rotl!($a[23], 56);
            let b4 = $rotl!($a[24], 14);

            // Chi
            $a[0] = $xor!(b0, $andnot!(b1, b2));
            $a[1] = $xor!(b1, $andnot!(b2, b3));
            $a[2] = $xor!(b2, $andnot!(b3, b4));
            $a[3] = $xor!(b3, $andnot!(b4, b0));
            $a[4] = $xor!(b4, $andnot!(b0, b1));

            $a[5] = $xor!(b5, $andnot!(b6, b7));
            $a[6] = $xor!(b6, $andnot!(b7, b8));
            $a[7] = $xor!(b7, $andnot!(b8, b9));
            $a[8] = $xor!(b8, $andnot!(b9, b5));
            $a[9] = $xor!(b9, $andnot!(b5, b6));

            $a[10] = $xor!(b10, $andnot!(b11, b12));
            $a[11] = $xor!(b11, $andnot!(b12, b13));
            $a[12] = $xor!(b12, $andnot!(b13, b14));
            $a[13] = $xor!(b13, $andnot!(b14, b10));
            $a[14] = $xor!(b14, $andnot!(b10, b11));

            $a[15] = $xor!(b15, $andnot!(b16, b17));
            $a[16] = $xor!(b16, $andnot!(b17, b18));
            $a[17] = $xor!(b17, $andnot!(b18, b19));
            $a[18] = $xor!(b18, $andnot!(b19, b15));
            $a[19] = $xor!(b19, $andnot!(b15, b16));

            $a[20] = $xor!(b20, $andnot!(b21, b22));
            $a[21] = $xor!(b21, $andnot!(b22, b23));
            $a[22] = $xor!(b22, $andnot!(b23, b24));
            $a[23] = $xor!(b23, $andnot!(b24, b20));
            $a[24] = $xor!(b24, $andnot!(b20, b21));

            // Iota
            $a[0] = $xor!($a[0], $splat!(rc));
        }
    }};
}

/// Returns the first 8 bytes of `hash` interpreted as a big-endian `u64`,
/// matching the lexicographic ordering of `HashValue` on its high prefix.
#[inline]
pub(crate) fn hash_hi_u64(hash: &HashValue) -> u64 {
    let bytes = hash.as_ref();
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
        bytes[7],
    ])
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn lanes_to_hash(l0: u64, l1: u64, l2: u64, l3: u64) -> HashValue {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&l0.to_le_bytes());
    out[8..16].copy_from_slice(&l1.to_le_bytes());
    out[16..24].copy_from_slice(&l2.to_le_bytes());
    out[24..32].copy_from_slice(&l3.to_le_bytes());
    HashValue::new(out)
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[target_feature(enable = "avx2")]
unsafe fn scan_nonces_avx2(
    prefix: &[u64; 4], start: u64, end: u64, cutoff_hi: &mut Option<u64>,
    on_candidate: &mut impl FnMut(u64, HashValue, &mut Option<u64>),
) -> u64 {
    use core::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_or_si256, _mm256_set1_epi64x,
        _mm256_set_epi64x, _mm256_slli_epi64, _mm256_srli_epi64,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    macro_rules! v_xor {
        ($x:expr, $y:expr) => {
            _mm256_xor_si256($x, $y)
        };
    }
    macro_rules! v_andnot {
        ($x:expr, $y:expr) => {
            _mm256_andnot_si256($x, $y)
        };
    }
    macro_rules! v_rotl {
        ($x:expr, $n:expr) => {
            _mm256_or_si256(
                _mm256_slli_epi64::<$n>($x),
                _mm256_srli_epi64::<{ 64 - $n }>($x),
            )
        };
    }
    macro_rules! v_splat {
        ($x:expr) => {
            _mm256_set1_epi64x($x as i64)
        };
    }

    let p0 = _mm256_set1_epi64x(prefix[0] as i64);
    let p1 = _mm256_set1_epi64x(prefix[1] as i64);
    let p2 = _mm256_set1_epi64x(prefix[2] as i64);
    let p3 = _mm256_set1_epi64x(prefix[3] as i64);
    let pad_start = _mm256_set1_epi64x(SHA3_PAD_START as i64);
    let pad_end = _mm256_set1_epi64x(SHA3_PAD_END as i64);
    let zero = _mm256_set1_epi64x(0);

    let mut nonce = start;
    while end - nonce >= 4 {
        let mut a: [__m256i; 25] = [zero; 25];
        a[0] = p0;
        a[1] = p1;
        a[2] = p2;
        a[3] = p3;
        a[4] = _mm256_set_epi64x(
            (nonce + 3).swap_bytes() as i64,
            (nonce + 2).swap_bytes() as i64,
            (nonce + 1).swap_bytes() as i64,
            nonce.swap_bytes() as i64,
        );
        a[5] = pad_start;
        a[16] = pad_end;

        keccak_f1600!(a, v_xor, v_andnot, v_rotl, v_splat);

        // SAFETY (all four stores): each `[u64; 4]` has room for the 32 bytes
        // written, and `storeu` needs no alignment.
        let mut l0 = [0u64; 4];
        unsafe {
            _mm256_storeu_si256(l0.as_mut_ptr().cast::<__m256i>(), a[0])
        };

        let mut extracted = false;
        let mut l1 = [0u64; 4];
        let mut l2 = [0u64; 4];
        let mut l3 = [0u64; 4];

        for lane in 0..4 {
            let hi = l0[lane].swap_bytes();
            if cutoff_hi.is_some_and(|c| hi > c) {
                continue;
            }
            if !extracted {
                unsafe {
                    _mm256_storeu_si256(l1.as_mut_ptr().cast::<__m256i>(), a[1])
                };
                unsafe {
                    _mm256_storeu_si256(l2.as_mut_ptr().cast::<__m256i>(), a[2])
                };
                unsafe {
                    _mm256_storeu_si256(l3.as_mut_ptr().cast::<__m256i>(), a[3])
                };
                extracted = true;
            }
            on_candidate(
                nonce + lane as u64,
                lanes_to_hash(l0[lane], l1[lane], l2[lane], l3[lane]),
                cutoff_hi,
            );
        }
        nonce += 4;
    }
    nonce
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn scan_nonces_neon(
    prefix: &[u64; 4], start: u64, end: u64, cutoff_hi: &mut Option<u64>,
    on_candidate: &mut impl FnMut(u64, HashValue, &mut Option<u64>),
) -> u64 {
    use core::arch::aarch64::{
        uint64x2_t, vbicq_u64, vdupq_n_u64, veorq_u64, vgetq_lane_u64,
        vsetq_lane_u64, vshlq_n_u64, vsriq_n_u64,
    };

    macro_rules! n_xor {
        ($x:expr, $y:expr) => {
            veorq_u64($x, $y)
        };
    }
    // NEON vbicq_u64(y, x) computes y & (!x), matching (!x) & y.
    macro_rules! n_andnot {
        ($x:expr, $y:expr) => {
            vbicq_u64($y, $x)
        };
    }
    macro_rules! n_rotl {
        ($x:expr, $n:expr) => {
            vsriq_n_u64::<{ 64 - $n }>(vshlq_n_u64::<$n>($x), $x)
        };
    }
    macro_rules! n_splat {
        ($x:expr) => {
            vdupq_n_u64($x)
        };
    }

    let p0 = vdupq_n_u64(prefix[0]);
    let p1 = vdupq_n_u64(prefix[1]);
    let p2 = vdupq_n_u64(prefix[2]);
    let p3 = vdupq_n_u64(prefix[3]);
    let pad_start = vdupq_n_u64(SHA3_PAD_START);
    let pad_end = vdupq_n_u64(SHA3_PAD_END);
    let zero = vdupq_n_u64(0);

    let mut nonce = start;
    while end - nonce >= 2 {
        let mut a: [uint64x2_t; 25] = [zero; 25];
        a[0] = p0;
        a[1] = p1;
        a[2] = p2;
        a[3] = p3;
        a[4] = vsetq_lane_u64::<1>(
            (nonce + 1).swap_bytes(),
            vdupq_n_u64(nonce.swap_bytes()),
        );
        a[5] = pad_start;
        a[16] = pad_end;

        keccak_f1600!(a, n_xor, n_andnot, n_rotl, n_splat);

        let l0_0 = vgetq_lane_u64::<0>(a[0]);
        if cutoff_hi.map_or(true, |c| l0_0.swap_bytes() <= c) {
            on_candidate(
                nonce,
                lanes_to_hash(
                    l0_0,
                    vgetq_lane_u64::<0>(a[1]),
                    vgetq_lane_u64::<0>(a[2]),
                    vgetq_lane_u64::<0>(a[3]),
                ),
                cutoff_hi,
            );
        }
        let l0_1 = vgetq_lane_u64::<1>(a[0]);
        if cutoff_hi.map_or(true, |c| l0_1.swap_bytes() <= c) {
            on_candidate(
                nonce + 1,
                lanes_to_hash(
                    l0_1,
                    vgetq_lane_u64::<1>(a[1]),
                    vgetq_lane_u64::<1>(a[2]),
                    vgetq_lane_u64::<1>(a[3]),
                ),
                cutoff_hi,
            );
        }
        nonce += 2;
    }
    nonce
}

#[inline]
fn scan_nonces_fallback(
    vrf_bytes: &[u8; HashValue::LENGTH], start: u64, end: u64,
    cutoff_hi: &mut Option<u64>,
    on_candidate: &mut impl FnMut(u64, HashValue, &mut Option<u64>),
) {
    let mut buf = [0u8; HashValue::LENGTH + std::mem::size_of::<u64>()];
    buf[..HashValue::LENGTH].copy_from_slice(vrf_bytes);
    let mut nonce = start;
    while nonce < end {
        buf[HashValue::LENGTH..].copy_from_slice(&nonce.to_be_bytes());
        let hash = HashValue::sha3_256_of(&buf);
        if cutoff_hi.map_or(true, |c| hash_hi_u64(&hash) <= c) {
            on_candidate(nonce, hash, cutoff_hi);
        }
        nonce += 1;
    }
}

/// Pre-decoded 32-byte VRF output prefix for scanning election nonces.
pub(crate) struct VrfSha3Prefix {
    vrf_bytes: [u8; HashValue::LENGTH],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    lanes: [u64; 4],
}

impl VrfSha3Prefix {
    pub(crate) fn new(vrf_output: &HashValue) -> Self {
        let mut vrf_bytes = [0u8; HashValue::LENGTH];
        vrf_bytes.copy_from_slice(vrf_output.as_ref());
        Self {
            vrf_bytes,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            lanes: [
                u64::from_le_bytes([
                    vrf_bytes[0], vrf_bytes[1], vrf_bytes[2], vrf_bytes[3],
                    vrf_bytes[4], vrf_bytes[5], vrf_bytes[6], vrf_bytes[7],
                ]),
                u64::from_le_bytes([
                    vrf_bytes[8], vrf_bytes[9], vrf_bytes[10], vrf_bytes[11],
                    vrf_bytes[12], vrf_bytes[13], vrf_bytes[14], vrf_bytes[15],
                ]),
                u64::from_le_bytes([
                    vrf_bytes[16], vrf_bytes[17], vrf_bytes[18], vrf_bytes[19],
                    vrf_bytes[20], vrf_bytes[21], vrf_bytes[22], vrf_bytes[23],
                ]),
                u64::from_le_bytes([
                    vrf_bytes[24], vrf_bytes[25], vrf_bytes[26], vrf_bytes[27],
                    vrf_bytes[28], vrf_bytes[29], vrf_bytes[30], vrf_bytes[31],
                ]),
            ],
        }
    }

    /// Scans `start..end` in strictly ascending nonce order. When `cutoff_hi`
    /// is `Some(hi)`, candidates whose first 8 big-endian bytes exceed `hi`
    /// are rejected before constructing a full `HashValue`.
    pub(crate) fn scan_nonces(
        &self, start: u64, end: u64, cutoff_hi: &mut Option<u64>,
        mut on_candidate: impl FnMut(u64, HashValue, &mut Option<u64>),
    ) {
        if start >= end {
            return;
        }
        #[allow(unused_mut)]
        let mut next = start;

        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            {
                // SAFETY: guarded by runtime AVX2 feature detection above.
                next = unsafe {
                    scan_nonces_avx2(
                        &self.lanes,
                        next,
                        end,
                        cutoff_hi,
                        &mut on_candidate,
                    )
                };
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            #[allow(unsafe_code)]
            {
                // SAFETY: NEON is mandatory on all aarch64 targets.
                next = unsafe {
                    scan_nonces_neon(
                        &self.lanes,
                        next,
                        end,
                        cutoff_hi,
                        &mut on_candidate,
                    )
                };
            }
        }

        scan_nonces_fallback(
            &self.vrf_bytes,
            next,
            end,
            cutoff_hi,
            &mut on_candidate,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_hash(vrf_output: &HashValue, nonce: u64) -> HashValue {
        let mut buf = [0u8; HashValue::LENGTH + std::mem::size_of::<u64>()];
        buf[..HashValue::LENGTH].copy_from_slice(vrf_output.as_ref());
        buf[HashValue::LENGTH..].copy_from_slice(&nonce.to_be_bytes());
        HashValue::sha3_256_of(&buf)
    }

    #[test]
    fn keccak_batch_matches_reference_sha3_256() {
        let vrfs = [
            HashValue::zero(),
            HashValue::new([0xffu8; HashValue::LENGTH]),
            HashValue::sha3_256_of(b"pos-election-simd-test-vrf"),
        ];
        let ranges = [(0u64, 129u64), (u64::MAX - 9, u64::MAX)];

        for vrf in &vrfs {
            let prefix = VrfSha3Prefix::new(vrf);
            for &(start, end) in &ranges {
                let mut fallback_out = Vec::new();
                let mut cutoff = None;
                scan_nonces_fallback(
                    &prefix.vrf_bytes,
                    start,
                    end,
                    &mut cutoff,
                    &mut |n, h, _| fallback_out.push((n, h)),
                );

                let mut batch_out = Vec::new();
                let mut cutoff = None;
                prefix.scan_nonces(start, end, &mut cutoff, |n, h, _| {
                    batch_out.push((n, h))
                });

                let expected: Vec<(u64, HashValue)> =
                    (start..end).map(|n| (n, reference_hash(vrf, n))).collect();
                assert_eq!(fallback_out, expected);
                assert_eq!(batch_out, expected);

                #[cfg(target_arch = "aarch64")]
                {
                    let mut neon_out = Vec::new();
                    let mut cutoff = None;
                    #[allow(unsafe_code)]
                    // SAFETY: NEON is mandatory on all aarch64 targets.
                    let next = unsafe {
                        scan_nonces_neon(
                            &prefix.lanes,
                            start,
                            end,
                            &mut cutoff,
                            &mut |n, h, _| neon_out.push((n, h)),
                        )
                    };
                    let even_end = start + ((end - start) & !1);
                    assert_eq!(next, even_end);
                    assert_eq!(
                        neon_out,
                        expected[..(even_end - start) as usize]
                    );
                }

                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    let mut avx_out = Vec::new();
                    let mut cutoff = None;
                    #[allow(unsafe_code)]
                    let next = unsafe {
                        scan_nonces_avx2(
                            &prefix.lanes,
                            start,
                            end,
                            &mut cutoff,
                            &mut |n, h, _| avx_out.push((n, h)),
                        )
                    };
                    let aligned_end = start + ((end - start) & !3);
                    assert_eq!(next, aligned_end);
                    assert_eq!(
                        avx_out,
                        expected[..(aligned_end - start) as usize]
                    );
                }
            }
        }
    }

    #[test]
    fn keccak_batch_cutoff_hi_boundary_and_dynamic_tightening() {
        let vrf = HashValue::sha3_256_of(b"cutoff-boundary-vrf");
        let prefix = VrfSha3Prefix::new(&vrf);
        let all: Vec<(u64, HashValue)> =
            (0u64..128).map(|n| (n, reference_hash(&vrf, n))).collect();

        // Pick a target with high prefix > 0 so target_hi - 1 is valid.
        let target_hi = all
            .iter()
            .map(|(_, h)| hash_hi_u64(h))
            .find(|&hi| hi > 0)
            .expect("non-zero prefix");

        // Exact boundary includes target_hi.
        let mut cutoff = Some(target_hi);
        let mut got = Vec::new();
        prefix.scan_nonces(0, 128, &mut cutoff, |n, h, _| got.push((n, h)));
        let expected_inc: Vec<(u64, HashValue)> = all
            .iter()
            .copied()
            .filter(|(_, h)| hash_hi_u64(h) <= target_hi)
            .collect();
        assert_eq!(got, expected_inc);

        // target_hi - 1 rejects all entries with prefix == target_hi.
        let mut cutoff = Some(target_hi - 1);
        let mut got = Vec::new();
        prefix.scan_nonces(0, 128, &mut cutoff, |n, h, _| got.push((n, h)));
        let expected_exc: Vec<(u64, HashValue)> = all
            .iter()
            .copied()
            .filter(|(_, h)| hash_hi_u64(h) <= target_hi - 1)
            .collect();
        assert_eq!(got, expected_exc);
        assert!(expected_exc.len() < expected_inc.len());

        // Dynamic tightening inside on_candidate matches sequential running min.
        let mut cutoff = None;
        let mut running_best = None;
        let mut dynamic_out = Vec::new();
        prefix.scan_nonces(0, 128, &mut cutoff, |n, h, c| {
            if running_best.map_or(true, |b| h < b) {
                running_best = Some(h);
                *c = Some(hash_hi_u64(&h));
                dynamic_out.push((n, h));
            }
        });

        let mut seq_best = None;
        let mut seq_out = Vec::new();
        for (n, h) in all {
            if seq_best.map_or(true, |b| h < b) {
                seq_best = Some(h);
                seq_out.push((n, h));
            }
        }
        assert_eq!(dynamic_out, seq_out);
    }
}
