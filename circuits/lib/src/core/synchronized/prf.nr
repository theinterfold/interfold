// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

pub mod x3;

fn domain<let K: u32>(label: [u8; K]) -> [u8; 64] {
    let mut result = [0; 64];
    for i in 0..K {
        result[i] = label[i];
    }
    result
}

// Divide the canonical integer, not its low u128. Every intermediate fits in u128 for u64 q.
fn divide(x: Field, q: u64) -> (Field, u64) {
    let bytes = x.to_be_bytes::<32>();
    let mut quotient: Field = 0;
    let mut rem: u128 = 0;
    for block in 0..4 {
        let mut limb: u64 = 0;
        for j in 0..8 {
            limb = (limb << 8) | bytes[8 * block + j] as u64;
        }
        let dividend = (rem << 64) | limb as u128;
        quotient = quotient * 0x10000000000000000 + (dividend / q as u128) as Field;
        rem = dividend % q as u128;
    }
    (quotient, rem as u64)
}

unconstrained fn division_hint(x: Field, q: u64) -> (Field, u64) {
    divide(x, q)
}

fn check_division(x: Field, q: u64, k: Field, r: u64, max_k: Field, max_r: u64) {
    // q >= 16 implies floor((p-1)/q) < 2^250. The two range checks order k as integers.
    k.assert_max_bit_size::<250>();
    (max_k - k).assert_max_bit_size::<250>();
    assert(r < q);
    assert((k != max_k) | (r <= max_r));
    assert(k * q as Field + r as Field == x);
}

#[test]
fn canonical_reduction_endpoints() {
    let q: u64 = 65537;
    let (max_k, max_r) = comptime { divide(-1, 65537) };
    check_division(-1, q, max_k, max_r, max_k, max_r);
    check_division(0, q, 0, 0, max_k, max_r);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn quotient_above_canonical_maximum_is_rejected() {
    let (max_k, max_r) = comptime { divide(-1, 65537) };
    // Even a hint that also has a bad remainder must fail the quotient range check itself.
    check_division(0, 65537, max_k + 1, 65537, max_k, max_r);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn quotient_must_fit_the_integer_window() {
    let (max_k, max_r) = comptime { divide(-1, 65537) };
    check_division(0, 65537, -1, 65537, max_k, max_r);
}

#[test(should_fail)]
fn canonical_reduction_rejects_p_as_zero() {
    let (max_k, max_r) = comptime { divide(-1, 65537) };
    check_division(0, 65537, max_k, max_r + 1, max_k, max_r);
}
