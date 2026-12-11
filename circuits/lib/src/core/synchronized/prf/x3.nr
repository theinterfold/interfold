// SPDX-License-Identifier: LGPL-3.0-only

//! Commitment-bound x3 transcript. The caller must open both ciphertext components
//! against `commitment` and select the directed keys from the authenticated C4 bundle.

use crate::math::safe::SafeSponge;
use super::{check_division, divide, division_hint, domain};

fn context<let D: u32, let L: u32, let S: u32>(ids: [u32; S], commitment: Field) -> [Field; 2] {
    let mut input = [0; S + 6];
    input[0] = S as Field;
    for i in 0..S {
        assert(ids[i] > 0);
        if i > 0 {
            assert(ids[i - 1] < ids[i]);
        }
        input[1 + i] = ids[i] as Field;
    }
    // Level zero, two components, limb count, degree, checked commitment.
    input[S + 2] = 2;
    input[S + 3] = L as Field;
    input[S + 4] = D as Field;
    input[S + 5] = commitment;
    let mut sponge = SafeSponge::start(
        [0x80000000 | input.len(), 2],
        domain("fhe.rs/trbfv/prf/poseidon2/ctx-cmt".as_bytes()),
    );
    sponge.absorb(input.as_vector());
    let digest = sponge.squeeze();
    sponge.finish();
    [digest[0], digest[1]]
}

fn split(x: Field, q: u64) -> (Field, [Field; 3]) {
    let (a, r0) = divide(x, q);
    let (b, r1) = divide(a, q);
    let (high, r2) = divide(b, q);
    (high, [r0 as Field, r1 as Field, r2 as Field])
}

unconstrained fn split_hint(x: Field, q: u64) -> (Field, [Field; 3]) {
    split(x, q)
}

fn low_part(digits: [Field; 3], q: Field) -> Field {
    digits[0] + q * (digits[1] + q * digits[2])
}

// Bound the reconstructed *integer* by p-1. Field equality alone also admits p+x.
fn check_group<let MIN_BITS: u32, let MAX_BITS: u32>(
    x: Field,
    q: Field,
    high: Field,
    digits: [Field; 3],
    max_high: Field,
    max_low: Field,
) {
    for r in digits {
        r.assert_max_bit_size::<MAX_BITS>();
        (q - 1 - r).assert_max_bit_size::<MAX_BITS>();
    }
    let low = low_part(digits, q);
    // q >= 2^(MIN_BITS-1), p < 2^254, hence floor((p-1)/q³) < 2^(257-3*MIN_BITS).
    high.assert_max_bit_size::<257 - 3 * MIN_BITS>();
    (max_high - high).assert_max_bit_size::<257 - 3 * MIN_BITS>();
    ((high == max_high) as Field * (max_low - low)).assert_max_bit_size::<3 * MAX_BITS>();
    assert(high * q * q * q + low == x);
}

fn evaluate<let D: u32, let L: u32, let MIN_BITS: u32, let MAX_BITS: u32>(
    digest: [Field; 2],
    key: [u8; 32],
    qis: [u64; L],
) -> [[Field; D]; L] {
    let groups = (D + 2) / 3;
    let mut sponge = SafeSponge::start(
        [0x80000003, L * groups],
        domain("fhe.rs/trbfv/prf/poseidon2/eval-x3".as_bytes()),
    );
    let mut key_field: Field = 0;
    for i in 0..32 {
        key_field = key_field * 256 + key[31 - i] as Field;
    }
    sponge.absorb([key_field, digest[0], digest[1]].as_vector());
    let fields = sponge.squeeze_after_absorb::<L * ((D + 2) / 3)>();
    sponge.finish();
    let mut result = [[0; D]; L];
    for l in 0..L {
        let q = qis[l];
        std::static_assert(MIN_BITS >= 5 & MAX_BITS <= 62, "unsupported PRF limb width");
        std::static_assert(
            q >= (1 as u64 << ((MIN_BITS - 1) as u64)) & q < (1 as u64 << (MAX_BITS as u64)),
            "wrong PRF limb width",
        );
        let (max_high, max_digits) = split(-1, q);
        let max_low = low_part(max_digits, q as Field);
        for g in 0..D / 3 {
            let x = fields[l * groups + g];
            // Safety: check_group enforces canonical digits and reconstruction in [0,p-1].
            let (high, digits) = unsafe { split_hint(x, q) };
            check_group::<MIN_BITS, MAX_BITS>(x, q as Field, high, digits, max_high, max_low);
            for k in 0..3 {
                result[l][3 * g + k] = digits[k];
            }
        }
        if D % 3 != 0 {
            let mut x = fields[l * groups + D / 3];
            let (max_k, max_r) = divide(-1, q);
            for k in 0..D % 3 {
                // Safety: each tail digit uses the legacy checked canonical integer division.
                let (quotient, r) = unsafe { division_hint(x, q) };
                check_division(x, q, quotient, r, max_k, max_r);
                result[l][D - D % 3 + k] = r as Field;
                x = quotient;
            }
        }
    }
    result
}

unconstrained fn sum_quotient(sum: Field, q: u64) -> Field {
    ((sum as u128) / q as u128) as Field
}

pub fn mask<let D: u32, let L: u32, let T: u32, let MIN_BITS: u32, let MAX_BITS: u32>(
    ids: [u32; T + 1],
    commitment: Field,
    qis: [u64; L],
    outgoing: [[u8; 32]; T],
    incoming: [[u8; 32]; T],
) -> [[u64; D]; L] {
    let digest = context::<D, L, T + 1>(ids, commitment);
    let mut sums = [[0; D]; L];
    for peer in 0..T {
        let plus = evaluate::<D, L, MIN_BITS, MAX_BITS>(digest, outgoing[peer], qis);
        let minus = evaluate::<D, L, MIN_BITS, MAX_BITS>(digest, incoming[peer], qis);
        for l in 0..L {
            for j in 0..D {
                sums[l][j] += plus[l][j] + qis[l] as Field - minus[l][j];
            }
        }
    }
    let mut result = [[0; D]; L];
    for l in 0..L {
        let q = qis[l];
        for j in 0..D {
            // Each term is in [0,2q), so the sum fits in 95 bits for u32 T and q < 2^62.
            // Safety: k < 2^33 and 0 <= sum-k*q < q uniquely determine the integer quotient.
            let k = unsafe { sum_quotient(sums[l][j], q) };
            k.assert_max_bit_size::<33>();
            let r = sums[l][j] - k * q as Field;
            r.assert_max_bit_size::<MAX_BITS>();
            (q as Field - 1 - r).assert_max_bit_size::<MAX_BITS>();
            result[l][j] = r as u64;
        }
    }
    result
}

#[test]
fn native_directed_vector() {
    // Independent historical fhe.rs vector, also pinned in synchronized/prf/x3.rs.
    let qis = [65537, 114689];
    let mut ct = [[[0; 8]; 2]; 2];
    for c in 0..2 {
        for l in 0..2 {
            let q: u64 = qis[l];
            let values = [0, q - 1, 1, q / 2, q / 2 + 1, 7, q - 7, 42];
            for j in 0..8 {
                ct[c][l][j] = values[(j + l + 2 * c) % 8];
            }
        }
    }
    let moduli = qis.map(|q| q as Field);
    let commitment = crate::math::commitments::compute_ciphertext_commitment_checked::<8, 2, 16>(
        crate::core::synchronized::threshold_decryption::centered_for(ct[0], moduli),
        crate::core::synchronized::threshold_decryption::centered_for(ct[1], moduli),
    );
    assert(
        commitment == 18546569054755658446841485984037561748919964134309646489129877091417643985796,
    );
    let digest = context::<8, 2, 2>([1, 3], commitment);
    assert(
        digest
            == [
                4858721235799855648944152426849359579901169267400737619000659963705729872181,
                10069874206644170649601044045711113646065909949444388318257170476062311148742,
            ],
    );
    let mut key = [0; 32];
    for i in 0..32 {
        key[i] = i as u8;
    }
    assert(
        evaluate::<8, 2, 17, 17>(digest, key, qis)
            == [
                [19945, 64195, 34966, 18466, 25043, 49277, 30405, 64391],
                [91773, 73591, 33408, 50601, 21202, 12788, 70400, 47024],
            ],
    );
}

#[test]
fn canonical_group_endpoints() {
    let q = 576460752317792257;
    let (high, digits) = split(-1, q);
    let bound = low_part(digits, q as Field);
    check_group::<60, 60>(-1, q as Field, high, digits, high, bound);
    check_group::<60, 60>(0, q as Field, 0, [0; 3], high, bound);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn p_cannot_open_zero() {
    let q = 134217089;
    let (high, digits) = split(-1, q);
    let bound = low_part(digits, q as Field);
    let (_, alias) = split(bound + 1, q);
    check_group::<27, 27>(0, q as Field, high, alias, high, bound);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn quotient_above_maximum_cannot_wrap() {
    let q = 576460752317792257;
    let (high, digits) = split(-1, q);
    let base = q as Field;
    // The field equality holds and all three digits are canonical, but the integer exceeds p-1.
    check_group::<60, 60>(
        (high + 1) * base * base * base,
        base,
        high + 1,
        [0; 3],
        high,
        low_part(digits, base),
    );
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn base_q_carry_is_not_a_digit() {
    let q = 65537;
    let (high, digits) = split(-1, q);
    check_group::<17, 17>(
        q as Field,
        q as Field,
        0,
        [q as Field, 0, 0],
        high,
        low_part(digits, q as Field),
    );
}
