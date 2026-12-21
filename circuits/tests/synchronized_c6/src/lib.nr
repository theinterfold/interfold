// SPDX-License-Identifier: LGPL-3.0-only

use lib::configs::synchronized::sync_insecure_64::{
    AGGREGATE_BIT, C6_NOISE_BOUND, H, L_THRESHOLD as L, N, N_PARTIES, PRF_KEY_BITS, PROFILE_ID,
    QIS_THRESHOLD, SHARE_BIT, T,
};
use lib::core::synchronized::{commitments::key_bundle, threshold_decryption::direct_share};
use lib::math::{
    commitments::{
        compute_aggregated_shares_commitment_checked, compute_ciphertext_commitment_checked,
    },
    polynomial::Polynomial,
};

struct Case {
    sk: Field,
    bundle: Field,
    ct: Field,
    shifted: u64,
    partial: u64,
}

fn fixture() -> Case {
    let polys = [Polynomial::new([0; N]); L];
    let sk = compute_aggregated_shares_commitment_checked::<N, L, AGGREGATE_BIT>(polys);
    let ct = compute_ciphertext_commitment_checked::<N, L, AGGREGATE_BIT>(polys, polys);
    let bundle = key_bundle::<N_PARTIES, H, PRF_KEY_BITS>(
        PROFILE_ID,
        [3, 4],
        0,
        [0, 2],
        sk,
        [[0; 32]; N_PARTIES],
        [[0; 32]; H],
    );
    // Both directed keys agree, so the mask cancels. Shifted=B represents zero local noise.
    Case { sk, bundle, ct, shifted: C6_NOISE_BOUND, partial: 0 }
}

impl Case {
    fn check(self) {
        let mut shifted = [C6_NOISE_BOUND; N];
        shifted[0] = self.shifted;
        let mut d = [[0; N]; L];
        d[0][0] = self.partial;
        let _ = direct_share::<N, L, H, T, N_PARTIES, AGGREGATE_BIT, PRF_KEY_BITS, SHARE_BIT>(
            [3, 4],
            0,
            [0, 2],
            self.sk,
            self.bundle,
            self.ct,
            3,
            [[0; 32]; N_PARTIES],
            [[0; 32]; H],
            [[0; N]; L],
            [[[0; N]; L]; 2],
            shifted,
            d,
            QIS_THRESHOLD,
            PROFILE_ID,
            C6_NOISE_BOUND,
        );
    }
}

#[test]
fn valid_direct_openings() {
    fixture().check();
}

#[test(should_fail_with = "Wrong synchronized SK opening")]
fn direct_sk_anchor() {
    let mut case = fixture();
    case.sk += 1;
    case.check();
}

#[test(should_fail_with = "Wrong synchronized key bundle opening")]
fn direct_bundle_anchor() {
    let mut case = fixture();
    case.bundle += 1;
    case.check();
}

#[test(should_fail_with = "Wrong synchronized ciphertext opening")]
fn direct_ciphertext_anchor() {
    let mut case = fixture();
    case.ct += 1;
    case.check();
}

#[test(should_fail_with = "Local noise outside signed bound")]
fn direct_noise_bound() {
    let mut case = fixture();
    case.shifted = 2 * C6_NOISE_BOUND + 1;
    case.check();
}

#[test(should_fail_with = "Wrong synchronized partial decryption")]
fn direct_partial_identity() {
    let mut case = fixture();
    case.partial = 1;
    case.check();
}
