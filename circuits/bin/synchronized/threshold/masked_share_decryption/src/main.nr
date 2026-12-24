// SPDX-License-Identifier: LGPL-3.0-only
use lib::configs::synchronized::sync_insecure_64::{
    AGGREGATE_BIT, C6_NOISE_BOUND, H, L_THRESHOLD as L, N, N_PARTIES, PRF_KEY_BITS, PROFILE_ID,
    QIS_THRESHOLD, SHARE_BIT, T,
};
use lib::core::synchronized::threshold_decryption::direct_share;

fn main(
    setup: pub [Field; 2],
    owner: pub u32,
    roster: pub [u32; H],
    domain: pub [u128; 2],
    expected_sk: pub Field,
    expected_bundle: pub Field,
    expected_ct: pub Field,
    designated_mask: pub u64,
    outgoing: [[u8; 32]; N_PARTIES],
    incoming: [[u8; 32]; H],
    sk: [[u64; N]; L],
    ct: [[[u64; N]; L]; 2],
    shifted_noise: [u64; N],
    d: [[u64; N]; L],
) -> pub (Field, Field) {
    let _ = domain;
    direct_share::<N, L, H, T, N_PARTIES, AGGREGATE_BIT, PRF_KEY_BITS, SHARE_BIT>(
        setup,
        owner,
        roster,
        expected_sk,
        expected_bundle,
        expected_ct,
        designated_mask,
        outgoing,
        incoming,
        sk,
        ct,
        shifted_noise,
        d,
        QIS_THRESHOLD,
        PROFILE_ID,
        C6_NOISE_BOUND,
    )
}
