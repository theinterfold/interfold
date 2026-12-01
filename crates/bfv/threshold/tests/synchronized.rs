// SPDX-License-Identifier: LGPL-3.0-only

use anyhow::{Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_trbfv::{
    shares::{BfvEncryptedShare, ShamirShare},
    synchronized::{pack_key, PrfKey},
};
use e3_zk_config::threshold::pk_generation;
use fhe::{
    bfv::{PublicKey, SecretKey},
    trbfv::{ShareManager, SmudgingBoundCalculatorConfig, SmudgingNoiseGenerator},
};
use ndarray::Array2;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use zeroize::Zeroize;

const PROFILE: BfvProfile = BfvProfile::SyncDecInsecure64;

#[test]
fn native_sync_dkg_transport_preserves_directed_keys_for_nonprefix_dealers() -> Result<()> {
    check_directed_key_transport(PROFILE, CiphernodesCommitteeSize::Minimum, &[0, 2])?;
    assert!(!PROFILE.admission_enabled());
    Ok(())
}

#[test]
fn micro_noise_and_packed_key_transport_fit_both_profiles() -> Result<()> {
    check_committee_noise_and_transport(CiphernodesCommitteeSize::Micro, &[0, 2, 4, 6, 8])
}

#[test]
fn small_noise_and_packed_key_transport_fit_both_profiles() -> Result<()> {
    // DKG uses all 14 dealers in H, including those outside the ten designated decryptors.
    let dealers = [0, 2, 3, 4, 6, 7, 8, 10, 11, 12, 14, 15, 16, 18];
    check_committee_noise_and_transport(CiphernodesCommitteeSize::Small, &dealers)
}

fn check_committee_noise_and_transport(
    committee: CiphernodesCommitteeSize,
    dealers: &[usize],
) -> Result<()> {
    for profile in [BfvProfile::SyncDecInsecure64, BfvProfile::SyncDecSecure8192] {
        let preset = profile.threshold_preset();
        let (threshold, transport) = profile.build_pair()?;
        // A search at this committee's N could choose another tuple and encryption variance.
        // Use the installed pair and keep its full addition budget for the one output.
        let search = preset
            .search_defaults()
            .context("missing search defaults")?;
        let noise = SmudgingNoiseGenerator::new(SmudgingBoundCalculatorConfig::new(
            threshold.clone(),
            committee.values().n,
            search.z.try_into()?,
            preset.lambda()?,
        )?)?;
        let circuit = pk_generation::Configs::new(preset, &threshold, committee)?;
        let bound = noise.smudging_bound();
        println!(
            "{profile}/{committee}: noise bound {bound} ({} bits)",
            bound.bits()
        );
        assert_eq!(bound, &circuit.bounds.e_sm_bound, "{profile}/{committee}");
        if profile == BfvProfile::SyncDecSecure8192 {
            assert!(bound.bits() <= 145, "{profile}: secure C6 noise window");
        } else {
            assert!(
                u64::try_from(bound << 1_u32).is_ok(),
                "{profile}: shifted noise"
            );
        }

        assert_eq!(
            threshold.moduli()[0].checked_mul(2),
            Some(transport.plaintext())
        );
        for &prime in transport.moduli() {
            assert!(
                u128::from(prime) > 2 * u128::from(transport.plaintext()),
                "{profile}"
            );
        }
        check_directed_key_transport(profile, committee, dealers)?;
    }
    Ok(())
}

fn check_directed_key_transport(
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    dealers: &[usize],
) -> Result<()> {
    let mut rng = ChaCha8Rng::seed_from_u64(2456);
    let values = committee.values();
    assert_eq!(dealers.len(), values.h);
    assert!(dealers.windows(2).all(|pair| pair[0] < pair[1]));
    let (params, transport) = profile.build_pair()?;
    let mut manager = ShareManager::new(values.n, values.threshold, params.clone())?;

    let keys: Vec<Vec<_>> = (0..values.n)
        .map(|_| {
            (0..values.n)
                .map(|_| PrfKey::random(profile, &mut rng))
                .collect()
        })
        .collect::<Result<_>>()?;
    let recipient_secrets: Vec<_> = (0..values.n)
        .map(|_| SecretKey::random(&transport, &mut rng))
        .collect();
    let recipient_public: Vec<_> = recipient_secrets
        .iter()
        .map(|sk| PublicKey::new(sk, &mut rng))
        .collect();

    for &dealer in dealers {
        let secret = SecretKey::random(&params, &mut rng);
        let poly = manager.coeffs_to_poly_level0(secret.coeffs.as_ref())?;
        let mut dealt = manager.generate_secret_shares_from_poly(poly, &mut rng)?;
        for recipient in 0..values.n {
            let share = ShamirShare::new(Array2::from_shape_fn(
                (params.moduli().len(), params.degree()),
                |(limb, coefficient)| dealt[limb][[recipient, coefficient]],
            ));
            let packed = pack_key(profile, &share, &keys[dealer][recipient])?;
            let (encrypted, _) = BfvEncryptedShare::encrypt_extended(
                &packed,
                &recipient_public[recipient],
                &transport,
                &mut rng,
            )?;
            let opened =
                encrypted.decrypt(&recipient_secrets[recipient], &transport, params.degree())?;
            let (unpacked, key) = e3_trbfv::synchronized::unpack_key(profile, &opened)?;
            assert!(share == unpacked, "{profile}: share {dealer} → {recipient}");
            assert!(
                key.as_bytes() == keys[dealer][recipient].as_bytes(),
                "{profile}: directed key {dealer} → {recipient}"
            );
        }
        for row in &mut dealt {
            row.iter_mut().for_each(Zeroize::zeroize);
        }
    }
    Ok(())
}

#[test]
fn key_packing_is_little_endian_limb_zero_only_and_canonical() -> Result<()> {
    let (threshold, _) = PROFILE.build_pair()?;
    let share = ShamirShare::new(Array2::from_shape_fn(
        (threshold.moduli().len(), threshold.degree()),
        |(limb, _)| threshold.moduli()[limb] - 1,
    ));
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&0x8000000000000081u64.to_le_bytes());
    let key = PrfKey::from_bytes(PROFILE, bytes)?;
    let packed = pack_key(PROFILE, &share, &key)?;
    for j in 0..64 {
        let expected_bit = u64::from(j == 0 || j == 7 || j == 63);
        assert_eq!(
            packed[[0, j]],
            share[[0, j]] + expected_bit * threshold.moduli()[0]
        );
    }
    assert_eq!(packed.row(1), share.row(1));
    assert_eq!(packed.row(2), share.row(2));
    let (unpacked, recovered) = e3_trbfv::synchronized::unpack_key(PROFILE, &packed)?;
    assert_eq!(unpacked, share);
    assert_eq!(recovered.as_bytes(), key.as_bytes());
    for (limb, coefficient, value) in [
        (0, 0, 2 * threshold.moduli()[0]),
        (1, 0, threshold.moduli()[1]),
        (2, 63, u64::MAX),
    ] {
        let mut altered = packed.view().to_owned();
        altered[[limb, coefficient]] = value;
        assert!(e3_trbfv::synchronized::unpack_key(PROFILE, &ShamirShare::new(altered)).is_err());
    }
    let mut altered = share.view().to_owned();
    altered[[0, 0]] = threshold.moduli()[0];
    assert!(pack_key(PROFILE, &ShamirShare::new(altered), &key).is_err());
    assert!(pack_key(PROFILE, &ShamirShare::new(Array2::zeros((1, 64))), &key).is_err());
    assert!(pack_key(BfvProfile::SsInsecure64, &share, &key).is_err());
    bytes[8] = 1;
    assert!(PrfKey::from_bytes(PROFILE, bytes).is_err());
    Ok(())
}

#[test]
fn directed_keys_validate_profile_width_and_zeroize() -> Result<()> {
    let mut rng = ChaCha8Rng::seed_from_u64(2459);
    let keys = (0..3)
        .map(|_| PrfKey::random(PROFILE, &mut rng))
        .collect::<Result<Vec<_>>>()?;
    for key in &keys {
        assert!(key.as_bytes()[8..].iter().all(|&byte| byte == 0));
    }
    assert!(PrfKey::random(BfvProfile::SsInsecure64, &mut rng).is_err());
    let mut key = keys[0].clone();
    key.zeroize();
    assert_eq!(key.as_bytes(), &[0; 32]);
    Ok(())
}
