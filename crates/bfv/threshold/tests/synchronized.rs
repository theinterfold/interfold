// SPDX-License-Identifier: LGPL-3.0-only

use anyhow::Result;
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_trbfv::{
    shares::{BfvEncryptedShare, ShamirShare},
    synchronized::{pack_key, PrfKey},
};
use fhe::{
    bfv::{PublicKey, SecretKey},
    trbfv::ShareManager,
};
use ndarray::Array2;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use zeroize::Zeroize;

const PROFILE: BfvProfile = BfvProfile::SyncDecInsecure64;

#[test]
fn native_sync_dkg_transport_preserves_directed_keys_for_nonprefix_dealers() -> Result<()> {
    let mut rng = ChaCha8Rng::seed_from_u64(2456);
    let committee = CiphernodesCommitteeSize::Minimum;
    let values = committee.values();
    let (params, transport) = PROFILE.build_pair()?;
    let mut manager = ShareManager::new(values.n, values.threshold, params.clone())?;
    let roster = [0, 2];

    let keys: Vec<Vec<_>> = (0..values.n)
        .map(|_| {
            (0..values.n)
                .map(|_| PrfKey::random(PROFILE, &mut rng))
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

    for dealer in roster {
        let secret = SecretKey::random(&params, &mut rng);
        let poly = manager.coeffs_to_poly_level0(secret.coeffs.as_ref())?;
        let mut dealt = manager.generate_secret_shares_from_poly(poly, &mut rng)?;
        for recipient in 0..values.n {
            let share = ShamirShare::new(Array2::from_shape_fn(
                (params.moduli().len(), params.degree()),
                |(limb, coefficient)| dealt[limb][[recipient, coefficient]],
            ));
            let packed = pack_key(PROFILE, &share, &keys[dealer as usize][recipient])?;
            let (encrypted, _) = BfvEncryptedShare::encrypt_extended(
                &packed,
                &recipient_public[recipient],
                &transport,
                &mut rng,
            )?;
            let opened =
                encrypted.decrypt(&recipient_secrets[recipient], &transport, params.degree())?;
            let (unpacked, key) = e3_trbfv::synchronized::unpack_key(PROFILE, &opened)?;
            assert_eq!(share, unpacked);
            assert_eq!(key.as_bytes(), keys[dealer as usize][recipient].as_bytes());
        }
        for row in &mut dealt {
            row.iter_mut().for_each(Zeroize::zeroize);
        }
    }
    assert!(!PROFILE.admission_enabled());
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

#[test]
fn only_the_x3_identity_can_select_a_request_mask() {
    use e3_trbfv::synchronized::request_prf;
    use fhe::trbfv::SynchronizedPrf;

    assert_eq!(
        request_prf(BfvProfile::SyncDecX3Secure8192).unwrap(),
        SynchronizedPrf::CommitmentX3
    );
    for profile in [
        BfvProfile::SyncDecSecure8192,
        BfvProfile::SyncDecInsecure64,
        BfvProfile::SsSecure8192,
        BfvProfile::SsInsecure64,
    ] {
        assert!(request_prf(profile).is_err(), "{profile}");
    }
}
