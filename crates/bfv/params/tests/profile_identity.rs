// SPDX-License-Identifier: LGPL-3.0-only

#![cfg(feature = "abi-encoding")]

use alloy_primitives::B256;
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::{
    bfv_profile_crypto_config_id, encode_bfv_params, BfvDecryptionProtocol, BfvProfile,
    BfvProfileError,
};

#[test]
fn both_x3_presets_have_distinct_disabled_request_identities_for_all_committees() {
    let mut identities = std::collections::HashSet::new();
    for (legacy, ss, name, index) in [
        (
            BfvProfile::SyncDecInsecure64,
            BfvProfile::SsInsecure64,
            "sync-x3-insecure-64",
            5u32,
        ),
        (
            BfvProfile::SyncDecSecure8192,
            BfvProfile::SsSecure8192,
            "sync-x3-secure-8192",
            4u32,
        ),
    ] {
        let x3 = legacy.for_new_request().unwrap();
        assert_eq!(x3.name(), name);
        assert_eq!(name.parse::<BfvProfile>().unwrap(), x3);
        assert_eq!(bincode::serialize(&x3).unwrap(), index.to_le_bytes());
        assert!(x3.ensure_admission_enabled().is_err());
        for size in CiphernodesCommitteeSize::ALL {
            let id = x3.crypto_config_id(size).unwrap();
            assert!(identities.insert(id));
            assert_ne!(id, ss.crypto_config_id(size).unwrap());
            if let Ok(archived) = legacy.definition_crypto_config_id(size) {
                assert_ne!(id, archived);
            }
            assert_eq!(
                BfvProfile::from_crypto_config_id(ss.param_set(), size, id).unwrap(),
                x3
            );
            assert_eq!(
                x3.artifacts_dir_for_committee(size).unwrap(),
                format!("{name}/{size}")
            );
        }
    }
    assert_eq!(
        bincode::serialize(&BfvProfile::SyncDecSecure8192).unwrap(),
        3u32.to_le_bytes()
    );
}

/// The lookup table must hold every supported pair, and each identity must resolve only under its
/// own registry slot and committee. Admission is the caller's decision, so the disabled
/// synchronized profile resolves too.
#[test]
fn every_supported_identity_resolves_to_its_own_profile_only() {
    let mut supported = 0;
    for profile in BfvProfile::ALL {
        for committee in CiphernodesCommitteeSize::ALL {
            if !profile.supports_committee(committee) {
                continue;
            }
            supported += 1;
            let id = profile.crypto_config_id(committee).unwrap();
            assert_eq!(
                BfvProfile::from_crypto_config_id(profile.param_set(), committee, id).unwrap(),
                profile
            );
            for other in CiphernodesCommitteeSize::ALL {
                if other != committee {
                    assert!(
                        BfvProfile::from_crypto_config_id(profile.param_set(), other, id).is_err()
                    );
                }
            }
            for other in BfvProfile::ALL {
                if other.param_set() != profile.param_set() {
                    assert!(
                        BfvProfile::from_crypto_config_id(other.param_set(), committee, id)
                            .is_err()
                    );
                }
            }
        }
    }
    assert_eq!(supported, 18);

    let unknown = B256::repeat_byte(0x12);
    let error = BfvProfile::from_crypto_config_id(
        BfvProfile::SsInsecure64.param_set(),
        CiphernodesCommitteeSize::Minimum,
        unknown,
    )
    .unwrap_err();
    assert!(
        matches!(&error, BfvProfileError::UnsupportedConfiguration(id) if *id == unknown.to_string()),
        "{error}"
    );
}

#[test]
fn profile_ids_still_match_the_published_configuration_catalogue() {
    let catalogue: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../packages/interfold-contracts/crypto-config.json"
    ))
    .unwrap();
    for row in catalogue["bfv"]["profiles"].as_array().unwrap() {
        let profile: BfvProfile = row["profile"].as_str().unwrap().parse().unwrap();
        for config in row["configurations"].as_array().unwrap() {
            let committee = config["committee"].as_str().unwrap().parse().unwrap();
            assert_eq!(
                profile.crypto_config_id(committee).unwrap().to_string(),
                config["cryptoConfigId"].as_str().unwrap()
            );
            assert_eq!(
                profile.admission_enabled(),
                config["admissionEnabled"].as_bool().unwrap()
            );
        }
    }
}

#[test]
fn profile_identity_binds_protocol_dkg_committee_statement_and_original_bytes() {
    let (threshold, dkg) = BfvProfile::SsInsecure64.build_pair().unwrap();
    let (_, synchronized_dkg) = BfvProfile::SyncDecInsecure64.build_pair().unwrap();
    let threshold = encode_bfv_params(&threshold);
    let dkg = encode_bfv_params(&dkg);
    let synchronized_dkg = encode_bfv_params(&synchronized_dkg);
    let profile = BfvProfile::SsInsecure64;
    let committee = CiphernodesCommitteeSize::Minimum;
    let identity = bfv_profile_crypto_config_id(
        profile.protocol(),
        &threshold,
        &dkg,
        committee,
        profile.statement_version(),
    );
    assert_eq!(identity, profile.crypto_config_id(committee).unwrap());
    assert_ne!(
        identity,
        bfv_profile_crypto_config_id(
            BfvDecryptionProtocol::Synchronized,
            &threshold,
            &dkg,
            committee,
            profile.statement_version(),
        )
    );
    assert_ne!(
        identity,
        bfv_profile_crypto_config_id(
            profile.protocol(),
            &threshold,
            &synchronized_dkg,
            committee,
            profile.statement_version(),
        )
    );
    assert_ne!(
        identity,
        bfv_profile_crypto_config_id(
            profile.protocol(),
            &threshold,
            &dkg,
            CiphernodesCommitteeSize::Micro,
            profile.statement_version(),
        )
    );
    assert_ne!(
        identity,
        bfv_profile_crypto_config_id(
            profile.protocol(),
            &threshold,
            &dkg,
            committee,
            "another-statement"
        )
    );
    for (threshold, dkg) in [
        ([threshold.as_slice(), &[0; 32]].concat(), dkg.clone()),
        (threshold.clone(), [dkg.as_slice(), &[0; 32]].concat()),
    ] {
        assert_ne!(
            identity,
            bfv_profile_crypto_config_id(
                profile.protocol(),
                &threshold,
                &dkg,
                committee,
                profile.statement_version(),
            )
        );
    }
    assert!(BfvProfile::SyncDecInsecure64
        .crypto_config_id(CiphernodesCommitteeSize::Small)
        .is_err());
}
