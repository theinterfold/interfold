// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use crate::canonical_key::CanonicalDkgAnchors;
use alloy::primitives::Address;
use e3_committee::CiphernodesCommitteeSize;
use e3_events::{PublicKeyAggregated, ThresholdShareDecryptionProofRequest};
use e3_fhe_params::{BfvParamSet, BfvProfile};
use e3_utils::{ArcBytes, OrderedSet};

fn fixture() -> (E3id, CanonicalPublicKey) {
    fixture_for(
        BfvProfile::SyncDecInsecure64,
        CiphernodesCommitteeSize::Minimum,
        &[0, 2],
    )
}

fn fixture_for(
    profile: BfvProfile,
    size: CiphernodesCommitteeSize,
    roster: &[u32],
) -> (E3id, CanonicalPublicKey) {
    let id = E3id::new(
        "1606938044258990275541962092341162602522202993782792835301385",
        31337,
    );
    let committee: Vec<_> = (1..=size.values().n)
        .map(|i| Address::repeat_byte(i as u8))
        .collect();
    let context = SynchronizedDkgContext {
        registry: Address::repeat_byte(4),
        verifying_contract: Address::repeat_byte(5),
        crypto_config_id: profile.crypto_config_id(size).unwrap().0,
    };
    let interfold_address = Address::repeat_byte(6);
    let setup_binding = DkgSetupContext {
        interfold_address,
        committee_hash: hash_committee_addresses(&committee),
        crypto_config_id: context.crypto_config_id.into(),
    }
    .hash(id.chain_id(), id.clone().try_into().unwrap())
    .0;
    (
        id,
        CanonicalPublicKey {
            pk_commitment: [1; 32],
            honest_committee: roster.iter().map(|&id| committee[id as usize]).collect(),
            committee,
            params_profile: profile,
            committee_size: size,
            interfold_address,
            dkg_anchors: CanonicalDkgAnchors::Synchronized(SynchronizedDkgAuthority {
                version: 1,
                context,
                setup_binding,
                dealer_batch: [2; 32],
                party_ids: roster.to_vec(),
                threshold_pk_commits: roster.iter().map(|&id| [3 + id as u8; 32]).collect(),
                sk_agg_commits: roster.iter().map(|&id| [5 + id as u8; 32]).collect(),
                key_bundle_commits: roster.iter().map(|&id| [7 + id as u8; 32]).collect(),
            }),
        },
    )
}

#[test]
fn x3_rederives_the_same_contribution_binding_from_the_confirmed_publication() -> Result<()> {
    use CiphernodesCommitteeSize::{Medium, Small};
    // Neither roster starts at slot zero; T+1 is strictly smaller than H for both.
    let small = [1, 2, 4, 5, 6, 7, 9, 10, 11, 12, 13, 15, 17, 18];
    let medium: Vec<_> = (1..=Medium.values().h as u32).collect();
    for (size, roster) in [(Small, &small[..]), (Medium, medium.as_slice())] {
        check_recovered_binding(size, roster)?;
    }
    Ok(())
}

fn check_recovered_binding(size: CiphernodesCommitteeSize, roster: &[u32]) -> Result<()> {
    use alloy::primitives::keccak256;
    let profile = BfvProfile::SyncDecX3Secure8192;
    let (id, mut key) = fixture_for(profile, size, roster);
    let params = BfvParamSet::from(profile.threshold_preset());
    let generate = || {
        e3_bfv_client::client::generate_public_key(
            params.degree,
            params.plaintext_modulus,
            params.moduli.to_vec(),
        )
    };
    let pk = generate()?;
    let wrong_key = ArcBytes::from_bytes(&generate()?);
    key.pk_commitment = e3_bfv_client::compute_pk_commitment(
        pk.clone(),
        params.degree,
        params.plaintext_modulus,
        params.moduli.to_vec(),
    )?;
    let encrypt = |value: u64| {
        e3_bfv_client::bfv_encrypt(
            vec![value],
            pk.clone(),
            params.degree,
            params.plaintext_modulus,
            params.moduli,
        )
    };
    let bytes = ArcBytes::from_bytes(&encrypt(37)?);
    let other_ciphertext = encrypt(37)?;
    let commitment = e3_bfv_client::compute_ct_commitment_with_params(&bytes, &params.build_arc())?;
    let replay = || -> Result<_> {
        let keys = CanonicalPublicKeys::default();
        remember(&keys, &id, &key)?;
        keys.insert_synchronized_dkg_authority(id.clone(), key.clone())?;
        assert!(keys.remember_dkg_key(&id, wrong_key.clone()).is_err());
        keys.remember_dkg_key(&id, ArcBytes::from_bytes(&pk))?;
        keys.remember_synchronized_output(&id, keccak256(&bytes[..]), commitment)?;
        keys.remember_synchronized_ciphertext_ready(&id);
        assert!(keys
            .synchronized_decryption_definition(
                &id,
                BfvProfile::SyncDecSecure8192,
                std::slice::from_ref(&bytes)
            )
            .is_err());
        Ok(keys
            .synchronized_decryption_definition(&id, profile, std::slice::from_ref(&bytes))?
            .unwrap())
    };
    let owner = roster[size.values().threshold];
    let plan = replay()?;
    assert_eq!(plan.designated(), &roster[..=size.values().threshold]);
    assert_eq!(plan.signer(owner)?, key.committee[owner as usize]);
    assert!(plan.signer(*roster.last().unwrap()).is_err());
    plan.check_ciphertext(&bytes)?;
    assert!(plan.check_ciphertext(&other_ciphertext).is_err());
    let binding = plan.local_contribution_binding_v1(owner)?;
    assert_eq!(replay()?.local_contribution_binding_v1(owner)?, binding);
    assert_ne!(plan.local_contribution_binding_v1(roster[0])?, binding);
    Ok(())
}

fn authority(key: &mut CanonicalPublicKey) -> &mut SynchronizedDkgAuthority {
    let CanonicalDkgAnchors::Synchronized(authority) = &mut key.dkg_anchors else {
        panic!()
    };
    authority
}

fn remember(keys: &CanonicalPublicKeys, id: &E3id, key: &CanonicalPublicKey) -> Result<()> {
    let CanonicalDkgAnchors::Synchronized(authority) = &key.dkg_anchors else {
        panic!()
    };
    keys.remember_synchronized_context(id.clone(), authority.context)
}

#[test]
fn synchronized_signing_context_and_selection_must_join_in_either_replay_order() -> Result<()> {
    use CiphernodesCommitteeSize::{Micro, Minimum, Small};
    let (id, mut key) = fixture();
    let x3 = BfvProfile::SyncDecX3Secure8192;
    let legacy = BfvProfile::SyncDecSecure8192;
    let selection = |profile, size: CiphernodesCommitteeSize| SynchronizedDkgSelection {
        params_profile: profile,
        committee_size: size,
        interfold_address: Address::repeat_byte(6),
        committee: (1..=size.values().n)
            .map(|i| Address::repeat_byte(i as u8))
            .collect(),
    };
    let mut context = authority(&mut key).context;
    for (profile, size) in [
        (legacy, Minimum),
        (BfvProfile::SyncDecInsecure64, Minimum),
        (x3, Minimum),
        (x3, Micro),
        (x3, Small),
    ] {
        context.crypto_config_id = profile.crypto_config_id(size)?.0;
        let keys = CanonicalPublicKeys::default();
        keys.remember_synchronized_context(id.clone(), context)?;
        let other_size = if size == Small { Micro } else { Small };
        let other_profile = if profile == x3 { legacy } else { x3 };
        assert!(keys
            .remember_synchronized_selection(id.clone(), selection(x3, other_size))
            .is_err());
        keys.remember_synchronized_selection(id.clone(), selection(profile, size))?;
        let keys = CanonicalPublicKeys::default();
        keys.remember_synchronized_selection(id.clone(), selection(profile, size))?;
        let mut wrong = context;
        for config_id in [
            x3.crypto_config_id(other_size)?,
            other_profile.definition_crypto_config_id(size)?,
            BfvProfile::SsSecure8192.crypto_config_id(size)?,
        ] {
            wrong.crypto_config_id = config_id.0;
            assert!(keys
                .remember_synchronized_context(id.clone(), wrong)
                .is_err());
        }
        keys.remember_synchronized_context(id.clone(), context)?;
    }
    Ok(())
}

#[test]
fn frozen_context_and_authority_are_immutable_and_request_bound() -> Result<()> {
    let (id, mut key) = fixture();
    let keys = CanonicalPublicKeys::default();
    assert!(keys
        .insert_synchronized_dkg_authority(id.clone(), key.clone())
        .is_err());
    let mut retired = authority(&mut key).context;
    retired.crypto_config_id = alloy::primitives::b256!(
        "b1cb9d22ade2378a77048667354ecb1846121df390f57e6bc79b3dd7bcd3ab05"
    )
    .0;
    assert!(keys
        .remember_synchronized_context(id.clone(), retired)
        .is_err());
    assert!(keys.synchronized_context(&id).is_none());
    remember(&keys, &id, &key)?;
    remember(&keys, &id, &key)?;
    let mut changed = authority(&mut key).context;
    changed.verifying_contract = Address::repeat_byte(7);
    assert!(keys
        .remember_synchronized_context(id.clone(), changed)
        .is_err());
    keys.insert_synchronized_dkg_authority(id.clone(), key.clone())?;
    keys.insert_synchronized_dkg_authority(id.clone(), key.clone())?;
    let original = key.clone();
    authority(&mut key).dealer_batch = [9; 32];
    assert!(keys
        .insert_synchronized_dkg_authority(id.clone(), key)
        .is_err());
    assert_eq!(keys.get(&id), Some(original.clone()));
    for other in [E3id::new("9", id.chain_id()), E3id::new(id.e3_id(), 1)] {
        remember(&keys, &other, &original)?;
        assert!(keys
            .insert_synchronized_dkg_authority(other, original.clone())
            .is_err());
    }
    keys.remove(&id);
    assert!(keys.get(&id).is_none() && keys.synchronized_context(&id).is_none());
    Ok(())
}

#[test]
fn synchronized_rows_cannot_masquerade_as_ss_or_another_roster() -> Result<()> {
    let (id, key) = fixture();
    let mutations: &[fn(&mut CanonicalPublicKey)] = &[
        |key| key.params_profile = BfvProfile::SsInsecure64,
        |key| key.committee.swap(0, 1),
        |key| key.honest_committee[1] = key.committee[1],
        |key| authority(key).party_ids = vec![0, 0],
        |key| authority(key).party_ids = vec![0, 3],
        |key| {
            authority(key).key_bundle_commits.pop();
        },
        |key| authority(key).threshold_pk_commits[0] = [255; 32],
        |key| authority(key).version = 2,
        |key| key.interfold_address = Address::repeat_byte(9),
        |key| {
            key.dkg_anchors = CanonicalDkgAnchors::SecretShared {
                sk_agg_commits: vec![[5; 32], [6; 32]],
                esm_agg_commits: vec![[7; 32], [8; 32]],
            }
        },
    ];
    for mutate in mutations {
        let keys = CanonicalPublicKeys::default();
        remember(&keys, &id, &key)?;
        let mut changed = key.clone();
        mutate(&mut changed);
        assert!(keys
            .insert_synchronized_dkg_authority(id.clone(), changed)
            .is_err());
        assert!(keys.get(&id).is_none());
        keys.insert_synchronized_dkg_authority(id.clone(), key.clone())?;
    }
    assert!(CanonicalPublicKeys::default().insert(id, key).is_err());
    Ok(())
}

#[actix::test]
async fn dormant_key_bytes_never_admit_decryption_or_ss_publication() -> Result<()> {
    let (id, mut key) = fixture();
    let params = BfvParamSet::from(key.params_profile.threshold_preset());
    let bytes = ArcBytes::from_bytes(&e3_bfv_client::client::generate_public_key(
        params.degree,
        params.plaintext_modulus,
        params.moduli.to_vec(),
    )?);
    key.pk_commitment = e3_bfv_client::compute_pk_commitment(
        bytes.to_vec(),
        params.degree,
        params.plaintext_modulus,
        params.moduli.to_vec(),
    )?;
    let keys = CanonicalPublicKeys::default();
    remember(&keys, &id, &key)?;
    keys.insert_synchronized_dkg_authority(id.clone(), key.clone())?;
    assert!(keys
        .remember_dkg_key(&id, ArcBytes::from_bytes(&[1]))
        .is_err());
    keys.remember_dkg_key(&id, bytes.clone())?;
    assert_eq!(keys.public_key(&id), Some(bytes.clone()));
    assert!(key.validate_key(&bytes).is_err());
    assert!(keys.remember_key(&id, bytes.clone()).is_err());
    assert!(!key.accepts(&PublicKeyAggregated {
        e3_id: id.clone(),
        pubkey: bytes.clone(),
        nodes: OrderedSet::new(),
        pk_commitment: key.pk_commitment,
        committee_addresses: key.committee.clone(),
        honest_committee_addresses: key.honest_committee.clone(),
        dkg_aggregator_proof: None,
        dkg_attestation_bundle: None,
    }));
    keys.remember_ciphertexts(&id, &[ArcBytes::from_bytes(&[1])])?;
    assert!(keys.decryption_domains(&id).is_none());
    let cipher = e3_crypto::Cipher::from_password("dormant-key-test").await?;
    let mut request = ThresholdShareDecryptionProofRequest {
        ciphertext_bytes: vec![],
        aggregated_pk_bytes: bytes,
        sk_poly_sum: e3_crypto::SensitiveBytes::new(vec![], &cipher)?,
        es_poly_sum: vec![],
        d_share_bytes: vec![],
        decryption_domain: key.domain(key.interfold_address),
        params_profile: key.params_profile,
        committee_size: key.committee_size,
    };
    assert!(!keys.accepts_request(&id, &request));
    assert!(keys.repair_request(&id, &mut request).is_err());
    keys.remove(&id);
    assert!(keys.public_key(&id).is_none());
    Ok(())
}
