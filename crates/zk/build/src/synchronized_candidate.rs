// SPDX-License-Identifier: LGPL-3.0-only

//! Verifier material for archived synchronized graphs and privately built x3 graphs.
use alloy_primitives::{B256, U256};
use anyhow::{ensure, Context, Result};
use ark_ff::PrimeField;
use e3_committee::CiphernodesCommitteeSize::{self, Minimum};
use e3_fhe_params::BfvProfile;
use e3_zk_config::CircuitName;
use serde_json::Value;
use std::{collections::HashMap, fs, path::Path};

type BuiltKeys = HashMap<CircuitName, (Vec<u8>, [u8; 32])>;

/// Stage only the historical public key for a rejection control; no legacy circuit is needed.
pub fn stage_archived_c6_vk(
    root: &Path,
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    expected_hash: [u8; 32],
    recursive_dir: &Path,
) -> Result<()> {
    let path = root
        .join("circuits/qualification")
        .join(profile.name())
        .join(committee.as_str())
        .join("c6.vk");
    let fields =
        fs::read(&path).with_context(|| format!("Read archived C6 key {}", path.display()))?;
    e3_zk_witness::synchronized::provenance::VerificationKey {
        fields: &fields,
        hash: expected_hash,
    }
    .validate_recursive_honk()?;
    let role = CircuitName::ThresholdShareDecryption;
    let directory = recursive_dir.join(role.dir_path());
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(format!("{}.vk", role.as_str())), fields)?;
    Ok(())
}

fn recorded_dkg_manifest(profile: BfvProfile) -> Result<Value> {
    let json = match profile {
        BfvProfile::SyncDecInsecure64 => include_str!(
            "../../../../circuits/qualification/sync-insecure-64/minimum/dkg-publication.json"
        ),
        BfvProfile::SyncDecSecure8192 => include_str!(
            "../../../../circuits/qualification/sync-secure-8192/minimum/dkg-publication.json"
        ),
        _ => anyhow::bail!("no recorded Minimum DKG candidate for {profile:?}"),
    };
    let record: Value = serde_json::from_str(json)?;
    ensure!(
        record["scope"] == "dkg-publication"
            && record["formatVersion"] == 1
            && record["admissionEnabled"] == false
            && record["profile"] == profile.name()
            && record["committee"] == Minimum.as_str()
            && record["cryptoConfigId"] == profile.crypto_config_id(Minimum)?.to_string(),
        "wrong recorded Minimum DKG candidate for {}",
        profile.name()
    );
    Ok(record)
}

/// The archived Minimum publication's (setup tree, C5) keys, not a new request selection.
pub fn recorded_dkg_pins(profile: BfvProfile) -> Result<(B256, B256)> {
    let manifest = recorded_dkg_manifest(profile)?;
    let pin = |name: &str| -> Result<B256> {
        let hash: B256 = manifest[name]
            .as_str()
            .with_context(|| format!("missing {name}"))?
            .parse()?;
        ensure!(
            !hash.is_zero()
                && U256::from_be_bytes(hash.0) < U256::from_limbs(ark_bn254::Fr::MODULUS.0),
            "invalid {name} for {}",
            profile.name()
        );
        Ok(hash)
    };
    Ok((pin("setupTreeHash")?, pin("c5KeyHash")?))
}

/// Validate the complete key set for the selected dealer graph before deriving either pin.
pub fn publication_keys(
    committee: CiphernodesCommitteeSize,
    keys: &BuiltKeys,
) -> Result<e3_zk_witness::synchronized::publication::VerificationKeys<'_>> {
    use e3_zk_witness::synchronized::{provenance, publication};
    use CircuitName::*;
    let roles = CircuitName::synchronized_dkg(committee);
    // The publication verifier itself is external to the descendant tree.
    ensure!(
        keys.len() == roles.len() - 1,
        "wrong number of signed-DKG descendant keys for {committee}"
    );
    let key = |role| -> Result<provenance::VerificationKey<'_>> {
        let (fields, hash) = keys
            .get(&role)
            .context("missing synchronized DKG descendant")?;
        let key = provenance::VerificationKey {
            fields,
            hash: *hash,
        };
        key.validate_recursive_honk()?;
        Ok(key)
    };
    let descendants = provenance::VerificationKeys {
        c0: key(PkBfv)?,
        c1: key(PkGeneration)?,
        c2: key(SkShareComputation)?,
        c3: key(ShareEncryption)?,
        c3_group: roles
            .contains(&SynchronizedC3Group)
            .then(|| key(SynchronizedC3Group))
            .transpose()?,
        c4: key(DkgShareDecryption)?,
        node: key(NodeFold)?,
    }
    .setup_tree()?;
    Ok(publication::VerificationKeys {
        setup: key(NodesFold)?,
        descendants,
        c5: key(PkAggregation)?,
    })
}

/// Commit to a direct Minimum/Micro signed-DKG tree and C5, independently of any proof.
pub fn publication_pins(keys: &BuiltKeys) -> Result<[[u8; 32]; 2]> {
    let publication = publication_keys(Minimum, keys)?;
    Ok([publication.tree()?, publication.c5.hash])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_pins_require_exactly_the_selected_descendants() {
        use ark_ff::BigInteger;
        use CiphernodesCommitteeSize::{Medium, Small};
        use CircuitName::{DecryptionAggregator, DkgAggregator, SynchronizedC3Group};

        let hash = e3_safe::bb_poseidon2_hash(&[ark_bn254::Fr::from(0u8); 115]);
        let key = (
            vec![0; 115 * 32],
            hash.into_bigint().to_bytes_be().try_into().unwrap(),
        );
        let mut keys: BuiltKeys = CircuitName::synchronized_dkg(Small)
            .into_iter()
            .filter(|&role| role != DkgAggregator)
            .map(|role| (role, key.clone()))
            .collect();
        assert!(publication_keys(Small, &keys).is_ok());
        assert!(publication_keys(Medium, &keys).is_ok());
        assert!(publication_keys(Minimum, &keys).is_err());
        keys.insert(DecryptionAggregator, key);
        assert!(publication_keys(Small, &keys).is_err());
        keys.remove(&DecryptionAggregator);
        keys.remove(&SynchronizedC3Group);
        assert!(publication_keys(Small, &keys).is_err());
        assert!(publication_keys(Minimum, &keys).is_ok());
        assert!(publication_keys(Medium, &keys).is_err());
    }
}
