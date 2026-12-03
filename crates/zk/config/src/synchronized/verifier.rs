// SPDX-License-Identifier: LGPL-3.0-only

//! Request-specific verifier pins and the exact artifacts of the installable legacy Minimum graph.
use crate::{field::get_zkp_modulus, CircuitName, CircuitVariant, ConfigError};
use alloy_primitives::B256;
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use num_bigint::{BigInt, Sign};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{LazyLock, OnceLock},
};

const INSECURE: &str =
    include_str!("../../../../../circuits/qualification/sync-insecure-64/minimum/manifest.json");
const SECURE: &str =
    include_str!("../../../../../circuits/qualification/sync-secure-8192/minimum/manifest.json");

/// These are records of the original proof qualification. The release build has its own stamp.
pub const SECURE_MINIMUM_MANIFESTS: [(&str, &str); 2] = [
    (
        "dkg-publication.json",
        include_str!(
            "../../../../../circuits/qualification/sync-secure-8192/minimum/dkg-publication.json"
        ),
    ),
    ("manifest.json", SECURE),
];

/// Expected SHA-256 for each file relative to `sync-secure-8192/minimum`. Paths and digests
/// come from the compiled-in records, never from the archive being checked.
pub fn secure_minimum_checksums() -> &'static BTreeMap<String, String> {
    #[derive(Deserialize)]
    struct Graph {
        circuits: Vec<Artifact>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Artifact {
        role: String,
        path: String,
        circuit_sha256: String,
        vk_sha256: String,
        vk_hash: B256,
        solidity_sha256: Option<String>,
    }
    static FILES: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
        let mut files = BTreeMap::new();
        for (name, record) in SECURE_MINIMUM_MANIFESTS {
            files.insert(
                name.into(),
                format!("{:x}", Sha256::digest(record.as_bytes())),
            );
            let graph: Graph =
                serde_json::from_str(record).expect("invalid built-in Minimum graph");
            for artifact in graph.circuits {
                let stem = format!("{}/{}", artifact.path, artifact.role);
                files.insert(format!("{stem}.json"), artifact.circuit_sha256);
                files.insert(format!("{stem}.vk"), artifact.vk_sha256);
                files.insert(
                    format!("{stem}.vk_hash"),
                    format!("{:x}", Sha256::digest(artifact.vk_hash)),
                );
                if let Some(digest) = artifact.solidity_sha256 {
                    files.insert(format!("{}/SynchronizedHonk.sol", artifact.path), digest);
                }
            }
        }
        files
    });
    &FILES
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct SynchronizedChildPins {
    pub c6: B256,
    pub c7: B256,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct SynchronizedDkgPins {
    pub tree: B256,
    pub c5: B256,
}

/// Keys derived from the exact x3 request definition, not an archive or proof qualification.
#[derive(Clone, Copy, Debug, Deserialize)]
pub struct X3RequestPins {
    #[serde(flatten)]
    pub children: SynchronizedChildPins,
    /// Omitted by older decryption-only records; such a record cannot select an x3 request.
    pub dkg: Option<SynchronizedDkgPins>,
}

impl X3RequestPins {
    pub fn for_committee(committee: CiphernodesCommitteeSize) -> Result<Self, ConfigError> {
        use CiphernodesCommitteeSize::{Micro, Minimum, Small};
        type Entry = (CiphernodesCommitteeSize, Result<X3RequestPins, String>);
        static PINS: LazyLock<[Entry; 3]> = LazyLock::new(|| {
            [
                (
                    Minimum,
                    include_str!(
                        "../../../../../circuits/experiments/sync-prf-x3/request-pins/minimum.json"
                    ),
                ),
                (
                    Micro,
                    include_str!(
                        "../../../../../circuits/experiments/sync-prf-x3/request-pins/micro.json"
                    ),
                ),
                (
                    Small,
                    include_str!(
                        "../../../../../circuits/experiments/sync-prf-x3/request-pins/small.json"
                    ),
                ),
            ]
            .map(|(size, record)| (size, X3RequestPins::parse(record, size)))
        });
        PINS.iter()
            .find(|(size, _)| *size == committee)
            .ok_or_else(|| ConfigError::Other(format!("no x3 verifier for {committee}")))?
            .1
            .clone()
            .map_err(ConfigError::Other)
    }

    fn parse(record: &str, committee: CiphernodesCommitteeSize) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Record<'a> {
            profile: BfvProfile,
            committee: &'a str,
            crypto_config_id: B256,
            #[serde(flatten)]
            pins: X3RequestPins,
        }
        let record: Record = serde_json::from_str(record).map_err(|e| e.to_string())?;
        if record.profile != BfvProfile::SyncDecX3Secure8192
            || record.committee != committee.as_str()
            || BfvProfile::for_committee_config_id(committee, record.crypto_config_id)
                != Some(record.profile)
        {
            return Err("wrong x3 request pin identity".into());
        }
        let pins = record.pins;
        let dkg = pins
            .dkg
            .ok_or("incomplete signed-DKG pins for x3 request")?;
        if ![pins.children.c6, pins.children.c7, dkg.tree, dkg.c5]
            .into_iter()
            .all(valid_pin)
        {
            return Err("invalid x3 verifier key".into());
        }
        Ok(pins)
    }
}

fn valid_pin(hash: B256) -> bool {
    !hash.is_zero() && BigInt::from_bytes_be(Sign::Plus, &hash.0) < get_zkp_modulus()
}

impl SynchronizedChildPins {
    pub fn for_profile(
        profile: BfvProfile,
        committee: CiphernodesCommitteeSize,
    ) -> Result<Self, ConfigError> {
        if profile == BfvProfile::SyncDecX3Secure8192 {
            return Ok(X3RequestPins::for_committee(committee)?.children);
        }
        static INSECURE_PINS: OnceLock<Result<SynchronizedChildPins, String>> = OnceLock::new();
        static SECURE_PINS: OnceLock<Result<SynchronizedChildPins, String>> = OnceLock::new();
        use CiphernodesCommitteeSize::Minimum;
        let (manifest, cache) = match (profile, committee) {
            (BfvProfile::SyncDecInsecure64, Minimum) => (INSECURE, &INSECURE_PINS),
            (BfvProfile::SyncDecSecure8192, Minimum) => (SECURE, &SECURE_PINS),
            _ => {
                return Err(ConfigError::Other(
                    "no synchronized verifier for this pair".into(),
                ))
            }
        };
        cache
            .get_or_init(|| Self::parse(manifest, profile, committee))
            .clone()
            .map_err(ConfigError::Other)
    }

    fn parse(
        json: &str,
        profile: BfvProfile,
        committee: CiphernodesCommitteeSize,
    ) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Manifest {
            format_version: u8,
            scope: String,
            admission_enabled: bool,
            profile: String,
            committee: String,
            crypto_config_id: B256,
            circuits: Vec<Circuit>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Circuit {
            role: String,
            path: String,
            target: String,
            vk_hash: B256,
        }
        let m: Manifest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if m.format_version != 1
            || m.scope != "decryption-only"
            || m.admission_enabled
            || m.profile != profile.name()
            || m.committee != committee.as_str()
            || m.crypto_config_id
                != profile
                    .crypto_config_id(committee)
                    .map_err(|e| e.to_string())?
        {
            return Err("unexpected synchronized verifier route".into());
        }
        let pin = |role: CircuitName| -> Result<B256, String> {
            let mut entries = m.circuits.iter().filter(|c| c.role == role.as_str());
            let c = entries.next().ok_or_else(|| format!("missing {role} VK"))?;
            let variant = CircuitVariant::Recursive;
            if entries.next().is_some()
                || c.path != format!("{}/{}", variant.as_str(), role.dir_path())
                || c.target != variant.verifier_target()
                || !valid_pin(c.vk_hash)
            {
                return Err(format!("invalid or duplicate {role} VK"));
            }
            Ok(c.vk_hash)
        };
        Ok(Self {
            c6: pin(CircuitName::ThresholdShareDecryption)?,
            c7: pin(CircuitName::DecryptedSharesAggregation)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x3_pins_require_both_graphs_for_the_selected_identity() {
        use CiphernodesCommitteeSize::{Large, Micro, Small};
        let json =
            include_str!("../../../../../circuits/experiments/sync-prf-x3/request-pins/small.json");
        let small = X3RequestPins::for_committee(Small).unwrap();
        let micro = X3RequestPins::for_committee(Micro).unwrap();
        assert_ne!(small.children, micro.children);
        let small_dkg = small.dkg.unwrap();
        let micro_dkg = micro.dkg.unwrap();
        assert_ne!(small_dkg.tree, micro_dkg.tree);
        assert_ne!(small_dkg.c5, micro_dkg.c5);
        assert!(X3RequestPins::for_committee(Large).is_err());
        assert!(X3RequestPins::parse(json, Micro).is_err());
        let record: serde_json::Value = serde_json::from_str(json).unwrap();
        let mut foreign = record.clone();
        foreign["cryptoConfigId"] = serde_json::json!(BfvProfile::SyncDecSecure8192
            .definition_crypto_config_id(Small)
            .unwrap());
        assert!(X3RequestPins::parse(&foreign.to_string(), Small).is_err());
        for field in ["tree", "c5"] {
            let mut invalid = record.clone();
            invalid["dkg"][field] = serde_json::json!(B256::ZERO);
            assert!(X3RequestPins::parse(&invalid.to_string(), Small).is_err());
        }
        let mut incomplete = record;
        incomplete.as_object_mut().unwrap().remove("dkg");
        assert!(X3RequestPins::parse(&incomplete.to_string(), Small).is_err());
    }

    #[test]
    fn role_pins_ignore_order_and_reject_ambiguous_or_missing_keys() {
        let profile = BfvProfile::SyncDecInsecure64;
        let committee = CiphernodesCommitteeSize::Minimum;
        let parse = |f: &serde_json::Value| {
            SynchronizedChildPins::parse(&f.to_string(), profile, committee)
        };
        let mut fixture: serde_json::Value = serde_json::from_str(INSECURE).unwrap();
        let circuits = fixture["circuits"].as_array_mut().unwrap();
        circuits.reverse();
        assert_eq!(
            parse(&fixture).unwrap(),
            SynchronizedChildPins::for_profile(profile, committee).unwrap()
        );
        let entries = fixture["circuits"].as_array_mut().unwrap();
        let index = entries
            .iter()
            .position(|c| c["role"] == "share_decryption")
            .unwrap();
        let c6 = entries.remove(index);
        assert!(parse(&fixture).is_err());
        let mut c4 = c6.clone();
        c4["path"] = "recursive/dkg/share_decryption".into();
        fixture["circuits"].as_array_mut().unwrap().push(c4);
        assert!(parse(&fixture).is_err());
        fixture["circuits"].as_array_mut().unwrap().push(c6);
        assert!(parse(&fixture).is_err());
        assert!(SynchronizedChildPins::parse(SECURE, profile, committee).is_err());
        let secure =
            SynchronizedChildPins::for_profile(BfvProfile::SyncDecSecure8192, committee).unwrap();
        let local = SynchronizedChildPins::for_profile(profile, committee).unwrap();
        assert_ne!(secure.c6, local.c6);
        assert_ne!(secure.c7, local.c7);
    }
}
