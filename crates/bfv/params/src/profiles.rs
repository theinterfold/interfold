// SPDX-License-Identifier: LGPL-3.0-only

//! Protocol selection is a property of the profile, not of its threshold parameter tuple.

use crate::{
    constants::{insecure_64, INTERFOLD_BFV_VERSION},
    try_build_bfv_params_arc, BfvParamSet, BfvPreset, PresetError,
};
use e3_committee::CiphernodesCommitteeSize;
use fhe::bfv::BfvParameters;
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr, sync::Arc};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BfvDecryptionProtocol {
    #[serde(rename = "secret-shared")]
    SecretShared,
    #[serde(rename = "synchronized")]
    Synchronized,
}

impl BfvDecryptionProtocol {
    /// These names are hashed into configuration identities.
    pub fn name(self) -> &'static str {
        match self {
            Self::SecretShared => "secret-shared",
            Self::Synchronized => "synchronized",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BfvProfile {
    #[serde(rename = "ss-insecure-64")]
    SsInsecure64,
    #[serde(rename = "ss-secure-8192")]
    SsSecure8192,
    #[serde(rename = "sync-insecure-64")]
    SyncDecInsecure64,
    #[serde(rename = "sync-secure-8192")]
    SyncDecSecure8192,
    #[serde(rename = "sync-x3-secure-8192")]
    SyncDecX3Secure8192,
    #[serde(rename = "sync-x3-insecure-64")]
    SyncDecX3Insecure64,
    #[serde(rename = "ss-insecure-lbfv")]
    SsInsecureLbfv,
    #[serde(rename = "ss-secure-16384")]
    SsSecure16384,
}

#[derive(Debug, Error)]
pub enum BfvProfileError {
    #[error("Unknown BFV profile: {0}")]
    UnknownProfile(String),
    #[error("Unsupported BFV profile/committee: {profile}/{committee}")]
    UnsupportedCommittee {
        profile: &'static str,
        committee: CiphernodesCommitteeSize,
    },
    #[error(transparent)]
    Preset(#[from] PresetError),
    #[error("Failed to build BFV profile parameters: {0}")]
    InvalidParameters(#[from] fhe::Error),
    #[error("BFV profile {0} is disabled in this release")]
    AdmissionDisabled(&'static str),
    #[error("BFV profile {0} has no supported DKG preset")]
    UnsupportedDkgPreset(&'static str),
    #[error("Unsupported BFV crypto configuration {0}")]
    UnsupportedConfiguration(String),
}

impl BfvProfile {
    /// Suite for newly authored synchronized work. Never use a selection alias when
    /// decoding a stored profile, a proof export, or an exact configuration ID.
    pub fn for_new_request(self) -> Result<Self, BfvProfileError> {
        match self {
            Self::SyncDecInsecure64 => Ok(Self::SyncDecX3Insecure64),
            Self::SyncDecSecure8192 => Ok(Self::SyncDecX3Secure8192),
            profile => Ok(profile),
        }
    }

    /// Definition order is also the deterministic metadata export order.
    pub const ALL: [Self; 8] = [
        Self::SsInsecure64,
        Self::SsSecure8192,
        Self::SyncDecInsecure64,
        Self::SyncDecSecure8192,
        Self::SyncDecX3Secure8192,
        Self::SyncDecX3Insecure64,
        Self::SsInsecureLbfv,
        Self::SsSecure16384,
    ];

    pub fn is_sync_x3(self) -> bool {
        matches!(self, Self::SyncDecX3Insecure64 | Self::SyncDecX3Secure8192)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::SsInsecure64 => "ss-insecure-64",
            Self::SsSecure8192 => "ss-secure-8192",
            Self::SyncDecInsecure64 => "sync-insecure-64",
            Self::SyncDecSecure8192 => "sync-secure-8192",
            Self::SyncDecX3Secure8192 => "sync-x3-secure-8192",
            Self::SyncDecX3Insecure64 => "sync-x3-insecure-64",
            Self::SsInsecureLbfv => "ss-insecure-lbfv",
            Self::SsSecure16384 => "ss-secure-16384",
        }
    }

    pub fn protocol(self) -> BfvDecryptionProtocol {
        match self {
            Self::SsInsecure64
            | Self::SsSecure8192
            | Self::SsInsecureLbfv
            | Self::SsSecure16384 => BfvDecryptionProtocol::SecretShared,
            Self::SyncDecInsecure64
            | Self::SyncDecSecure8192
            | Self::SyncDecX3Secure8192
            | Self::SyncDecX3Insecure64 => BfvDecryptionProtocol::Synchronized,
        }
    }

    pub fn threshold_preset(self) -> BfvPreset {
        match self {
            Self::SsInsecure64 | Self::SyncDecInsecure64 | Self::SyncDecX3Insecure64 => {
                BfvPreset::InsecureThreshold64
            }
            Self::SsSecure8192 | Self::SyncDecSecure8192 | Self::SyncDecX3Secure8192 => {
                BfvPreset::SecureThreshold8192
            }
            Self::SsInsecureLbfv => BfvPreset::InsecureThresholdLbfv,
            Self::SsSecure16384 => BfvPreset::SecureThreshold16384,
        }
    }

    /// Registry slots continue to identify threshold bytes, not the protocol.
    pub fn param_set(self) -> u8 {
        self.threshold_preset()
            .on_chain_param_set()
            .expect("profiles select registered threshold presets")
    }

    pub fn dkg_name(self) -> &'static str {
        match self {
            Self::SsInsecure64 => BfvPreset::InsecureDkg64.name(),
            Self::SsSecure8192 => BfvPreset::SecureDkg8192.name(),
            Self::SyncDecInsecure64 | Self::SyncDecX3Insecure64 => {
                BfvPreset::InsecureSyncDkg64.name()
            }
            Self::SyncDecSecure8192 | Self::SyncDecX3Secure8192 => {
                BfvPreset::SecureSyncDkg8192.name()
            }
            Self::SsInsecureLbfv => BfvPreset::InsecureDkgLbfv.name(),
            Self::SsSecure16384 => BfvPreset::SecureDkg16384.name(),
        }
    }

    pub fn dkg_parameters(self) -> BfvParamSet {
        match self {
            Self::SsInsecure64 => BfvPreset::InsecureDkg64.into(),
            Self::SsSecure8192 => BfvPreset::SecureDkg8192.into(),
            Self::SyncDecInsecure64 | Self::SyncDecX3Insecure64 => {
                BfvPreset::InsecureSyncDkg64.into()
            }
            Self::SyncDecSecure8192 | Self::SyncDecX3Secure8192 => {
                BfvPreset::SecureSyncDkg8192.into()
            }
            Self::SsInsecureLbfv => BfvPreset::InsecureDkgLbfv.into(),
            Self::SsSecure16384 => BfvPreset::SecureDkg16384.into(),
        }
    }

    /// Transport parameters are selected by protocol, not by the shared threshold tuple.
    pub fn dkg_preset(self) -> Result<BfvPreset, BfvProfileError> {
        match self {
            Self::SsInsecure64
            | Self::SsSecure8192
            | Self::SsInsecureLbfv
            | Self::SsSecure16384 => self
                .threshold_preset()
                .dkg_counterpart()
                .ok_or(BfvProfileError::UnsupportedDkgPreset(self.name())),
            Self::SyncDecInsecure64 | Self::SyncDecX3Insecure64 => Ok(BfvPreset::InsecureSyncDkg64),
            Self::SyncDecSecure8192 | Self::SyncDecX3Secure8192 => Ok(BfvPreset::SecureSyncDkg8192),
        }
    }

    pub fn build_pair(self) -> Result<(Arc<BfvParameters>, Arc<BfvParameters>), BfvProfileError> {
        if self.protocol() == BfvDecryptionProtocol::SecretShared {
            return Ok(self.threshold_preset().build_pair()?);
        }
        let threshold = BfvParamSet::from(self.threshold_preset()).build_arc();
        let dkg = self.dkg_parameters();
        let dkg = try_build_bfv_params_arc(
            dkg.degree,
            dkg.plaintext_modulus,
            dkg.moduli,
            dkg.error1_variance,
        )?;
        Ok((threshold, dkg))
    }

    /// Entropy carried in limb zero of synchronized SK-share plaintexts. Degree 64 is test-only.
    pub fn prf_key_bits(self) -> Option<usize> {
        match self {
            Self::SyncDecInsecure64 | Self::SyncDecX3Insecure64 => {
                Some(insecure_64::DEGREE.min(256))
            }
            Self::SyncDecSecure8192 | Self::SyncDecX3Secure8192 => Some(256),
            Self::SsInsecure64
            | Self::SsSecure8192
            | Self::SsInsecureLbfv
            | Self::SsSecure16384 => None,
        }
    }

    pub fn statement_version(self) -> &'static str {
        match self {
            Self::SyncDecX3Insecure64 | Self::SyncDecX3Secure8192 => {
                "interfold-bfv-v5-sync-prf-commitment-x3-v1"
            }
            _ => INTERFOLD_BFV_VERSION,
        }
    }

    pub fn supports_replacement(self, committee: CiphernodesCommitteeSize) -> bool {
        self.is_sync_x3()
            && matches!(
                committee,
                CiphernodesCommitteeSize::Small | CiphernodesCommitteeSize::Medium
            )
    }

    pub fn statement_for(self, committee: CiphernodesCommitteeSize) -> &'static str {
        if self.supports_replacement(committee) {
            "interfold-bfv-v5-sync-prf-commitment-x3-masked-v2"
        } else {
            self.statement_version()
        }
    }

    pub fn supports_committee(self, committee: CiphernodesCommitteeSize) -> bool {
        matches!(
            (self, committee),
            (
                Self::SsInsecure64
                    | Self::SsSecure8192
                    | Self::SyncDecX3Insecure64
                    | Self::SyncDecX3Secure8192,
                CiphernodesCommitteeSize::Minimum
                    | CiphernodesCommitteeSize::Micro
                    | CiphernodesCommitteeSize::Small
                    | CiphernodesCommitteeSize::Medium
            ) | (
                Self::SsInsecureLbfv | Self::SsSecure16384,
                CiphernodesCommitteeSize::Minimum
                    | CiphernodesCommitteeSize::Micro
                    | CiphernodesCommitteeSize::Small
            ) | (
                Self::SyncDecInsecure64 | Self::SyncDecSecure8192,
                CiphernodesCommitteeSize::Minimum
            )
        )
    }

    pub fn validate_committee(
        self,
        committee: CiphernodesCommitteeSize,
    ) -> Result<(), BfvProfileError> {
        if !self.supports_committee(committee) {
            return Err(BfvProfileError::UnsupportedCommittee {
                profile: self.name(),
                committee,
            });
        }
        Ok(())
    }

    /// Release-level gate only. Chain-specific policy can restrict admission further.
    ///
    /// Recovery rechecks this gate for every saved E3 that still has work, including a failed E3
    /// that keeps its context for accusation or slashing work, and the node refuses to start if
    /// one uses a disabled profile. The gate does not apply to the restored context of an E3 that
    /// ended before startup, which only completes. To retire a profile, stop admitting it on chain,
    /// wait until its E3s end, and only then disable it here. See "Retiring a BFV profile" in
    /// `docs/architecture/upgrades.md`.
    pub fn admission_enabled(self) -> bool {
        matches!(
            self,
            Self::SsInsecure64 | Self::SsSecure8192 | Self::SsInsecureLbfv | Self::SsSecure16384
        )
    }

    pub fn ensure_admission_enabled(self) -> Result<(), BfvProfileError> {
        if !self.admission_enabled() {
            return Err(BfvProfileError::AdmissionDisabled(self.name()));
        }
        Ok(())
    }

    /// Namespace selection does not establish that the artifacts are built or qualified.
    pub fn artifacts_namespace(self) -> &'static str {
        match self {
            Self::SsInsecure64 => "insecure-64",
            Self::SsSecure8192 => "secure-8192",
            Self::SsInsecureLbfv => "insecure-lbfv",
            Self::SsSecure16384 => "secure-16384",
            profile => profile.name(),
        }
    }

    /// Namespace selection does not establish that the artifacts are built or qualified.
    pub fn artifacts_dir_for_committee(
        self,
        committee: CiphernodesCommitteeSize,
    ) -> Result<String, BfvProfileError> {
        self.validate_committee(committee)?;
        let directory = self.artifacts_namespace();
        Ok(format!("{directory}/{committee}"))
    }

    #[cfg(feature = "abi-encoding")]
    pub fn crypto_config_id(
        self,
        committee: CiphernodesCommitteeSize,
    ) -> Result<alloy_primitives::B256, BfvProfileError> {
        self.validate_committee(committee)?;
        self.definition_crypto_config_id(committee)
    }

    /// Also identifies historical Micro and Small offline definitions. Only `crypto_config_id`
    /// participates in request lookup; the historical definition IDs cannot authorize x3.
    #[cfg(feature = "abi-encoding")]
    pub fn definition_crypto_config_id(
        self,
        committee: CiphernodesCommitteeSize,
    ) -> Result<alloy_primitives::B256, BfvProfileError> {
        if !(matches!(
            committee,
            CiphernodesCommitteeSize::Micro | CiphernodesCommitteeSize::Small
        ) && self.protocol() == BfvDecryptionProtocol::Synchronized)
        {
            self.validate_committee(committee)?;
        }
        let (threshold, dkg) = self.build_pair()?;
        Ok(crate::bfv_profile_crypto_config_id(
            self.protocol(),
            &crate::encode_bfv_params(&threshold),
            &crate::encode_bfv_params(&dkg),
            committee,
            self.statement_for(committee),
        ))
    }

    /// Resolve the exact request identity, never the shared threshold bytes alone.
    /// Callers decide admission separately so a disabled profile cannot become SS work.
    #[cfg(feature = "abi-encoding")]
    pub fn from_crypto_config_id(
        param_set: u8,
        committee: CiphernodesCommitteeSize,
        crypto_config_id: alloy_primitives::B256,
    ) -> Result<Self, BfvProfileError> {
        Self::for_committee_config_id(committee, crypto_config_id)
            .filter(|profile| profile.param_set() == param_set)
            .ok_or_else(|| BfvProfileError::UnsupportedConfiguration(crypto_config_id.to_string()))
    }

    /// Resolve a frozen signing context that can precede the request and committee observations.
    #[cfg(feature = "abi-encoding")]
    pub fn configuration_pair(
        crypto_config_id: alloy_primitives::B256,
    ) -> Option<(Self, CiphernodesCommitteeSize)> {
        SUPPORTED_CRYPTO_CONFIG_IDS
            .iter()
            .find(|(_, _, id)| *id == crypto_config_id)
            .map(|&(profile, committee, _)| (profile, committee))
    }

    #[cfg(feature = "abi-encoding")]
    pub fn for_committee_config_id(
        committee: CiphernodesCommitteeSize,
        crypto_config_id: alloy_primitives::B256,
    ) -> Option<Self> {
        Self::configuration_pair(crypto_config_id)
            .filter(|&(_, size)| size == committee)
            .map(|(profile, _)| profile)
    }
}

/// The request identity of every supported profile/committee pair, in [`BfvProfile::ALL`] order.
/// Each identity hashes the encoded parameter pair, and building the pair is too slow to repeat for
/// every request event, so the table is built once.
#[cfg(feature = "abi-encoding")]
static SUPPORTED_CRYPTO_CONFIG_IDS: std::sync::LazyLock<
    Vec<(BfvProfile, CiphernodesCommitteeSize, alloy_primitives::B256)>,
> = std::sync::LazyLock::new(|| {
    BfvProfile::ALL
        .into_iter()
        .flat_map(|profile| {
            CiphernodesCommitteeSize::ALL
                .into_iter()
                .filter(move |committee| profile.supports_committee(*committee))
                .map(move |committee| {
                    let id = profile
                        .crypto_config_id(committee)
                        .expect("built-in BFV profile parameters are valid");
                    (profile, committee, id)
                })
        })
        .collect()
});

impl FromStr for BfvProfile {
    type Err = BfvProfileError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let name = value.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|profile| profile.name() == name)
            .ok_or_else(|| BfvProfileError::UnknownProfile(value.into()))
    }
}

impl fmt::Display for BfvProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decryption-correctness bound holds only for committees no larger than the party count
    /// that the threshold parameter search assumed.
    #[test]
    fn supported_committees_fit_the_parameter_search_party_count() {
        for profile in BfvProfile::ALL {
            let preset = profile.threshold_preset();
            let search_n = preset.search_defaults().unwrap().n;
            for committee in CiphernodesCommitteeSize::ALL {
                if profile.supports_committee(committee) {
                    assert!(
                        committee.values().n as u128 <= search_n,
                        "{profile}/{committee} has n = {}, above the {preset:?} search n = {search_n}",
                        committee.values().n
                    );
                }
            }
        }
    }

    /// Stores and events encode a profile with bincode, which writes the variant index. The x3
    /// profiles keep indexes 4 and 5 and l-BFV profiles follow them, so a record written before
    /// l-BFV still decodes as the same x3 profile.
    #[test]
    fn x3_profiles_keep_their_encoded_variant_index() {
        let encoded = |profile: BfvProfile| bincode::serialize(&profile).unwrap();
        assert_eq!(encoded(BfvProfile::SyncDecX3Secure8192), [4, 0, 0, 0]);
        assert_eq!(encoded(BfvProfile::SyncDecX3Insecure64), [5, 0, 0, 0]);
        assert_eq!(encoded(BfvProfile::SsInsecureLbfv), [6, 0, 0, 0]);
        assert_eq!(encoded(BfvProfile::SsSecure16384), [7, 0, 0, 0]);

        assert_eq!(
            bincode::deserialize::<BfvProfile>(&[4, 0, 0, 0]).unwrap(),
            BfvProfile::SyncDecX3Secure8192
        );
        assert_eq!(
            bincode::deserialize::<BfvProfile>(&[5, 0, 0, 0]).unwrap(),
            BfvProfile::SyncDecX3Insecure64
        );
        assert!(bincode::deserialize::<BfvProfile>(&[8, 0, 0, 0]).is_err());
    }
}
