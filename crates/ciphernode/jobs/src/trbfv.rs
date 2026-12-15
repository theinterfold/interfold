// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! What the threshold-BFV library needs, derived from a request's crypto parameters as the current
//! node derives it: the request's threshold preset, and its DKG counterpart for share encryption.

use crate::JobError;
use alloy_primitives::Address;
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::{
    create_deterministic_crp_from_default_seed, encode_bfv_params, BfvDecryptionProtocol,
    BfvParamSet, BfvPreset, BfvProfile, LambdaConfig,
};
use e3_protocol::node::{CryptoConfigs, CryptoParams, Protocol};
use e3_trbfv::TrBFVConfig;
use e3_utils::utility_types::ArcBytes;
use fhe::{
    bfv::BfvParameters,
    mbfv::{CommonRandomPoly, PublicKeyShare},
};
use fhe_traits::Serialize as _;
use std::sync::Arc;

/// The crypto configurations this release takes part in: those of every profile it admits.
pub fn crypto_configs() -> CryptoConfigs {
    configs_of(
        BfvProfile::ALL
            .into_iter()
            .filter(|profile| profile.admission_enabled()),
    )
}

/// The crypto configurations of `profiles`, admitted or not: for simulations and tests of profiles
/// a release does not run.
#[cfg(any(test, feature = "testing"))]
pub fn crypto_configs_of(profiles: impl IntoIterator<Item = BfvProfile>) -> CryptoConfigs {
    configs_of(profiles.into_iter())
}

/// Each profile's ID for each committee size it supports, with its parameter set and protocol, as
/// the Interfold contract records them for a request.
fn configs_of(profiles: impl Iterator<Item = BfvProfile>) -> CryptoConfigs {
    CryptoConfigs::new(profiles.flat_map(|profile| {
        CiphernodesCommitteeSize::ALL
            .into_iter()
            .filter_map(move |size| Some((size, profile.crypto_config_id(size).ok()?)))
            .map(move |(size, config)| (profile.param_set(), size, config, protocol(profile)))
    }))
}

fn protocol(profile: BfvProfile) -> Protocol {
    match profile.protocol() {
        BfvDecryptionProtocol::SecretShared => Protocol::SecretShared,
        BfvDecryptionProtocol::Synchronized => Protocol::Synchronized,
    }
}

/// The BFV profile that the request's crypto configuration names. The job runner admits a job's
/// configuration before it runs, so this only finds the profile.
pub(crate) fn profile(params: &CryptoParams) -> Result<BfvProfile, JobError> {
    let profile =
        BfvProfile::from_crypto_config_id(params.param_set, params.committee_size, params.config)?;
    if protocol(profile) != params.protocol {
        return Err(JobError::NotAdmitted);
    }
    Ok(profile)
}

pub(crate) fn threshold_preset(params: &CryptoParams) -> Result<BfvPreset, JobError> {
    Ok(profile(params)?.threshold_preset())
}

pub(crate) fn threshold_params(params: &CryptoParams) -> Result<Arc<BfvParameters>, JobError> {
    Ok(BfvParamSet::from(profile(params)?.threshold_preset()).build_arc())
}

pub(crate) fn dkg_params(params: &CryptoParams) -> Result<Arc<BfvParameters>, JobError> {
    Ok(profile(params)?.dkg_parameters().build_arc())
}

/// C0's configuration: the request's DKG parameters, which prove a key and check what it commits to.
pub(crate) fn c0_config(params: &CryptoParams) -> Result<e3_zk_config::dkg::pk::Configs, JobError> {
    e3_zk_config::dkg::pk::Configs::new(&dkg_params(params)?).map_err(JobError::crypto)
}

pub(crate) fn config(params: &CryptoParams) -> Result<TrBFVConfig, JobError> {
    let committee = params.committee_size.values();
    let threshold = threshold_params(params)?;
    let encoded = encode_bfv_params(&threshold);
    Ok(TrBFVConfig::new(
        ArcBytes::from_bytes(&encoded),
        committee.n as u64,
        committee.threshold as u64,
    ))
}

/// Every party derives the same common random polynomial from a fixed seed, not the E3's.
pub(crate) fn crp_poly(params: &CryptoParams) -> Result<CommonRandomPoly, JobError> {
    Ok(create_deterministic_crp_from_default_seed(
        &threshold_params(params)?,
    ))
}

/// Whether `pk_share` is a public-key share under the request's threshold parameters, in the one
/// encoding it has. The decoder also takes other encodings of the same share, and a share's bytes
/// name its dealer's contribution, so two encodings would be two contributions under one C1.
pub(crate) fn canonical_pk_share(params: &CryptoParams, pk_share: &[u8]) -> Result<bool, JobError> {
    Ok(
        PublicKeyShare::deserialize(pk_share, &threshold_params(params)?, crp_poly(params)?)
            .is_ok_and(|share| share.to_bytes() == pk_share),
    )
}

pub(crate) fn crp(params: &CryptoParams) -> Result<ArcBytes, JobError> {
    Ok(ArcBytes::from_bytes(&crp_poly(params)?.to_bytes()))
}

pub(crate) fn lambda(params: &CryptoParams) -> Result<LambdaConfig, JobError> {
    Ok(threshold_preset(params)?.lambda_config())
}

pub(crate) fn ciphertexts(params: &CryptoParams) -> Result<usize, JobError> {
    let defaults = threshold_preset(params)?
        .search_defaults()
        .ok_or(JobError::UnsupportedParams(params.param_set))?;
    usize::try_from(defaults.z).map_err(JobError::crypto)
}

/// A member's party ID: its index in the committee, which is ascending by address.
pub(crate) fn party(committee: &[Address], member: Address) -> Result<usize, JobError> {
    committee
        .iter()
        .position(|candidate| *candidate == member)
        .ok_or(JobError::crypto("the member is not in the committee"))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use alloy_primitives::B256;
    use fhe::bfv::SecretKey;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    /// A Minimum committee's request under `profile`.
    pub(crate) fn params(profile: BfvProfile) -> CryptoParams {
        let size = CiphernodesCommitteeSize::Minimum;
        CryptoParams {
            param_set: profile.param_set(),
            committee_size: size,
            seed: B256::ZERO,
            config: profile.crypto_config_id(size).unwrap(),
            protocol: protocol(profile),
        }
    }

    /// A dealer's public-key share under `params`, from a secret drawn from `seed`.
    pub(crate) fn pk_share(params: &CryptoParams, seed: u8) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let secret = SecretKey::random(&threshold_params(params).unwrap(), &mut rng);
        PublicKeyShare::new(&secret, crp_poly(params).unwrap(), &mut rng)
            .unwrap()
            .to_bytes()
    }

    /// The same share in a second encoding: the decoder skips an unknown field.
    pub(crate) fn reencoded(pk_share: &[u8]) -> Vec<u8> {
        [pk_share, &[0x78, 0x00]].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};

    #[test]
    fn a_share_is_canonical_in_its_one_encoding_only() {
        let params = params(BfvProfile::SsInsecure64);
        let share = pk_share(&params, 1);
        let other = reencoded(&share);
        let (threshold, crp) = (
            threshold_params(&params).unwrap(),
            crp_poly(&params).unwrap(),
        );

        let decoded = PublicKeyShare::deserialize(&other, &threshold, crp).unwrap();
        assert_eq!(decoded.to_bytes(), share, "both encodings are one share");
        assert!(canonical_pk_share(&params, &share).unwrap());
        assert!(!canonical_pk_share(&params, &other).unwrap());
    }
}
