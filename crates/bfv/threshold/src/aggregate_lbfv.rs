// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Derive operational l-BFV keys from accepted share bytes.

use anyhow::{anyhow, ensure, Result};
use e3_fhe_params::{build_pair_for_preset, lbfv_crs_seed, lbfv_urs_seed, BfvPreset};
use e3_utils::ArcBytes;
use fhe::aggregate::AggregateIter;
use fhe::bfv::BfvParameters;
use fhe::trlbfv::{aggregate_relinearization_key, LBFVPublicKey, PublicKeyShare, RelinKeyShare};
use fhe_traits::{DeserializeParametrized, Serialize as FheSerialize};
use std::sync::{Arc, OnceLock};

/// Operational key material from one accepted contribution set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbfvOperationalKeys {
    /// Canonical fhe.rs serialization of the complete l-component public key.
    pub public_key: ArcBytes,
    /// Canonical fhe.rs serialization of the matching relinearization key.
    pub relinearization_key: ArcBytes,
}

/// Validate one public-key contribution against any supported l-BFV preset.
///
/// This is the check for network ingress, which does not know the E3's preset. Every consumer that
/// knows it calls [`validate_lbfv_public_key_share_bytes_for_preset`].
pub fn validate_lbfv_public_key_share_bytes(bytes: &[u8]) -> Result<()> {
    validate_share_bytes(bytes, true, None)
}

/// Validate one relinearization-key contribution against any supported l-BFV preset.
///
/// See [`validate_lbfv_public_key_share_bytes`] for the ingress use.
pub fn validate_lbfv_relinearization_key_share_bytes(bytes: &[u8]) -> Result<()> {
    validate_share_bytes(bytes, false, None)
}

/// Validate one public-key contribution against the parameters of one l-BFV preset.
pub fn validate_lbfv_public_key_share_bytes_for_preset(
    bytes: &[u8],
    preset: BfvPreset,
) -> Result<()> {
    validate_share_bytes(bytes, true, Some(preset))
}

/// Validate one relinearization-key contribution against the parameters of one l-BFV preset.
pub fn validate_lbfv_relinearization_key_share_bytes_for_preset(
    bytes: &[u8],
    preset: BfvPreset,
) -> Result<()> {
    validate_share_bytes(bytes, false, Some(preset))
}

/// Threshold parameters of both l-BFV presets, built once because network ingress validates every
/// document.
fn lbfv_share_params() -> Result<&'static [(BfvPreset, Arc<BfvParameters>); 2]> {
    static PARAMS: OnceLock<std::result::Result<[(BfvPreset, Arc<BfvParameters>); 2], String>> =
        OnceLock::new();
    PARAMS
        .get_or_init(|| {
            let build = |preset| {
                build_pair_for_preset(preset)
                    .map(|(params, _)| (preset, params))
                    .map_err(|error| error.to_string())
            };
            Ok([
                build(BfvPreset::InsecureThresholdLbfv)?,
                build(BfvPreset::SecureThreshold16384)?,
            ])
        })
        .as_ref()
        .map_err(|error| anyhow!("{error}"))
}

/// Parse the share under every l-BFV preset, or only under `preset` when one is given.
fn validate_share_bytes(bytes: &[u8], public_key: bool, preset: Option<BfvPreset>) -> Result<()> {
    let candidates = lbfv_share_params()?
        .iter()
        .filter(|(candidate, _)| preset.is_none_or(|preset| preset == *candidate))
        .collect::<Vec<_>>();
    if let (Some(preset), true) = (preset, candidates.is_empty()) {
        anyhow::bail!("preset {} does not support l-BFV", preset.name());
    }
    let mut errors = Vec::new();
    for (_, params) in candidates {
        let result = if public_key {
            PublicKeyShare::from_bytes(bytes, params).map(|_| ())
        } else {
            RelinKeyShare::from_bytes(bytes, params).map(|_| ())
        };
        match result {
            Ok(()) => return Ok(()),
            Err(error) => errors.push(error.to_string()),
        }
    }
    let kind = if public_key {
        "public-key"
    } else {
        "relinearization-key"
    };
    let scope = preset.map_or_else(
        || "a supported".to_string(),
        |preset| format!("the {} preset", preset.name()),
    );
    Err(anyhow!(
        "l-BFV {kind} contribution does not use {scope} fhe.rs wire format: {}",
        errors.join("; ")
    ))
}

/// Aggregate accepted public-key and RLK contributions in one canonical order.
///
/// The caller must perform signer, party-set, session, and commitment validation before calling
/// this adapter. Both serializations derive from the same ordered contribution set.
pub fn aggregate_lbfv_keys(
    preset: BfvPreset,
    public_key_share_bytes: &[ArcBytes],
    rlk_share_bytes: &[ArcBytes],
) -> Result<LbfvOperationalKeys> {
    ensure!(
        lbfv_crs_seed(preset).is_some() && lbfv_urs_seed(preset).is_some(),
        "operational l-BFV RLK requires a preset with l-BFV constants"
    );
    ensure!(
        !public_key_share_bytes.is_empty() && public_key_share_bytes.len() == rlk_share_bytes.len(),
        "public-key and RLK share counts must be equal and nonzero"
    );

    let (params, _) = build_pair_for_preset(preset)?;
    let public_key_shares = public_key_share_bytes
        .iter()
        .map(|bytes| PublicKeyShare::from_bytes(bytes, &params))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let rlk_shares = rlk_share_bytes
        .iter()
        .map(|bytes| RelinKeyShare::from_bytes(bytes, &params))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let public_key: LBFVPublicKey = public_key_shares.into_iter().aggregate()?;
    let operational = aggregate_relinearization_key(&rlk_shares, &public_key)?;
    Ok(LbfvOperationalKeys {
        public_key: ArcBytes::from_bytes(&public_key.to_bytes()),
        relinearization_key: ArcBytes::from_bytes(&operational.to_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fhe::bfv::{CommonRandomPolyVec, SecretKey};

    const PRESETS: [BfvPreset; 2] = [
        BfvPreset::InsecureThresholdLbfv,
        BfvPreset::SecureThreshold16384,
    ];

    /// Real contribution bytes of one preset: `(public-key share, RLK share)`.
    fn shares(preset: BfvPreset) -> (Vec<u8>, Vec<u8>) {
        let (params, _) = build_pair_for_preset(preset).unwrap();
        let crs = CommonRandomPolyVec::from_seed(&params, lbfv_crs_seed(preset).unwrap()).unwrap();
        let urs = CommonRandomPolyVec::from_seed(&params, lbfv_urs_seed(preset).unwrap()).unwrap();
        let mut rng = rand::rng();
        let secret_key = SecretKey::random(&params, &mut rng);
        let public_key = PublicKeyShare::contribute_with_crp(&secret_key, &crs, &mut rng).unwrap();
        let (rlk, _) =
            RelinKeyShare::contribute_with_crp_and_witness(&secret_key, &urs, &crs, 0, 0, &mut rng)
                .unwrap();
        (public_key.to_bytes(), rlk.to_bytes())
    }

    #[test]
    fn a_share_is_valid_only_under_the_preset_that_produced_it() {
        for preset in PRESETS {
            let other = PRESETS.into_iter().find(|other| *other != preset).unwrap();
            let (public_key, rlk) = shares(preset);

            validate_lbfv_public_key_share_bytes(&public_key).unwrap();
            validate_lbfv_relinearization_key_share_bytes(&rlk).unwrap();
            validate_lbfv_public_key_share_bytes_for_preset(&public_key, preset).unwrap();
            validate_lbfv_relinearization_key_share_bytes_for_preset(&rlk, preset).unwrap();

            // Ingress accepts either preset's bytes, but an E3 bound to `other` does not.
            let error = validate_lbfv_public_key_share_bytes_for_preset(&public_key, other)
                .unwrap_err()
                .to_string();
            assert!(error.contains(other.name()), "{error}");
            let error = validate_lbfv_relinearization_key_share_bytes_for_preset(&rlk, other)
                .unwrap_err()
                .to_string();
            assert!(error.contains(other.name()), "{error}");
        }
    }

    #[test]
    fn a_preset_without_l_bfv_constants_has_no_share_codec() {
        let error = validate_lbfv_public_key_share_bytes_for_preset(
            &[1, 2, 3],
            BfvPreset::InsecureThreshold64,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("does not support l-BFV"), "{error}");
    }
}
