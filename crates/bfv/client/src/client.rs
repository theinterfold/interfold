// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use anyhow::{anyhow, ensure, Result};
use e3_fhe_params::{try_build_bfv_params_arc, BfvParamSet, BfvPreset};
use e3_zk_witness::threshold::user_data_encryption::{
    encrypt_and_prepare, public_key_on_protocol_crs, UserDataEncryptionCircuitData,
};
use e3_zk_witness::threshold::user_data_encryption_chunked::Inputs as ChunkedUserDataEncryptionInputs;
use fhe::bfv::{BfvParameters, Ciphertext, Encoding, Plaintext, PublicKey, SecretKey};
use fhe::Error as FheError;
use fhe_traits::{DeserializeParametrized, FheEncoder, FheEncrypter, Serialize};
use rand::rng;
use std::sync::Arc;

/// The preset of a committee key with these parameters. An l-BFV committee publishes its key as an
/// envelope, which names the l-BFV path; the parameters alone resolve to the trBFV label.
fn key_preset(
    public_key: &[u8],
    degree: usize,
    plaintext_modulus: u64,
    moduli: &[u64],
) -> Option<BfvPreset> {
    let preset = BfvPreset::from_threshold_parameters(degree, plaintext_modulus, moduli)?;
    if crate::is_lbfv_key_envelope(public_key) {
        preset.lbfv_label()
    } else {
        Some(preset)
    }
}

fn decode_public_key(
    public_key: &[u8],
    params: &Arc<BfvParameters>,
    preset: Option<BfvPreset>,
) -> Result<PublicKey> {
    let public_key = if crate::is_lbfv_key_envelope(public_key) {
        let preset = preset
            .ok_or_else(|| anyhow!("Unsupported BFV parameters for an l-BFV key envelope"))?;
        crate::lbfv_key_envelope_encryption_key(public_key, preset)?
    } else {
        public_key.to_vec()
    };
    PublicKey::from_bytes(&public_key, params)
        .map_err(|error| anyhow!("Error deserializing public key: {error}"))
}

fn build_client_params(
    degree: usize,
    plaintext_modulus: u64,
    moduli: &[u64],
    error1_variance: Option<&str>,
) -> Result<std::sync::Arc<fhe::bfv::BfvParameters>> {
    try_build_bfv_params_arc(degree, plaintext_modulus, moduli, error1_variance)
        .map_err(|error| anyhow!("Invalid BFV parameters: {error}"))
}

/// Encrypt some data using BFV homomorphic encryption
///
/// This function does not authenticate `public_key`. Before you encrypt, validate the key
/// against the on-chain commitment with `validate_pk_commitment`.
///
/// # Arguments
/// * `data` - The value to encrypt (Generic type T)
/// * `public_key` - Serialized BFV public key bytes or l-BFV key envelope
/// # `degree` - Polynomial degree for BFV parameters
/// # `plaintext_modulus` - Plaintext modulus for BFV parameters
/// * `moduli` - Vector of moduli for BFV parameters
///
/// # Returns
/// * `Result<Vec<u8>>` - Serialized BFV ciphertext bytes
///
/// # Errors
/// Returns error string if:
/// - Public key deserialization fails
/// - Plaintext encoding fails
/// - Encryption fails
/// - Input validation vector computation fails
pub fn bfv_encrypt<T>(
    data: T,
    public_key: Vec<u8>,
    degree: usize,
    plaintext_modulus: u64,
    moduli: &[u64],
) -> Result<Vec<u8>>
where
    Plaintext: for<'a> FheEncoder<&'a T, Error = FheError>,
{
    let params = build_client_params(degree, plaintext_modulus, moduli, None)?;

    let preset = key_preset(&public_key, degree, plaintext_modulus, moduli);
    let pk = decode_public_key(&public_key, &params, preset)?;

    let pt = Plaintext::try_encode(&data, Encoding::poly(), &params)
        .map_err(|e: FheError| anyhow!("Error encoding plaintext: {e}"))?;

    let ct = pk
        .try_encrypt(&pt, &mut rng())
        .map_err(|e| anyhow!("Error encrypting data: {e}"))?;

    let encrypted_data = ct.to_bytes();
    Ok(encrypted_data)
}

#[derive(Debug, Clone)]
pub struct VerifiableEncryptionResult {
    pub encrypted_data: Vec<u8>,
    pub circuit_inputs: String,
}

/// Verifiably encrypt some data using BFV homomorphic encryption and generate circuit inputs
/// to pass into Greco to prove the validity of the ciphertext
///
/// This function does not authenticate `public_key`. Before you encrypt, validate the key
/// against the on-chain commitment with `validate_pk_commitment`. The key format selects the
/// witness: a plain key gets the trBFV witness, an l-BFV key envelope gets the chunked witness.
///
/// # Arguments
/// * `data` - The value to encrypt (Generic type T)
/// * `public_key` - Serialized BFV public key bytes or l-BFV key envelope
/// # `degree` - Polynomial degree for BFV parameters
/// # `plaintext_modulus` - Plaintext modulus for BFV parameters
/// * `moduli` - Vector of moduli for BFV parameters
///
/// # Returns
/// * `Result<VerifiableEncryptionResult, String>` - Contains encrypted u64 and circuit inputs for ZKP
///
/// # Errors
/// Returns error string if:
/// - Public key deserialization fails
/// - Plaintext encoding fails
/// - Encryption fails
/// - Input validation vector computation fails
pub fn bfv_verifiable_encrypt<T>(
    data: T,
    public_key: Vec<u8>,
    degree: usize,
    plaintext_modulus: u64,
    moduli: Vec<u64>,
) -> Result<VerifiableEncryptionResult>
where
    Plaintext: for<'a> FheEncoder<&'a T, Error = FheError>,
{
    let preset = key_preset(&public_key, degree, plaintext_modulus, &moduli).ok_or_else(|| {
        anyhow!(
            "Unsupported BFV threshold parameters for verifiable encryption: degree={degree}, \
                 plaintext_modulus={plaintext_modulus}, moduli_count={}",
            moduli.len()
        )
    })?;
    let preset_parameters = BfvParamSet::from(preset);
    let params = build_client_params(
        degree,
        plaintext_modulus,
        &moduli,
        preset_parameters.error1_variance,
    )?;

    // The key format selects the witness. `key_preset` gives a plain key its trBFV label, so a
    // plain key on the l-BFV path belongs to a preset without trBFV circuits (secure-16384).
    let lbfv_key = crate::is_lbfv_key_envelope(&public_key);
    ensure!(
        lbfv_key || !e3_fhe_params::is_lbfv_path(preset),
        "A {preset:?} committee key must be an l-BFV key envelope"
    );
    let pk = decode_public_key(&public_key, &params, Some(preset))?;

    let plaintext = Plaintext::try_encode(&data, Encoding::poly(), &params)
        .map_err(|e: FheError| anyhow!("Error encoding plaintext: {}", e))?;

    // The trBFV path proves user encryption with `user_data_encryption`'s ct0/ct1; the l-BFV path
    // with the chunked ct0/ct1 pipeline, which takes its own witness.
    let (encrypted_data, circuit_inputs) = if lbfv_key {
        let config = e3_zk_config::threshold::user_data_encryption_chunked::Configs::new(&params)?;
        let (ciphertext, intermediates) =
            pk.try_encrypt_with_intermediates(&plaintext, &mut rng())?;
        let inputs = ChunkedUserDataEncryptionInputs::compute(
            &config,
            &UserDataEncryptionCircuitData {
                public_key: pk,
                plaintext,
            },
            &ciphertext,
            &intermediates,
        )?;
        (ciphertext.to_bytes(), inputs.to_json().to_string())
    } else {
        let config = e3_zk_config::threshold::user_data_encryption::Configs::new(&params)?;
        let (ciphertext, inputs) = encrypt_and_prepare(
            &config,
            &UserDataEncryptionCircuitData {
                public_key: pk,
                plaintext,
            },
        )?;
        (ciphertext.to_bytes(), inputs.to_json().to_string())
    };

    Ok(VerifiableEncryptionResult {
        encrypted_data,
        circuit_inputs,
    })
}

/// Generates a new public/secret key pair and returns the public key.
///
/// # Arguments
/// * `degree` - Polynomial degree for BFV parameters
/// * `plaintext_modulus` - Plaintext modulus for BFV parameters
/// * `moduli` - Vector of moduli for BFV parameters
///
/// # Returns
/// Raw bytes of the public key
pub fn generate_public_key(
    degree: usize,
    plaintext_modulus: u64,
    moduli: Vec<u64>,
) -> Result<Vec<u8>> {
    let params = build_client_params(degree, plaintext_modulus, &moduli, None)?;

    // Generate keys.
    let mut rng = rng();
    let sk = SecretKey::random(&params, &mut rng);
    // On the protocol CRS, as committee keys are: user-data encryption proofs need that `a`.
    let pk = public_key_on_protocol_crs(&params, &sk, &mut rng)
        .map_err(|e| anyhow!("Failed to build public key: {e}"))?;

    Ok(pk.to_bytes())
}

pub fn compute_pk_commitment(
    public_key: Vec<u8>,
    degree: usize,
    plaintext_modulus: u64,
    moduli: Vec<u64>,
) -> Result<[u8; 32]> {
    use e3_zk_witness::threshold::user_data_encryption::compute_public_key_commitment;

    if crate::is_lbfv_key_envelope(&public_key) {
        let preset = key_preset(&public_key, degree, plaintext_modulus, &moduli)
            .ok_or_else(|| anyhow!("Unsupported BFV parameters for an l-BFV key envelope"))?;
        return Ok(crate::inspect_lbfv_key_envelope(&public_key, preset)?
            .0
            .envelope);
    }
    let params = build_client_params(degree, plaintext_modulus, &moduli, None)?;

    let public_key = PublicKey::from_bytes(&public_key, &params)
        .map_err(|e| anyhow!("Error deserializing public key: {}", e))?;

    let commitment = compute_public_key_commitment(&params, &public_key)
        .map_err(|e| anyhow!("Error computing public key commitment: {}", e))?;

    Ok(commitment)
}

/// Compute the commitment of the key that a user-data encryption proof encrypts under.
///
/// The proof outputs this value as its public-key commitment. For a plain BFV key it is
/// [`compute_pk_commitment`]. For an l-BFV key envelope it commits to the component-0 encryption
/// key, which is row 0 of the committee public key. [`compute_pk_commitment`] of an envelope is a
/// different value: it commits to every row of the key and to the relinearization key.
///
/// A verifier that checks the proof for one E3 must first authenticate the envelope with
/// [`validate_pk_commitment`], then compare this value with the proof's public-key commitment.
pub fn compute_encryption_key_commitment(
    public_key: Vec<u8>,
    degree: usize,
    plaintext_modulus: u64,
    moduli: Vec<u64>,
) -> Result<[u8; 32]> {
    if crate::is_lbfv_key_envelope(&public_key) {
        let preset = key_preset(&public_key, degree, plaintext_modulus, &moduli)
            .ok_or_else(|| anyhow!("Unsupported BFV parameters for an l-BFV key envelope"))?;
        let encryption_key = crate::lbfv_key_envelope_encryption_key(&public_key, preset)?;
        return compute_pk_commitment(encryption_key, degree, plaintext_modulus, moduli);
    }
    compute_pk_commitment(public_key, degree, plaintext_modulus, moduli)
}

/// Validate client-consumed BFV public-key bytes against the on-chain
/// commitment (C5-proven by the mandatory final DKG proof).
///
/// Validation is semantic rather than byte-for-byte: `fhe.rs` normalizes an
/// internal variable-time flag while decoding threshold-aggregated keys, so a
/// decode/re-encode cycle is not a stable serialization check. The decoded key
/// is safe to consume only when its circuit commitment matches the expected
/// on-chain commitment.
pub fn validate_pk_commitment(
    public_key: &[u8],
    expected_commitment: [u8; 32],
    degree: usize,
    plaintext_modulus: u64,
    moduli: Vec<u64>,
) -> Result<()> {
    use e3_zk_witness::threshold::user_data_encryption::compute_public_key_commitment;

    if crate::is_lbfv_key_envelope(public_key) {
        let preset = key_preset(public_key, degree, plaintext_modulus, &moduli)
            .ok_or_else(|| anyhow!("Unsupported BFV parameters for an l-BFV key envelope"))?;
        crate::validate_lbfv_key_envelope(public_key, expected_commitment, preset)?;
        return Ok(());
    }
    let params = build_client_params(degree, plaintext_modulus, &moduli, None)?;
    let decoded = PublicKey::from_bytes(public_key, &params)
        .map_err(|e| anyhow!("Error deserializing public key: {e}"))?;

    let actual_commitment = compute_public_key_commitment(&params, &decoded)
        .map_err(|e| anyhow!("Error computing public key commitment: {e}"))?;
    if actual_commitment != expected_commitment {
        return Err(anyhow!(
            "Public key commitment mismatch: event bytes are not the key proven by C5"
        ));
    }

    Ok(())
}

pub fn compute_ct_commitment(
    ct: Vec<u8>,
    degree: usize,
    plaintext_modulus: u64,
    moduli: Vec<u64>,
) -> Result<[u8; 32]> {
    let params = build_client_params(degree, plaintext_modulus, &moduli, None)?;

    compute_ct_commitment_with_params(&ct, &params)
}

/// Computes a ciphertext commitment with BFV parameters that the caller already built.
///
/// Use this function when one operation checks multiple ciphertexts with the same parameters. It
/// avoids rebuilding the large BFV parameter tables for every ciphertext.
pub fn compute_ct_commitment_with_params(
    ct: &[u8],
    params: &Arc<BfvParameters>,
) -> Result<[u8; 32]> {
    use e3_zk_witness::threshold::user_data_encryption::compute_ciphertext_commitment;

    #[cfg(crisp_fhe_optimized)]
    if let Some(components) = Ciphertext::power_basis_from_bytes_if_canonical(ct, params)? {
        use e3_fhe_params::utils::compute_modulus_bit;
        use e3_zk_witness::commitments;
        if let Some(commitment) = commitments::compute_ciphertext_commitment_from_power_basis(
            &components[0],
            &components[1],
            params.moduli(),
            compute_modulus_bit(params),
        ) {
            let bytes = commitment.to_bytes_be().1;
            anyhow::ensure!(
                bytes.len() <= 32,
                "The ciphertext commitment exceeds 32 bytes"
            );
            let mut result = [0; 32];
            result[32 - bytes.len()..].copy_from_slice(&bytes);
            return Ok(result);
        }
    }

    let ct = Ciphertext::from_bytes(ct, params)
        .map_err(|e| anyhow!("Error deserializing ciphertext: {}", e))?;

    let commitment = compute_ciphertext_commitment(params, &ct)
        .map_err(|e| anyhow!("Error computing ciphertext commitment: {}", e))?;

    Ok(commitment)
}

/// Check the confirmed full commitment and return the c0 opening required on each C6 row.
pub fn validate_synchronized_ciphertext(
    bytes: &[u8],
    params: &Arc<BfvParameters>,
    expected: [u8; 32],
) -> Result<[u8; 32]> {
    let ct = Ciphertext::from_bytes(bytes, params)?;
    anyhow::ensure!(
        ct.level == 0 && ct.len() == 2,
        "synchronized ciphertext requires two level-zero components"
    );
    anyhow::ensure!(
        e3_zk_witness::threshold::user_data_encryption::compute_ciphertext_commitment(params, &ct)?
            == expected,
        "wrong published synchronized ciphertext commitment"
    );
    let c0 = e3_zk_witness::encoding::fhe_poly_to_crt_centered(&ct[0], params.moduli())?;
    let digest = e3_zk_witness::commitments::ciphertext_component_commitment(
        &c0,
        e3_fhe_params::utils::compute_modulus_bit(params),
    )
    .to_bytes_be()
    .1;
    let mut field = [0; 32];
    anyhow::ensure!(digest.len() <= field.len(), "invalid c0 commitment width");
    field[32 - digest.len()..].copy_from_slice(&digest);
    Ok(field)
}

#[cfg(test)]
mod tests {
    use e3_fhe_params::DEFAULT_BFV_PRESET;
    use e3_fhe_params::{build_bfv_params_from_set_arc, BfvParamSet};
    use fhe_traits::FheDecoder;
    use serde_json::Value;

    use super::*;

    #[test]
    fn synchronized_contribution_rejects_another_level_or_commitment() -> Result<()> {
        let params = e3_fhe_params::build_pair_for_preset(BfvPreset::InsecureThreshold64)?.0;
        let sk = SecretKey::random(&params, &mut rng());
        let pk = public_key_on_protocol_crs(&params, &sk, &mut rng())?;
        let pt = Plaintext::try_encode(&vec![7u64], Encoding::poly(), &params)?;
        let mut ct = pk.try_encrypt(&pt, &mut rng())?;
        let expected = compute_ct_commitment_with_params(&ct.to_bytes(), &params)?;
        validate_synchronized_ciphertext(&ct.to_bytes(), &params, expected)?;
        assert!(validate_synchronized_ciphertext(&ct.to_bytes(), &params, [0; 32]).is_err());
        ct.switch_to_level(1)?;
        assert!(
            validate_synchronized_ciphertext(&ct.to_bytes(), &params, expected)
                .unwrap_err()
                .to_string()
                .contains("level-zero")
        );
        Ok(())
    }

    #[test]
    fn verifiable_encryption_rejects_noncanonical_parameter_tuple_before_key_decode() {
        let parameters: BfvParamSet = DEFAULT_BFV_PRESET.into();
        let mut moduli = parameters.moduli.to_vec();
        moduli[0] ^= 1;

        let error = bfv_verifiable_encrypt(
            [1_u64],
            Vec::new(),
            parameters.degree,
            parameters.plaintext_modulus,
            moduli,
        )
        .unwrap_err();

        assert!(error
            .to_string()
            .contains("Unsupported BFV threshold parameters"));
    }

    /// For parameters that exist as both a trBFV and an l-BFV preset, the key's format picks the
    /// witness: a plain key gets the trBFV witness, an l-BFV key envelope gets the chunked witness.
    #[test]
    fn verifiable_encryption_witness_follows_the_key_format() -> Result<()> {
        let parameters = BfvParamSet::from(BfvPreset::InsecureThreshold);
        let encrypt = |public_key: Vec<u8>| -> Result<Value> {
            let result = bfv_verifiable_encrypt(
                [1_u64],
                public_key,
                parameters.degree,
                parameters.plaintext_modulus,
                parameters.moduli.to_vec(),
            )?;
            Ok(serde_json::from_str(&result.circuit_inputs)?)
        };

        let plain_key = generate_public_key(
            parameters.degree,
            parameters.plaintext_modulus,
            parameters.moduli.to_vec(),
        )?;
        let trbfv = encrypt(plain_key)?;
        assert!(trbfv.get("r").is_some() && trbfv.get("r1is").is_none());

        let lbfv = encrypt(crate::lbfv_key_envelope::tests::envelope()?)?;
        assert!(lbfv.get("r1is").is_some() && lbfv.get("r").is_none());
        Ok(())
    }

    /// The l-BFV wrapper proof outputs `commit([ct0_commitment, ct1_commitment])` as public input 3,
    /// over the component commitments of the chunked witness. A verifier compares it with
    /// `compute_ct_commitment` of the ciphertext, so both must commit to the same components at the
    /// same bit width.
    #[test]
    fn lbfv_ciphertext_commitment_matches_the_chunked_witness() -> Result<()> {
        use e3_zk_witness::commitments::{
            ciphertext_component_commitment, compute_ciphertext_commitment,
        };
        use e3_zk_witness::threshold::user_data_encryption::bfv_ciphertext_to_greco;

        let parameters = BfvParamSet::from(BfvPreset::InsecureThreshold);
        let result = bfv_verifiable_encrypt(
            [1_u64, 2],
            crate::lbfv_key_envelope::tests::envelope()?,
            parameters.degree,
            parameters.plaintext_modulus,
            parameters.moduli.to_vec(),
        )?;
        let inputs: Value = serde_json::from_str(&result.circuit_inputs)?;
        assert!(inputs.get("r1is").is_some(), "expected the chunked witness");

        let params = build_client_params(
            parameters.degree,
            parameters.plaintext_modulus,
            parameters.moduli,
            None,
        )?;
        let ciphertext = Ciphertext::from_bytes(&result.encrypted_data, &params)?;
        let (ct0is, ct1is) = bfv_ciphertext_to_greco(&params, &ciphertext)?;
        let bit = e3_fhe_params::utils::compute_modulus_bit(&params);
        for (name, component) in [("ct0_commitment", &ct0is), ("ct1_commitment", &ct1is)] {
            assert_eq!(
                inputs[name].as_str(),
                Some(
                    ciphertext_component_commitment(component, bit)
                        .to_string()
                        .as_str()
                ),
                "{name}"
            );
        }

        let mut expected = [0u8; 32];
        let bytes = compute_ciphertext_commitment(&ct0is, &ct1is, bit)
            .to_bytes_be()
            .1;
        expected[32 - bytes.len()..].copy_from_slice(&bytes);
        assert_eq!(
            compute_ct_commitment(
                result.encrypted_data,
                parameters.degree,
                parameters.plaintext_modulus,
                parameters.moduli.to_vec(),
            )?,
            expected
        );
        Ok(())
    }

    /// secure-16384 has only l-BFV circuits: a plain key gets no witness at all, because the
    /// chunked witness of a plain key would not match its key format.
    #[test]
    fn verifiable_encryption_rejects_a_plain_key_on_an_lbfv_only_preset() -> Result<()> {
        let parameters = BfvParamSet::from(BfvPreset::SecureThreshold16384);
        let plain_key = generate_public_key(
            parameters.degree,
            parameters.plaintext_modulus,
            parameters.moduli.to_vec(),
        )?;
        let error = bfv_verifiable_encrypt(
            [1_u64],
            plain_key,
            parameters.degree,
            parameters.plaintext_modulus,
            parameters.moduli.to_vec(),
        )
        .expect_err("a plain secure-16384 key has no trBFV circuit");
        assert!(
            error.to_string().contains("must be an l-BFV key envelope"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn envelope_keys_encrypt_and_commit_like_the_proof_commitment() -> Result<()> {
        let parameters = BfvParamSet::from(BfvPreset::InsecureThreshold);
        let moduli = parameters.moduli.to_vec();
        let envelope = crate::lbfv_key_envelope::tests::envelope()?;

        bfv_encrypt(
            [1_u64],
            envelope.clone(),
            parameters.degree,
            parameters.plaintext_modulus,
            &moduli,
        )?;

        let commitment = compute_pk_commitment(
            envelope.clone(),
            parameters.degree,
            parameters.plaintext_modulus,
            moduli.clone(),
        )?;
        let (expected, _, _) =
            crate::inspect_lbfv_key_envelope(&envelope, BfvPreset::InsecureThresholdLbfv)?;
        assert_eq!(commitment, expected.envelope);

        validate_pk_commitment(
            &envelope,
            commitment,
            parameters.degree,
            parameters.plaintext_modulus,
            moduli.clone(),
        )?;
        assert!(validate_pk_commitment(
            &envelope,
            [0x55; 32],
            parameters.degree,
            parameters.plaintext_modulus,
            moduli,
        )
        .is_err());
        Ok(())
    }

    /// The commitment a verifier compares with a user-data proof is row 0 of the E3's own envelope.
    /// It differs between two committees, and from the whole-envelope commitment that the registry
    /// stores.
    #[test]
    fn encryption_key_commitment_is_the_proof_commitment_of_row_zero() -> Result<()> {
        use e3_zk_config::threshold::user_data_encryption_chunked::Configs;
        use e3_zk_witness::commitments::compute_pk_aggregation_commitment;

        let parameters = BfvParamSet::from(BfvPreset::InsecureThreshold);
        let moduli = parameters.moduli.to_vec();
        let client_params = build_client_params(
            parameters.degree,
            parameters.plaintext_modulus,
            &moduli,
            parameters.error1_variance,
        )?;
        let config = Configs::new(&client_params)?;

        // The public-key commitment that the chunked user-data proof outputs for an encryption.
        let proof_commitment = |envelope: &[u8]| -> Result<[u8; 32]> {
            let encryption_key = crate::lbfv_key_envelope_encryption_key(
                envelope,
                BfvPreset::InsecureThresholdLbfv,
            )?;
            let public_key = PublicKey::from_bytes(&encryption_key, &client_params)?;
            let plaintext = Plaintext::try_encode(&[1_u64], Encoding::poly(), &client_params)?;
            let (ciphertext, intermediates) =
                public_key.try_encrypt_with_intermediates(&plaintext, &mut rng())?;
            let inputs = ChunkedUserDataEncryptionInputs::compute(
                &config,
                &UserDataEncryptionCircuitData {
                    public_key,
                    plaintext,
                },
                &ciphertext,
                &intermediates,
            )?;
            let bytes =
                compute_pk_aggregation_commitment(&inputs.pk0is, &inputs.pk1is, config.bits.pk_bit)
                    .to_bytes_be()
                    .1;
            let mut commitment = [0_u8; 32];
            commitment[32 - bytes.len()..].copy_from_slice(&bytes);
            Ok(commitment)
        };
        let row_zero = |envelope: &[u8]| {
            compute_encryption_key_commitment(
                envelope.to_vec(),
                parameters.degree,
                parameters.plaintext_modulus,
                moduli.clone(),
            )
        };
        let whole = |envelope: &[u8]| {
            compute_pk_commitment(
                envelope.to_vec(),
                parameters.degree,
                parameters.plaintext_modulus,
                moduli.clone(),
            )
        };

        let envelope_a = crate::lbfv_key_envelope::tests::envelope()?;
        let envelope_b = crate::lbfv_key_envelope::tests::envelope()?;

        assert_eq!(row_zero(&envelope_a)?, proof_commitment(&envelope_a)?);
        assert_eq!(row_zero(&envelope_b)?, proof_commitment(&envelope_b)?);
        assert_ne!(row_zero(&envelope_a)?, row_zero(&envelope_b)?);
        assert_ne!(row_zero(&envelope_a)?, whole(&envelope_a)?);

        // A plain key has no rows: both commitments are the same value.
        let plain_key = generate_public_key(
            parameters.degree,
            parameters.plaintext_modulus,
            moduli.clone(),
        )?;
        assert_eq!(row_zero(&plain_key)?, whole(&plain_key)?);
        Ok(())
    }

    #[test]
    fn public_key_generation_returns_error_for_invalid_parameters() {
        let error = generate_public_key(7, 17, vec![97]).unwrap_err();
        assert!(error.to_string().contains("Invalid BFV parameters"));
    }

    #[test]
    fn validates_threshold_key_matching_the_proven_commitment() {
        use fhe::mbfv::{Aggregate as _, CommonRandomPoly, PublicKeyShare};

        let param_set: BfvParamSet = DEFAULT_BFV_PRESET.into();
        let params = build_bfv_params_from_set_arc(param_set);
        let mut rng = rng();
        let crp = CommonRandomPoly::new(&params, &mut rng).unwrap();
        let shares = (0..2)
            .map(|_| {
                let secret_key = SecretKey::random(&params, &mut rng);
                PublicKeyShare::new(&secret_key, crp.clone(), &mut rng).unwrap()
            })
            .collect::<Vec<_>>();
        let expected_key = PublicKey::from_shares(shares).unwrap();
        let substituted_key = PublicKey::new(&SecretKey::random(&params, &mut rng), &mut rng);
        let expected_bytes = expected_key.to_bytes();
        let expected_commitment = compute_pk_commitment(
            expected_bytes.clone(),
            param_set.degree,
            param_set.plaintext_modulus,
            param_set.moduli.to_vec(),
        )
        .unwrap();

        validate_pk_commitment(
            &expected_bytes,
            expected_commitment,
            param_set.degree,
            param_set.plaintext_modulus,
            param_set.moduli.to_vec(),
        )
        .unwrap();

        let error = validate_pk_commitment(
            &substituted_key.to_bytes(),
            expected_commitment,
            param_set.degree,
            param_set.plaintext_modulus,
            param_set.moduli.to_vec(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("commitment mismatch"));

        let mut equivalent_encoding = expected_bytes;
        equivalent_encoding.extend_from_slice(&[0x78, 0x01]);
        validate_pk_commitment(
            &equivalent_encoding,
            expected_commitment,
            param_set.degree,
            param_set.plaintext_modulus,
            param_set.moduli.to_vec(),
        )
        .unwrap();
    }

    #[test]
    fn verifiable_parameter_builder_uses_the_canonical_error_variance() {
        for preset in BfvPreset::PAIR_PRESETS {
            let parameters = BfvParamSet::from(preset);
            let built = build_client_params(
                parameters.degree,
                parameters.plaintext_modulus,
                parameters.moduli,
                parameters.error1_variance,
            )
            .unwrap();

            assert_eq!(
                built.get_error1_variance().to_string(),
                parameters.error1_variance.unwrap()
            );
        }
    }

    #[test]
    fn test_bfv_encrypt_a64() {
        use fhe::bfv::{Ciphertext, SecretKey};
        use fhe_traits::{DeserializeParametrized, FheDecrypter, Serialize};

        let param_set: BfvParamSet = DEFAULT_BFV_PRESET.into();
        let params = build_bfv_params_from_set_arc(param_set);
        let degree = param_set.degree;
        let plaintext_modulus = param_set.plaintext_modulus;
        let moduli = param_set.moduli;
        let mut rng = rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = public_key_on_protocol_crs(&params, &sk, &mut rng).unwrap();

        let num = [1u64];
        let encrypted_data =
            bfv_encrypt(num, pk.to_bytes(), degree, plaintext_modulus, moduli).unwrap();

        let ct = Ciphertext::from_bytes(&encrypted_data, &params).unwrap();
        let pt = sk.try_decrypt(&ct).unwrap();

        let decoded = Vec::<u64>::try_decode(&pt, Encoding::poly()).unwrap();
        assert_eq!(decoded[0], num[0]);
    }

    #[test]
    fn test_bfv_encrypt_v64() {
        use fhe::bfv::{Ciphertext, SecretKey};
        use fhe_traits::{DeserializeParametrized, FheDecrypter, Serialize};

        let param_set: BfvParamSet = DEFAULT_BFV_PRESET.into();
        let params = build_bfv_params_from_set_arc(param_set);
        let degree = param_set.degree;
        let plaintext_modulus = param_set.plaintext_modulus;
        let moduli = param_set.moduli;
        let mut rng = rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = public_key_on_protocol_crs(&params, &sk, &mut rng).unwrap();

        let num = vec![1, 2];
        let encrypted_data = bfv_encrypt(
            num.clone(),
            pk.to_bytes(),
            degree,
            plaintext_modulus,
            moduli,
        )
        .unwrap();

        let ct = Ciphertext::from_bytes(&encrypted_data, &params).unwrap();
        let pt = sk.try_decrypt(&ct).unwrap();

        let decoded = Vec::<u64>::try_decode(&pt, Encoding::poly()).unwrap();
        assert_eq!(decoded[0], num[0]);
        assert_eq!(decoded[1], num[1]);
    }

    #[test]
    fn test_bfv_verifiable_encrypt_a64() {
        use fhe::bfv::{Ciphertext, SecretKey};
        use fhe_traits::{DeserializeParametrized, FheDecrypter, Serialize};

        let param_set: BfvParamSet = DEFAULT_BFV_PRESET.into();
        let params = build_bfv_params_from_set_arc(param_set);
        let degree = param_set.degree;
        let plaintext_modulus = param_set.plaintext_modulus;
        let moduli = param_set.moduli;
        let mut rng = rand::rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = public_key_on_protocol_crs(&params, &sk, &mut rng).unwrap();

        let num = [1u64];
        let encrypted_data = bfv_verifiable_encrypt(
            num,
            pk.to_bytes(),
            degree,
            plaintext_modulus,
            moduli.to_vec(),
        )
        .unwrap();

        let ct = Ciphertext::from_bytes(&encrypted_data.encrypted_data, &params).unwrap();
        let pt = sk.try_decrypt(&ct).unwrap();

        let decoded = Vec::<u64>::try_decode(&pt, Encoding::poly()).unwrap();
        assert_eq!(decoded[0], num[0]);
    }

    #[test]
    fn test_bfv_verifiable_encrypt_v64() {
        use fhe::bfv::{Ciphertext, SecretKey};
        use fhe_traits::{DeserializeParametrized, FheDecrypter, Serialize};

        let param_set: BfvParamSet = DEFAULT_BFV_PRESET.into();
        let params = build_bfv_params_from_set_arc(param_set);
        let degree = param_set.degree;
        let plaintext_modulus = param_set.plaintext_modulus;
        let moduli = param_set.moduli;
        let mut rng = rand::rng();
        let sk = SecretKey::random(&params, &mut rng);
        let pk = public_key_on_protocol_crs(&params, &sk, &mut rng).unwrap();

        let num = vec![1, 2];
        let encrypted_data = bfv_verifiable_encrypt(
            num.clone(),
            pk.to_bytes(),
            degree,
            plaintext_modulus,
            moduli.to_vec(),
        )
        .unwrap();

        let ct = Ciphertext::from_bytes(&encrypted_data.encrypted_data, &params).unwrap();
        let pt = sk.try_decrypt(&ct).unwrap();

        let decoded = Vec::<u64>::try_decode(&pt, Encoding::poly()).unwrap();
        assert_eq!(decoded[0], num[0]);
        assert_eq!(decoded[1], num[1]);
    }
}
