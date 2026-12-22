// SPDX-License-Identifier: LGPL-3.0-only

//! Public contribution admission and reconstruction from exactly the admitted polynomial openings.
use super::{
    decryption::{prove_decryption, verify_decryption, ExpectedDecryption},
    provenance::prove,
};
use crate::ZkProver;
use alloy::primitives::Address;
use anyhow::{ensure, Context, Result};
use e3_events::{DecryptionshareCreated, E3id, PlaintextAggregated, Proof, ProofType};
use e3_polynomial::CrtPolynomial;
use e3_polynomial_fhe::FromFhePolynomial;
use e3_request::canonical_key::SynchronizedDecryptionPlan;
use e3_task_pool::TaskPool;
use e3_utils::ArcBytes;
use e3_zk_config::{
    synchronized::{public_signals::PublicSignals, Configs},
    CircuitName, CircuitVariant, MAX_MSG_NON_ZERO_COEFFS,
};
use e3_zk_witness::synchronized::plaintext_aggregation::{prepare, Contribution};
use fhe::bfv::{Ciphertext, Encoding};
use fhe_traits::{DeserializeParametrized, FheDecoder};
use std::{future::Future, pin::Pin, sync::Arc};

type ChainTiming =
    Arc<dyn Fn(E3id) -> Pin<Box<dyn Future<Output = Result<(u64, u64)>> + Send>> + Send + Sync>;

/// Shared execution capacity; the reader returns (frozen deadline, latest block time).
#[derive(Clone)]
pub struct DecryptionRuntime {
    pub prover: ZkProver,
    pub pool: TaskPool,
    pub task_scope: String,
    pub timing: ChainTiming,
}

impl DecryptionRuntime {
    pub async fn open_deadline(&self, id: &E3id, frozen: Option<u64>) -> Result<u64> {
        let (deadline, now) = (self.timing)(id.clone()).await?;
        ensure!(
            deadline != 0 && frozen.is_none_or(|d| d == deadline),
            "decryption deadline missing or changed"
        );
        ensure!(now <= deadline, "decryption deadline expired");
        Ok(deadline)
    }
}

pub fn validate_row(
    plan: &SynchronizedDecryptionPlan,
    owner: u32,
    proof: &Proof,
    share: &ArcBytes,
) -> Result<()> {
    ensure!(
        proof.circuit == CircuitName::ThresholdShareDecryption,
        "expected C6"
    );
    let cfg = Configs::for_profile(plan.profile(), plan.committee())?;
    let row = PublicSignals::decode(&cfg, proof.circuit, &proof.public_signals)?;
    ensure!(
        plan.matches_c6(owner, &row),
        "C6 differs from confirmed row"
    );
    ensure!(
        row.decryption_share_commitment() == Some(share_commitment(&cfg, share)?),
        "C6 differs from full polynomial"
    );
    Ok(())
}

pub fn share_commitment(cfg: &Configs, share: &ArcBytes) -> Result<[u8; 32]> {
    let poly = e3_trbfv::helpers::try_poly_pb_from_bytes(share, &cfg.threshold)?;
    let commitment = e3_zk_witness::compute_threshold_decryption_share_commitment(
        &CrtPolynomial::from_fhe_polynomial(&poly),
        cfg.share_bit,
        cfg.threshold.degree(),
    );
    let bytes = commitment.to_bytes_be().1;
    ensure!(bytes.len() <= 32, "invalid C6 commitment");
    let mut field = [0; 32];
    field[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(field)
}

pub fn authenticate(
    plan: &SynchronizedDecryptionPlan,
    bundle: &DecryptionshareCreated,
) -> Result<()> {
    let owner = u32::try_from(bundle.party_id)?;
    let signer = plan.signer(owner)?;
    let ([share], [signed]) = (
        bundle.decryption_share.as_slice(),
        bundle.signed_decryption_proofs.as_slice(),
    ) else {
        anyhow::bail!("expected one share and one signed proof")
    };
    ensure!(
        bundle.e3_id == *plan.e3_id()
            && bundle.node.parse::<Address>()? == signer
            && signed.payload.e3_id == bundle.e3_id
            && signed.payload.proof_type == ProofType::C6ThresholdShareDecryption
            && signed.verify_address(&signer)?,
        "wrong C6 signer, request or phase"
    );
    validate_row(plan, owner, &signed.payload.proof, share)
}

// The backend checks the executable against this same pin. A toolchain upgrade
// needs a reviewed encoding before any peer's proof can be classified as malformed.
fn recursive_proof_bytes(bb_version: &str) -> Result<usize> {
    match bb_version {
        "6.0.0" => Ok(458 * 32),
        _ => anyhow::bail!("unknown recursive C6 proof encoding for bb {bb_version}"),
    }
}

#[test]
fn recursive_proof_format_requires_a_known_backend_pin() {
    assert!(recursive_proof_bytes(&crate::ZkConfig::default().required_bb_version).is_ok());
    assert!(recursive_proof_bytes("unrecognized").is_err());
}

/// A completed invalid verification frees the slot; backend errors leave the candidate retryable.
pub fn verify_contribution(
    prover: &ZkProver,
    plan: &SynchronizedDecryptionPlan,
    bundle: &DecryptionshareCreated,
    job: &str,
) -> Result<bool> {
    let [signed] = bundle.signed_decryption_proofs.as_slice() else {
        return Ok(false);
    };
    let proof = &signed.payload.proof;
    // bb 6's recursive UltraHonkZKProof is a fixed array of fields. Reject malformed
    // encodings here: a backend abort would leave the journal waiting for a retry.
    static BB_VERSION: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| crate::ZkConfig::default().required_bb_version);
    if proof.data.len() != recursive_proof_bytes(&BB_VERSION)?
        || !proof
            .data
            .chunks_exact(32)
            .all(|field| PublicSignals::canonical_field(field.try_into().unwrap()))
        || authenticate(plan, bundle).is_err()
    {
        return Ok(false);
    }
    super::decryption::child_key(
        prover,
        &Configs::for_profile(plan.profile(), plan.committee())?,
        CircuitName::ThresholdShareDecryption,
    )?;
    let namespace = plan
        .profile()
        .artifacts_dir_for_committee(plan.committee())?;
    Ok(prover.verify_proof(proof, job, bundle.party_id, &namespace)?)
}

pub fn verify_saved_result(
    prover: &ZkProver,
    plan: &SynchronizedDecryptionPlan,
    bundles: &[DecryptionshareCreated],
    saved: &PlaintextAggregated,
    job: &str,
) -> Result<bool> {
    let ([proof], [bytes]) = (
        saved.decryption_aggregator_proofs.as_slice(),
        saved.decrypted_output.as_slice(),
    ) else {
        return Ok(false);
    };
    if saved.e3_id != *plan.e3_id()
        || bytes.len() != 8 * MAX_MSG_NON_ZERO_COEFFS
        || bundles.len() != plan.designated().len()
    {
        return Ok(false);
    }
    let mut offset = 64;
    for (bundle, owner) in bundles.iter().zip(plan.designated()) {
        let [signed] = bundle.signed_decryption_proofs.as_slice() else {
            return Ok(false);
        };
        let row = &*signed.payload.proof.public_signals;
        if bundle.party_id != u64::from(*owner)
            || proof.public_signals.get(offset..offset + row.len()) != Some(row)
        {
            return Ok(false);
        }
        offset += row.len();
    }
    let message: Vec<_> = bytes
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let a = plan.authority();
    let expected = ExpectedDecryption {
        designated_mask: plan.designated_mask(),
        setup: plan.setup_binding(),
        domain: plan.domain(),
        ciphertext_commitment: plan.ciphertext_commitment(),
        roster: &a.party_ids,
        sk_commitments: &a.sk_agg_commits,
        key_bundles: &a.key_bundle_commits,
        message: &message,
    };
    verify_decryption(
        prover,
        &Configs::for_profile(plan.profile(), plan.committee())?,
        &expected,
        proof,
        job,
    )
}

/// Called only with independently verified C6s. The outer circuit also verifies their bodies.
pub fn reconstruct(
    prover: &ZkProver,
    plan: &SynchronizedDecryptionPlan,
    bytes: &ArcBytes,
    bundles: &[DecryptionshareCreated],
    job: &str,
) -> Result<PlaintextAggregated> {
    ensure!(
        bundles
            .iter()
            .map(|b| b.party_id)
            .eq(plan.designated().iter().copied().map(u64::from)),
        "incomplete or unordered designated set"
    );
    let cfg = Configs::for_profile(plan.profile(), plan.committee())?;
    plan.check_ciphertext(bytes)?;
    super::decryption::child_key(prover, &cfg, CircuitName::ThresholdShareDecryption)?;
    super::decryption::child_key(prover, &cfg, CircuitName::DecryptedSharesAggregation)?;
    let ct = Ciphertext::from_bytes(bytes, &cfg.threshold)?;
    let mut polynomials = Vec::new();
    let mut proofs = Vec::new();
    for b in bundles {
        authenticate(plan, b)?;
        polynomials.push(e3_trbfv::helpers::try_poly_pb_from_bytes(
            &b.decryption_share[0],
            &cfg.threshold,
        )?);
        proofs.push(b.signed_decryption_proofs[0].payload.proof.clone());
    }
    let (pt, parts) = e3_trbfv::synchronized::reconstruct_from_openings(
        plan.profile(),
        plan.committee(),
        &ct,
        plan.designated(),
        polynomials,
    )?;
    let decoded = Vec::<u64>::try_decode(&pt, Encoding::poly())?;
    let message = decoded
        .get(..MAX_MSG_NON_ZERO_COEFFS)
        .context("short plaintext")?;
    ensure!(
        decoded[MAX_MSG_NON_ZERO_COEFFS..].iter().all(|&v| v == 0),
        "plaintext exceeds C7 message width"
    );
    let contributions: Vec<_> = proofs
        .iter()
        .zip(&parts)
        .map(|(p, share)| Contribution {
            public_signals: &p.public_signals,
            share,
        })
        .collect();
    let a = plan.authority();
    let input = prepare(
        &cfg,
        plan.setup_binding(),
        plan.domain(),
        &a.party_ids,
        &ct,
        &contributions,
        message,
    )?;
    let c7 = prove(
        prover,
        &cfg,
        CircuitName::DecryptedSharesAggregation,
        input,
        job,
        CircuitVariant::Recursive,
        None,
    )?;
    let outer = prove_decryption(prover, &cfg, &proofs, &c7, job)?;
    let expected = ExpectedDecryption {
        designated_mask: plan.designated_mask(),
        setup: plan.setup_binding(),
        domain: plan.domain(),
        ciphertext_commitment: plan.ciphertext_commitment(),
        roster: &a.party_ids,
        sk_commitments: &a.sk_agg_commits,
        key_bundles: &a.key_bundle_commits,
        message,
    };
    ensure!(
        verify_decryption(prover, &cfg, &expected, &outer, job)?,
        "final proof failed local verification"
    );
    Ok(PlaintextAggregated {
        e3_id: plan.e3_id().clone(),
        decrypted_output: vec![ArcBytes::from_bytes(
            &message
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>(),
        )],
        decryption_aggregator_proofs: vec![outer],
    })
}
