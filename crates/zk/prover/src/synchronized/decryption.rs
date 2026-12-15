// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Proofs of a synchronized decryption: each designated owner's C6, and C7 with the outer proof
//! the decryption verifier takes. The caller derives the plan from the confirmed key authority
//! and ciphertext, never from a candidate proof; the opened keys, the noise and the native share
//! are its own.

use super::provenance::{child, prove};
use crate::{
    circuits::vk::{self, VkArtifacts},
    Proof, ZkProver,
};
use anyhow::{ensure, Context, Result};
use e3_polynomial::CrtPolynomial;
use e3_polynomial_fhe::FromFhePolynomial as _;
use e3_zk_config::{
    synchronized::{
        public_signals::{Field, PublicSignals},
        verifier::SynchronizedChildPins,
        Configs,
    },
    CircuitName, CircuitVariant, MAX_MSG_NON_ZERO_COEFFS,
};
use e3_zk_witness::{
    compute_threshold_decryption_share_commitment,
    synchronized::{
        decryption_aggregation, plaintext_aggregation, provenance::VerificationKey,
        threshold_decryption::Opening, KeyBytes, SetupBinding,
    },
};
use fhe::bfv::Ciphertext;
use fhe_math::rq::{Poly, PowerBasis};
use num_bigint::{BigInt, Sign};

/// What every proof of one synchronized decryption must name: the confirmed authority's binding,
/// roster H and columns in H order, the decryption domain, and the ciphertext's commitments.
pub struct DecryptionPlan<'a> {
    pub binding: SetupBinding,
    pub domain: [u128; 2],
    /// H, ascending committee slots. The designated owners S are its first T+1.
    pub roster: &'a [u32],
    pub sk_commitments: &'a [Field],
    pub key_bundles: &'a [Field],
    pub ciphertext_commitment: Field,
    pub c0_commitment: Field,
}

impl DecryptionPlan<'_> {
    pub fn designated(&self, config: &Configs) -> Result<&[u32]> {
        let values = config.committee.values();
        ensure!(
            self.roster.len() == values.h
                && self.sk_commitments.len() == values.h
                && self.key_bundles.len() == values.h,
            "the decryption plan's columns are not one per roster member"
        );
        Ok(&self.roster[..=values.threshold])
    }

    /// Whether `signals` are the C6 row of `owner`, one of S, under this plan.
    pub fn matches_c6(&self, config: &Configs, owner: u32, signals: &PublicSignals) -> bool {
        let Some(row) = self
            .designated(config)
            .ok()
            .and_then(|designated| designated.binary_search(&owner).ok())
        else {
            return false;
        };
        signals.binding() == Some(self.binding)
            && signals.party_id() == Some(owner)
            && signals.dealers().as_deref() == Some(self.roster)
            && signals.decryption_domain() == Some(self.domain)
            && signals.ciphertext_commitment() == Some(self.ciphertext_commitment)
            && signals.c0_commitment() == Some(self.c0_commitment)
            && signals.sk_commitment() == Some(self.sk_commitments[row])
            && signals.key_bundle() == Some(self.key_bundles[row])
    }
}

/// An owner's own decryption share and what made it.
pub struct OwnShare<'a> {
    pub owner: u32,
    pub ciphertext: &'a Ciphertext,
    pub sk: &'a Poly<PowerBasis>,
    /// The owner's outgoing PRF keys, one per committee slot.
    pub outgoing: &'a [KeyBytes],
    /// The PRF keys the roster dealers sent the owner, in roster order.
    pub incoming: &'a [KeyBytes],
    pub noise: &'a [BigInt],
    /// The native share with its owner's coordinate and the designated coordinates.
    pub share: (&'a Poly<PowerBasis>, usize, &'a [usize]),
}

/// The owner's C6 (Recursive), verified here against the pinned C6 key and the plan before it is
/// returned.
pub fn prove_share(
    prover: &ZkProver,
    config: &Configs,
    plan: &DecryptionPlan<'_>,
    own: &OwnShare<'_>,
    job: &str,
) -> Result<Proof> {
    let designated = plan.designated(config)?;
    let row = designated
        .binary_search(&own.owner)
        .ok()
        .context("not a designated owner")?;
    let field = |bytes: &Field| BigInt::from_bytes_be(Sign::Plus, bytes);
    let opening = Opening {
        setup: plan.binding,
        domain: plan.domain,
        owner: own.owner,
        roster: plan.roster,
        expected_sk: &field(&plan.sk_commitments[row]),
        expected_bundle: &field(&plan.key_bundles[row]),
        expected_ct: &field(&plan.ciphertext_commitment),
        outgoing: own.outgoing,
        incoming: own.incoming,
        sk: own.sk,
    };
    let witness = opening.prepare(config, own.ciphertext, own.noise, own.share)?;
    let role = CircuitName::ThresholdShareDecryption;
    child_key(prover, config, role)?;
    let proof = prove(
        prover,
        config,
        role,
        witness,
        job,
        CircuitVariant::Recursive,
        None,
    )
    // The witness's diagnostics name private values.
    .map_err(|error| match error.downcast_ref::<crate::ZkError>() {
        Some(
            crate::ZkError::WitnessGenerationFailed(_)
            | crate::ZkError::SerializationError(_)
            | crate::ZkError::InvalidInput(_),
        ) => anyhow::anyhow!("preparing this node's synchronized C6 witness failed"),
        _ => error,
    })?;
    ensure!(
        verify_share(prover, config, plan, own.owner, &proof, own.share.0, job)?,
        "this node's C6 failed its own verification"
    );
    Ok(proof)
}

/// Whether `proof` is `owner`'s C6 of `share` under the plan: its row names the plan, its share
/// commitment is the share's, and it verifies against the pinned C6 key. Local key and verifier
/// errors are errors, not a verdict.
pub fn verify_share(
    prover: &ZkProver,
    config: &Configs,
    plan: &DecryptionPlan<'_>,
    owner: u32,
    proof: &Proof,
    share: &Poly<PowerBasis>,
    job: &str,
) -> Result<bool> {
    let role = CircuitName::ThresholdShareDecryption;
    if proof.circuit != role {
        return Ok(false);
    }
    let Ok(signals) = PublicSignals::decode(config, role, &proof.public_signals) else {
        return Ok(false);
    };
    if !plan.matches_c6(config, owner, &signals) {
        return Ok(false);
    }
    let commitment = compute_threshold_decryption_share_commitment(
        &CrtPolynomial::from_fhe_polynomial(share),
        config.share_bit,
        config.threshold.degree(),
    );
    let named = signals
        .decryption_share_commitment()
        .map(|field| BigInt::from_bytes_be(Sign::Plus, &field));
    if named != Some(commitment) {
        return Ok(false);
    }
    child_key(prover, config, role)?;
    Ok(prover.verify_proof(proof, job, u64::from(owner), &namespace(config)?)?)
}

/// A designated owner's verified C6 and the opening of its share that reconstruction returned.
pub struct Opened<'a> {
    pub c6: &'a Proof,
    pub share: &'a Poly<PowerBasis>,
}

/// C7 (Recursive) over S's verified C6 proofs and their openings, in S order, and the outer
/// proof the decryption verifier takes, verified here against the plan and `message`.
pub fn prove_plaintext(
    prover: &ZkProver,
    config: &Configs,
    plan: &DecryptionPlan<'_>,
    ciphertext: &Ciphertext,
    opened: &[Opened<'_>],
    message: &[u64],
    job: &str,
) -> Result<Proof> {
    ensure!(
        opened.len() == plan.designated(config)?.len(),
        "the plaintext needs exactly the designated owners' shares"
    );
    let contributions: Vec<_> = opened
        .iter()
        .map(|opened| plaintext_aggregation::Contribution {
            public_signals: &opened.c6.public_signals,
            share: opened.share,
        })
        .collect();
    let input = plaintext_aggregation::prepare(
        config,
        plan.binding,
        plan.domain,
        plan.roster,
        ciphertext,
        &contributions,
        message,
    )?;
    let [c6_key, c7_key] = keys(prover, config)?;
    let c7 = prove(
        prover,
        config,
        CircuitName::DecryptedSharesAggregation,
        input,
        job,
        CircuitVariant::Recursive,
        None,
    )?;
    let outer = decryption_aggregation::prepare(
        config,
        &opened
            .iter()
            .map(|opened| child(opened.c6))
            .collect::<Vec<_>>(),
        child(&c7),
        key(&c6_key),
        key(&c7_key),
    )?;
    let outer = prove(
        prover,
        config,
        CircuitName::DecryptionAggregator,
        outer,
        job,
        CircuitVariant::Evm,
        None,
    )?;
    ensure!(
        verify_plaintext(prover, config, plan, message, &outer, job)?,
        "the plaintext's proof failed its own verification"
    );
    Ok(outer)
}

/// Whether `proof` is the outer decryption proof of `message` under the plan, with the pinned
/// C6 and C7 keys. Local key and verifier errors are errors, not a verdict.
pub fn verify_plaintext(
    prover: &ZkProver,
    config: &Configs,
    plan: &DecryptionPlan<'_>,
    message: &[u64],
    proof: &Proof,
    job: &str,
) -> Result<bool> {
    let designated = plan.designated(config)?;
    ensure!(
        message.len() == MAX_MSG_NON_ZERO_COEFFS,
        "the expected message is not C7's width"
    );
    if proof.circuit != CircuitName::DecryptionAggregator {
        return Ok(false);
    }
    let Some((pins, c7)) = proof.public_signals.split_at_checked(64) else {
        return Ok(false);
    };
    let Ok((rows, decoded)) = PublicSignals::decode_c7(config, c7) else {
        return Ok(false);
    };
    let [c6_key, c7_key] = keys(prover, config)?;
    if pins[..32] != c6_key.key_hash_bytes
        || pins[32..] != c7_key.key_hash_bytes
        || decoded != message
        || rows.len() != designated.len()
        || rows
            .iter()
            .zip(designated)
            .any(|(row, owner)| !plan.matches_c6(config, *owner, row))
    {
        return Ok(false);
    }
    Ok(
        prover.verify_proof_with_variant(
            proof,
            job,
            0,
            CircuitVariant::Evm,
            &namespace(config)?,
        )?,
    )
}

fn namespace(config: &Configs) -> Result<String> {
    Ok(config
        .profile
        .artifacts_dir_for_committee(config.committee)?)
}

fn key(vk: &VkArtifacts) -> VerificationKey<'_> {
    VerificationKey {
        fields: &vk.verification_key_bytes,
        hash: vk.key_hash_bytes,
    }
}

/// The installed Recursive key of a decryption child, once its hash is the request's pin.
fn child_key(prover: &ZkProver, config: &Configs, role: CircuitName) -> Result<VkArtifacts> {
    let dir = prover.circuits_dir(CircuitVariant::Recursive, &namespace(config)?);
    let artifacts = vk::load_vk_artifacts(&dir, role)?;
    let pins = SynchronizedChildPins::for_profile(config.profile, config.committee)?;
    let pinned = match role {
        CircuitName::ThresholdShareDecryption => pins.c6,
        CircuitName::DecryptedSharesAggregation => pins.c7,
        _ => anyhow::bail!("not a synchronized decryption child: {role}"),
    };
    ensure!(
        artifacts.key_hash_bytes == pinned.0,
        e3_zk_witness::WitnessError::VerificationKey(format!(
            "the installed {role} key is not the request's pin {pinned}"
        ))
    );
    key(&artifacts)
        .validate_recursive_honk()
        .with_context(|| format!("invalid local {role} key in {}", dir.display()))?;
    Ok(artifacts)
}

fn keys(prover: &ZkProver, config: &Configs) -> Result<[VkArtifacts; 2]> {
    Ok([
        child_key(prover, config, CircuitName::ThresholdShareDecryption)?,
        child_key(prover, config, CircuitName::DecryptedSharesAggregation)?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use e3_committee::CiphernodesCommitteeSize;
    use e3_fhe_params::BfvProfile;

    fn field(value: u8) -> Field {
        let mut field = [0; 32];
        field[31] = value;
        field
    }

    /// A Minimum C6 row by `owner` with roster H = [0, 2], each value distinct so a row
    /// read from the wrong column cannot match by chance.
    fn row(owner: u8) -> Vec<Field> {
        let row = usize::from(owner == 2);
        vec![
            field(11),
            field(12),
            field(owner),
            field(0),
            field(2),
            field(15),
            field(16),
            field(20 + row as u8),
            field(30 + row as u8),
            field(40),
            field(50),
            field(60),
        ]
    }

    fn signals(config: &Configs, row: &[Field]) -> Option<PublicSignals> {
        let bytes = row.concat();
        PublicSignals::decode(config, CircuitName::ThresholdShareDecryption, &bytes).ok()
    }

    /// Each value the plan names, in its own position; the share's own commitment is not one.
    #[test]
    fn a_c6_row_matches_only_the_plan_it_was_made_for() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        let roster = [0, 2];
        let sk_commitments = [field(20), field(21)];
        let key_bundles = [field(30), field(31)];
        let plan = DecryptionPlan {
            binding: [11, 12],
            domain: [15, 16],
            roster: &roster,
            sk_commitments: &sk_commitments,
            key_bundles: &key_bundles,
            ciphertext_commitment: field(40),
            c0_commitment: field(60),
        };
        let mut changed_fields = std::collections::BTreeSet::new();
        for owner in [0, 2] {
            let row = row(owner);
            let owner = u32::from(owner);
            let signals_of = |row: &[Field]| signals(&config, row).unwrap();
            assert!(plan.matches_c6(&config, owner, &signals_of(&row)));
            assert!(!plan.matches_c6(&config, 2 - owner, &signals_of(&row)));
            for index in 0..row.len() {
                // Committee IDs keep to the committee; a row the decoder refuses never gets here.
                let values: Vec<u8> = match index {
                    2..=4 => (0..3).collect(),
                    _ => vec![row[index][31] + 100],
                };
                let changed = values
                    .into_iter()
                    .map(field)
                    .filter(|value| *value != row[index])
                    .find_map(|value| {
                        let mut changed = row.clone();
                        changed[index] = value;
                        signals(&config, &changed)
                    });
                let Some(changed) = changed else { continue };
                changed_fields.insert(index);
                let names_the_plan = index != 10;
                assert_eq!(
                    plan.matches_c6(&config, owner, &changed),
                    !names_the_plan,
                    "owner {owner}, field {index}"
                );
            }
        }
        assert_eq!(changed_fields.len(), row(0).len());
        assert!(!plan.matches_c6(&config, 1, &signals(&config, &row(0)).unwrap()));
    }
}
