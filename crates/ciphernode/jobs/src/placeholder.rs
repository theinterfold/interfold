// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Stand-ins for proofs where no prover runs: a placeholder's public input commits to the bytes
//! that the real proof binds, so checks that compare commitments still run, and it proves nothing.
//! Only the mock verifiers of a test deployment accept them.

use crate::{Blobs, JobError};
use alloy_primitives::{keccak256, Address, B256, U256};
use e3_protocol::{
    accusation::Verdict,
    dkg::{DkgProofs, Setup, SetupRow},
    proof::{ProofType, ZkProof},
};

pub(crate) fn proof(
    blobs: &impl Blobs,
    proof_type: ProofType,
    bound: &[u8],
) -> Result<ZkProof, JobError> {
    tagged(blobs, &[proof_type as u8], vec![keccak256(bound)])
}

fn tagged(blobs: &impl Blobs, tag: &[u8], public_inputs: Vec<B256>) -> Result<ZkProof, JobError> {
    Ok(ZkProof {
        data: blobs.put(&[b"placeholder".as_slice(), tag].concat())?,
        public_inputs,
    })
}

/// A C5 stand-in whose public inputs follow the real proof's layout where the node reads them:
/// `6 + 3H` inputs, the roster's committee slots at `[2, 2 + H)`, and the key commitment last.
pub(crate) fn key_aggregation(
    blobs: &impl Blobs,
    committee: &[Address],
    roster: &[Address],
    commitment: B256,
) -> Result<ZkProof, JobError> {
    let mut inputs = vec![B256::ZERO; 6 + 3 * roster.len()];
    for (slot, member) in roster.iter().enumerate() {
        let party = crate::trbfv::party(committee, *member)?;
        inputs[2 + slot] = B256::from(U256::from(party));
    }
    *inputs.last_mut().expect("at least six inputs") = commitment;
    Ok(ZkProof {
        data: blobs.put(
            &[
                b"placeholder".as_slice(),
                &[ProofType::C5PkAggregation as u8],
            ]
            .concat(),
        )?,
        public_inputs: inputs,
    })
}

pub(crate) fn commits_to(proof: &ZkProof, bound: &[u8]) -> bool {
    proof.public_inputs == [keccak256(bound)]
}

pub(crate) fn statements(proofs: &DkgProofs) -> Vec<u8> {
    let c3 = proofs.c3a.values().chain(proofs.c3b.values()).flatten();
    [
        &proofs.c0,
        &proofs.c1,
        &proofs.c2a,
        &proofs.c2b,
        &proofs.c4a,
    ]
    .into_iter()
    .chain(c3)
    .chain(&proofs.c4b)
    .flat_map(|proof| proof.public_inputs.iter().flat_map(|word| word.0))
    .collect()
}

/// A placeholder proves nothing, so a check that finds its commitment wrong cannot tell a bad
/// proof from bad bytes: the message is invalid, and no one is accused.
pub(crate) fn verdict(committed: bool) -> Verdict {
    match committed {
        true => Verdict::Valid,
        false => Verdict::Invalid,
    }
}

/// A synchronized stand-in's public value: a hash below the proof system's field modulus, which
/// the synchronized verifier requires of every public input.
pub(crate) fn field(bound: &[u8]) -> B256 {
    let mut hash = keccak256(bound);
    hash.0[0] &= 0x1f;
    hash
}

fn inputs(proofs: &[&ZkProof]) -> Vec<u8> {
    proofs
        .iter()
        .flat_map(|proof| proof.public_inputs.iter().flat_map(|word| word.0))
        .collect()
}

/// A dealer join stand-in, bound to the dealer's C1 and C2 statements.
pub(crate) fn dealer_join(
    blobs: &impl Blobs,
    c1: &ZkProof,
    c2: &ZkProof,
) -> Result<ZkProof, JobError> {
    tagged(blobs, b"dealer join", vec![keccak256(inputs(&[c1, c2]))])
}

/// Whether a dealer join stand-in binds the public-key share and C2 that its dealer sent.
pub(crate) fn joins(join: &ZkProof, pk_share: &[u8], c2: &ZkProof) -> bool {
    let c1 = [keccak256(pk_share).0.as_slice(), &inputs(&[c2])].concat();
    join.public_inputs == [keccak256(c1)]
}

/// The row a C4 stand-in's member would consent to.
pub(crate) fn row(c4: &ZkProof) -> SetupRow {
    let statement = inputs(&[c4]);
    SetupRow {
        sk_commitment: field(&[statement.as_slice(), b"sk"].concat()),
        key_bundle: field(&[statement.as_slice(), b"bundle"].concat()),
    }
}

fn shared_setup(setup: &Setup, party: usize) -> B256 {
    let keys = setup.threshold_keys.iter().flat_map(|key| key.0);
    let bound: Vec<u8> = keys
        .chain(setup.dealer_batch.0)
        .chain((party as u64).to_be_bytes())
        .collect();
    field(&bound)
}

/// A recipient join stand-in: the setup it shares with the roster, and the member's own row.
pub(crate) fn recipient_join(
    blobs: &impl Blobs,
    setup: &Setup,
    party: usize,
) -> Result<ZkProof, JobError> {
    let inputs = vec![
        shared_setup(setup, party),
        setup.row.sk_commitment,
        setup.row.key_bundle,
    ];
    tagged(blobs, b"recipient join", inputs)
}

/// The row a member's recipient join stand-in proves, if it shares `setup`.
pub(crate) fn setup_row(join: &ZkProof, setup: &Setup, party: usize) -> Option<SetupRow> {
    let [shared, sk_commitment, key_bundle] = join.public_inputs.as_slice() else {
        return None;
    };
    (*shared == shared_setup(setup, party)).then_some(SetupRow {
        sk_commitment: *sk_commitment,
        key_bundle: *key_bundle,
    })
}

/// A synchronized publication stand-in whose public inputs follow the verifier's layout,
/// `6 + 4H`: no pinned keys (`[0, 2)`), the setup binding's halves, the roster's slots, its dealer
/// batch, threshold keys, SK and bundle commitments, and the key commitment last.
pub(crate) fn synchronized_publication(
    blobs: &impl Blobs,
    binding: B256,
    dealers: &[u32],
    setup: &Setup,
    rows: &[SetupRow],
    commitment: B256,
) -> Result<ZkProof, JobError> {
    let half = |bytes: &[u8]| B256::left_padding_from(bytes);
    let inputs = [
        B256::ZERO,
        B256::ZERO,
        half(&binding[..16]),
        half(&binding[16..]),
    ]
    .into_iter()
    .chain(dealers.iter().map(|party| B256::from(U256::from(*party))))
    .chain([setup.dealer_batch])
    .chain(setup.threshold_keys.iter().copied())
    .chain(rows.iter().map(|row| row.sk_commitment))
    .chain(rows.iter().map(|row| row.key_bundle))
    .chain([commitment])
    .collect();
    tagged(blobs, b"synchronized publication", inputs)
}
