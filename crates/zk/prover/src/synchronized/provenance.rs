// SPDX-License-Identifier: LGPL-3.0-only

//! The dealer and recipient joins: recursive proofs over a member's own DKG proofs. Signature
//! admission and the roster are the caller's. No secret-shared folds and no proof-skip fallback.

use super::ProofContext;
use crate::{
    circuits::vk::{self, VkArtifacts},
    inputs_json_to_input_map, CompiledCircuit, Proof, WitnessGenerator, ZkProver,
};
use anyhow::{Context, Result};
use e3_zk_config::{
    synchronized::{
        public_signals::{Field, PublicSignals},
        Configs,
    },
    CircuitName, CircuitVariant,
};
use e3_zk_witness::synchronized::provenance::{self, Child, VerificationKey, VerificationKeys};
use noirc_abi::{input_parser::InputValue, Abi, AbiType, InputMap};
use serde_json::Value;

pub struct DealerJoin<'a> {
    pub c1: &'a Proof,
    pub c2: &'a Proof,
    /// Recipient-major, threshold CRT-major, omitting the owner's self slot.
    pub c3: &'a [Proof],
}

pub struct RecipientJoin<'a> {
    pub dealer_ids: &'a [u32],
    pub c0: &'a Proof,
    pub own_c2: &'a Proof,
    pub c4: &'a Proof,
    /// Exactly H dealer joins, in the accepted roster's order.
    pub nodes: &'a [Proof],
}

/// Expected values from authenticated C4/native planning and the selected C1/C5 key authority,
/// never copied from the candidate setup proof. This API does not establish that authority.
#[derive(Clone, Copy)]
pub struct ExpectedSetup<'a> {
    pub dealers: &'a [u32],
    pub threshold_keys: &'a [Field],
    pub dealer_batch: Field,
    pub sk_commitment: Field,
    pub key_bundle: Field,
}

/// Commitments only, not native keys or a C6 witness. Constructed only after contextual and
/// cryptographic verification of the recipient setup statement.
pub struct SetupCommitments {
    binding: [u128; 2],
    recipient: u32,
    dealers: Vec<u32>,
    threshold_keys: Vec<Field>,
    dealer_batch: Field,
    sk_commitment: Field,
    key_bundle: Field,
}

impl SetupCommitments {
    pub fn binding(&self) -> [u128; 2] {
        self.binding
    }

    pub fn recipient(&self) -> u32 {
        self.recipient
    }

    pub fn dealers(&self) -> &[u32] {
        &self.dealers
    }

    pub fn threshold_keys(&self) -> &[Field] {
        &self.threshold_keys
    }

    pub fn sk_commitment(&self) -> Field {
        self.sk_commitment
    }

    pub fn dealer_batch(&self) -> Field {
        self.dealer_batch
    }

    pub fn key_bundle(&self) -> Field {
        self.key_bundle
    }
}

pub(super) struct Keys {
    c0: VkArtifacts,
    c1: VkArtifacts,
    c2: VkArtifacts,
    c3: VkArtifacts,
    c3_group: Option<VkArtifacts>,
    c4: VkArtifacts,
    node: VkArtifacts,
}

impl Keys {
    pub(super) fn load(prover: &ZkProver, config: &Configs) -> Result<Self> {
        let directory = config
            .profile
            .artifacts_dir_for_committee(config.committee)?;
        let recursive = prover.circuits_dir(CircuitVariant::Recursive, &directory);
        let default = prover.circuits_dir(CircuitVariant::Default, &directory);
        Ok(Self {
            c0: vk::load_vk_artifacts(&recursive, CircuitName::PkBfv)?,
            c1: vk::load_vk_artifacts(&recursive, CircuitName::PkGeneration)?,
            c2: vk::load_vk_artifacts(&recursive, CircuitName::SkShareComputation)?,
            c3: vk::load_vk_artifacts(&recursive, CircuitName::ShareEncryption)?,
            c3_group: config
                .c3_group_rows()
                .map(|_| vk::load_vk_artifacts(&default, CircuitName::SynchronizedC3Group))
                .transpose()?,
            c4: vk::load_vk_artifacts(&recursive, CircuitName::DkgShareDecryption)?,
            node: vk::load_vk_artifacts(&default, CircuitName::NodeFold)?,
        })
    }

    pub(super) fn as_inputs(&self) -> VerificationKeys<'_> {
        fn key(vk: &VkArtifacts) -> VerificationKey<'_> {
            VerificationKey {
                fields: vk.verification_key_bytes.as_slice(),
                hash: vk.key_hash_bytes,
            }
        }
        VerificationKeys {
            c0: key(&self.c0),
            c1: key(&self.c1),
            c2: key(&self.c2),
            c3: key(&self.c3),
            c3_group: self.c3_group.as_ref().map(key),
            c4: key(&self.c4),
            node: key(&self.node),
        }
    }
}

pub(super) fn child(proof: &Proof) -> Child<'_> {
    Child {
        circuit: proof.circuit,
        proof: proof.data.as_ref(),
        public_signals: proof.public_signals.as_ref(),
    }
}

fn dealer_inputs(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    input: &DealerJoin<'_>,
) -> Result<provenance::DealerInputs> {
    let binding = context.binding(config)?;
    let keys = Keys::load(prover, config)?;
    Ok(provenance::dealer_inputs(
        config,
        binding,
        context.party_id,
        child(input.c1),
        child(input.c2),
        &input.c3.iter().map(child).collect::<Vec<_>>(),
        &keys.as_inputs(),
    )?)
}

/// Prepare a direct dealer witness. Small's final witness requires three local group proofs.
pub fn prepare_dealer(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    input: &DealerJoin<'_>,
) -> Result<Value> {
    Ok(dealer_inputs(prover, config, context, input)?.finish(&[])?)
}

pub fn prepare_recipient(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    input: &RecipientJoin<'_>,
) -> Result<Value> {
    let binding = context.binding(config)?;
    let keys = Keys::load(prover, config)?;
    Ok(provenance::recipient(
        config,
        binding,
        context.party_id,
        input.dealer_ids,
        child(input.c0),
        child(input.own_c2),
        child(input.c4),
        &input.nodes.iter().map(child).collect::<Vec<_>>(),
        &keys.as_inputs(),
    )?)
}

/// Owners of the ordered child rows already checked during statement preparation.
pub(super) struct PeerProofRows<'a> {
    pub parameter: &'static str,
    pub owners: &'a [u32],
    pub local_owner: u32,
}

fn check_child_proof_shapes(
    abi: &Abi,
    inputs: &InputMap,
    peers: Option<PeerProofRows<'_>>,
) -> Result<()> {
    let mut peer_error = None;
    for parameter in &abi.parameters {
        if !(parameter.name.ends_with("_proof") || parameter.name.ends_with("_proofs")) {
            continue;
        }
        let value = inputs
            .get(&parameter.name)
            .context("prepared witness is missing a child proof")?;
        if value.matches_abi(&parameter.typ) {
            continue;
        }
        if let (Some(peers), InputValue::Vec(rows), AbiType::Array { length, typ }) =
            (&peers, value, &parameter.typ)
        {
            if parameter.name == peers.parameter
                // Cardinality is independently fixed by the validated plan. A mismatch of the
                // outer dimension or a non-proof ABI element is a local artifact problem.
                && rows.len() == peers.owners.len()
                && *length as usize == rows.len()
                && matches!(typ.as_ref(), AbiType::Array { typ, .. } if matches!(typ.as_ref(), AbiType::Field))
                && rows.iter().zip(peers.owners).all(|(row, &owner)| {
                    owner != peers.local_owner || row.matches_abi(typ)
                })
            {
                peer_error = Some(&parameter.name);
                continue;
            }
        }
        // Use the loaded shape, but do not classify locally generated inputs as peer faults.
        anyhow::bail!(
            "local child {} does not match the selected circuit proof shape",
            parameter.name
        );
    }
    if let Some(name) = peer_error {
        return Err(e3_zk_witness::WitnessError::Other(format!(
            "{name} peer child does not match the selected circuit proof shape"
        ))
        .into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn loaded_shape_uses_the_local_row_and_canonical_fanout_to_classify_failures() {
    use serde_json::json;

    let check = |length: u32, local_owner: u32| {
        let circuit = CompiledCircuit::from_json(
            &json!({
                "bytecode": "",
                "abi": {
                    "parameters": [{
                        "name": "node_proofs", "visibility": "private",
                        "type": {
                            "kind": "array", "length": length,
                            "type": {"kind": "array", "length": 2, "type": {"kind": "field"}}
                        }
                    }],
                    "return_type": null,
                    "error_types": {}
                }
            })
            .to_string(),
        )
        .unwrap();
        let input = inputs_json_to_input_map(&json!({"node_proofs": [["1", "2"], ["3"]]})).unwrap();
        check_child_proof_shapes(
            &circuit.abi,
            &input,
            Some(PeerProofRows {
                parameter: "node_proofs",
                owners: &[0, 2],
                local_owner,
            }),
        )
        .map_err(|error| super::is_peer_fault(&error))
    };
    assert_eq!(check(2, 0), Err(true));
    assert_eq!(check(2, 2), Err(false));
    assert_eq!(check(3, 0), Err(false));
}

pub(super) fn prove(
    prover: &ZkProver,
    config: &Configs,
    circuit: CircuitName,
    input: Value,
    job: &str,
    variant: CircuitVariant,
    peers: Option<PeerProofRows<'_>>,
) -> Result<Proof> {
    let directory = config
        .profile
        .artifacts_dir_for_committee(config.committee)?;
    let path = prover
        .circuits_dir(variant, &directory)
        .join(circuit.dir_path())
        .join(format!("{}.json", circuit.as_str()));
    let compiled = CompiledCircuit::from_file(&path)?;
    let inputs = inputs_json_to_input_map(&input)?;
    check_child_proof_shapes(&compiled.abi, &inputs, peers)?;
    let witness = WitnessGenerator::new().generate_witness(&compiled, inputs)?;
    Ok(prover.generate_proof_with_variant(circuit, &witness, job, variant, &directory)?)
}

pub fn prove_dealer(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    input: &DealerJoin<'_>,
    job: &str,
) -> Result<Proof> {
    let prepared = dealer_inputs(prover, config, context, input)?;
    let mut groups = Vec::new();
    for group in prepared.groups() {
        groups.push(prove(
            prover,
            config,
            CircuitName::SynchronizedC3Group,
            group.inputs.clone(),
            job,
            CircuitVariant::Default,
            None,
        )?);
    }
    // A group proof or statement mismatch here is a local prover error, never a peer fault.
    let input = prepared
        .finish(&groups.iter().map(child).collect::<Vec<_>>())
        .map_err(|error| anyhow::anyhow!("local synchronized dealer inputs: {error}"))?;
    prove(
        prover,
        config,
        CircuitName::NodeFold,
        input,
        job,
        CircuitVariant::Default,
        None,
    )
}

pub fn prove_recipient(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    input: &RecipientJoin<'_>,
    job: &str,
) -> Result<Proof> {
    prove(
        prover,
        config,
        CircuitName::NodesFold,
        prepare_recipient(prover, config, context, input)?,
        job,
        CircuitVariant::Default,
        Some(PeerProofRows {
            parameter: "node_proofs",
            owners: input.dealer_ids,
            local_owner: context.party_id,
        }),
    )
}

/// What a dealer join must state, from the checking member's own verified inputs: the dealer's
/// native public-key share, its verified C2 statement and, for another dealer, the transport it
/// sent this member. Never values read from the join.
pub struct ExpectedDealer<'a> {
    pub threshold_key: Field,
    pub outgoing_root: Field,
    /// The dealer's C2 message commitments, recipient-major, threshold CRT-major.
    pub messages: &'a [Field],
    /// For another dealer: this member's slot, its C0 key commitment, and one ciphertext
    /// commitment per threshold CRT row of what the dealer sent it.
    pub recipient: Option<(u32, Field, &'a [Field])>,
}

/// Whether a dealer join is usable in this member's recipient join: its statement is the expected
/// one, its own transport slot is empty, and it verifies under the locally pinned dealer tree.
/// Errors are local failures (artifacts, processes), never the dealer's.
pub fn verify_dealer(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    expected: &ExpectedDealer<'_>,
    proof: &Proof,
    job: &str,
) -> Result<bool> {
    let binding = context.binding(config)?;
    let keys = Keys::load(prover, config)?;
    let tree = keys.as_inputs().dealer_tree()?;
    if proof.circuit != CircuitName::NodeFold {
        return Ok(false);
    }
    let Ok(public) = PublicSignals::decode(config, proof.circuit, &proof.public_signals) else {
        return Ok(false);
    };
    let l = config.threshold.moduli().len();
    let (Some(keys), Some(ciphertexts)) =
        (public.recipient_keys(), public.ciphertext_commitments())
    else {
        return Ok(false);
    };
    let slot = |party: u32| {
        let party = party as usize;
        keys.get(party)
            .zip(ciphertexts.get(party * l..(party + 1) * l))
    };
    let own_slot_empty = slot(context.party_id)
        .is_some_and(|(key, rows)| *key == [0; 32] && rows.iter().all(|row| *row == [0; 32]));
    let sent = expected.recipient.is_none_or(|(party, key, rows)| {
        slot(party).is_some_and(|(sent_key, sent_rows)| *sent_key == key && sent_rows == rows)
    });
    if public.tree_hash() != Some(tree)
        || public.binding() != Some(binding)
        || public.party_id() != Some(context.party_id)
        || public.pk_commitment() != Some(expected.threshold_key)
        || public.outgoing_root() != Some(expected.outgoing_root)
        || public.message_commitments() != Some(expected.messages)
        || !own_slot_empty
        || !sent
    {
        return Ok(false);
    }
    let directory = config
        .profile
        .artifacts_dir_for_committee(config.committee)?;
    Ok(prover.verify_fold_proof(proof, job, context.party_id as u64, &directory)?)
}

/// None means a rejected statement/proof; errors retain local context/artifact/process failures.
/// This API does not authorize an accusation or authenticate a caller-supplied roster.
pub fn verify_recipient(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    expected: &ExpectedSetup<'_>,
    proof: &Proof,
    job: &str,
) -> Result<Option<SetupCommitments>> {
    Ok(verify_recipient_result(prover, config, context, expected, proof, job)?.ok())
}

/// Preserve statement rejection separately from a completed cryptographic rejection for workers.
pub(super) enum Rejection {
    Expectations,
    Malformed,
    VerificationKey,
    Proof,
}

pub(super) fn verify_recipient_result(
    prover: &ZkProver,
    config: &Configs,
    context: &ProofContext,
    expected: &ExpectedSetup<'_>,
    proof: &Proof,
    job: &str,
) -> Result<std::result::Result<SetupCommitments, Rejection>> {
    let binding = context.binding(config)?;
    let keys = Keys::load(prover, config)?;
    let tree = keys.as_inputs().setup_tree()?;
    if proof.circuit != CircuitName::NodesFold {
        return Ok(Err(Rejection::Expectations));
    }
    let Ok(public) = PublicSignals::decode(config, proof.circuit, &proof.public_signals) else {
        return Ok(Err(Rejection::Malformed));
    };
    if public.tree_hash() != Some(tree) {
        return Ok(Err(Rejection::VerificationKey));
    }
    if public.binding() != Some(binding)
        || public.party_id() != Some(context.party_id)
        || public.dealers().as_deref() != Some(expected.dealers)
        || public.threshold_keys() != Some(expected.threshold_keys)
        || public.dealer_batch() != Some(expected.dealer_batch)
        || public.sk_commitment() != Some(expected.sk_commitment)
        || public.key_bundle() != Some(expected.key_bundle)
    {
        return Ok(Err(Rejection::Expectations));
    }
    let directory = config
        .profile
        .artifacts_dir_for_committee(config.committee)?;
    if !prover.verify_fold_proof(proof, job, context.party_id as u64, &directory)? {
        return Ok(Err(Rejection::Proof));
    }
    Ok(Ok(SetupCommitments {
        binding,
        recipient: context.party_id,
        dealers: expected.dealers.to_vec(),
        threshold_keys: public
            .threshold_keys()
            .context("missing setup threshold keys")?
            .to_vec(),
        dealer_batch: expected.dealer_batch,
        sk_commitment: public
            .sk_commitment()
            .context("missing setup SK commitment")?,
        key_bundle: public.key_bundle().context("missing setup key bundle")?,
    }))
}
