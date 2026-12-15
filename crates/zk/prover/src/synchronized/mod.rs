// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Proofs of the synchronized DKG: its leaf circuits, the dealer and recipient joins, and the key
//! publication. Callers admit the profile and authenticate the setup, the roster and every child
//! proof; these functions check statements and prove.

pub mod decryption;
pub mod provenance;
pub mod publication;

use crate::{circuits::utils::inputs_json_to_input_map, Provable, ZkError};
use alloy::primitives::B256;
use anyhow::{ensure, Result};
use e3_zk_config::{synchronized::Configs, CircuitName};
use e3_zk_witness::synchronized::{pk_generation, share_computation, share_decryption};

/// Who proves, under which setup: the setup binding every synchronized statement carries, as two
/// 128-bit limbs, and the prover's committee slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofContext {
    pub binding: [u128; 2],
    pub party_id: u32,
}

impl ProofContext {
    /// `binding` is the setup hash, `DkgSetupContext::hash`.
    pub fn new(binding: B256, party_id: u32) -> Self {
        let limb = |bytes: &[u8]| u128::from_be_bytes(bytes.try_into().expect("16-byte limb"));
        Self {
            binding: [limb(&binding[..16]), limb(&binding[16..])],
            party_id,
        }
    }

    /// The binding, once the prover's slot is in `config`'s committee.
    pub fn binding(&self, config: &Configs) -> Result<[u128; 2]> {
        ensure!(
            (self.party_id as usize) < config.committee.values().n,
            "the prover's slot is outside the committee"
        );
        Ok(self.binding)
    }

    /// The same setup, proved by another slot.
    pub fn for_party(self, party_id: u32) -> Self {
        Self { party_id, ..self }
    }
}

/// Whether `error`, from preparing or proving a statement over a peer's input, is that input's
/// fault: its witness is invalid. Anything else, its own verification keys included, is this
/// node's.
pub fn is_peer_fault(error: &anyhow::Error) -> bool {
    use e3_zk_witness::WitnessError;
    error
        .downcast_ref::<WitnessError>()
        .is_some_and(|error| !matches!(error, WitnessError::VerificationKey(_)))
}

/// C1 under the synchronized statement.
pub struct PkGenerationCircuit;
impl Provable for PkGenerationCircuit {
    type Config = Configs;
    type Input = pk_generation::Inputs;
    fn circuit(&self) -> CircuitName {
        CircuitName::PkGeneration
    }
    fn build_inputs(
        &self,
        _: &Configs,
        input: &Self::Input,
    ) -> Result<noirc_abi::InputMap, ZkError> {
        inputs_json_to_input_map(&input.to_json())
    }
}

/// C2 under the synchronized statement: one circuit, no smudging noise.
pub struct ShareComputationCircuit;
impl Provable for ShareComputationCircuit {
    type Config = Configs;
    type Input = share_computation::Inputs;
    fn circuit(&self) -> CircuitName {
        CircuitName::SkShareComputation
    }
    fn build_inputs(
        &self,
        _: &Configs,
        input: &Self::Input,
    ) -> Result<noirc_abi::InputMap, ZkError> {
        inputs_json_to_input_map(&input.to_json())
    }
}

/// C4 under the synchronized statement.
pub struct ShareDecryptionCircuit;
impl Provable for ShareDecryptionCircuit {
    type Config = Configs;
    type Input = share_decryption::Inputs;
    fn circuit(&self) -> CircuitName {
        CircuitName::DkgShareDecryption
    }
    fn build_inputs(
        &self,
        _: &Configs,
        input: &Self::Input,
    ) -> Result<noirc_abi::InputMap, ZkError> {
        inputs_json_to_input_map(&input.to_json())
    }
}
