// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

mod backend;
mod chonk;
mod circuits;
mod config;
mod error;
mod node_fold_public;
mod proof;
mod prover;
pub mod test_utils;
mod traits;
mod witness;

pub use backend::{BBPath, SetupStatus, ZkBackend};
pub use circuits::aggregation::c2_chain::{final_circuit_inputs, ChunkCircuits};
pub use circuits::aggregation::c3_chonk::generate_c3_chonk_chain;
pub use circuits::aggregation::c4_chain::{final_share_decryption_inputs, LimbCircuits};
pub use circuits::aggregation::c6_chonk::generate_c6_chonk_root;
pub use circuits::aggregation::chain_keys::chunk_circuits;
pub use circuits::aggregation::node_dkg_fold::{
    prove_decryption_aggregation_jobs, prove_dkg_aggregation, prove_node_dkg_fold,
    DecryptionAggregationJob, DkgAggregationInput, FoldProveStepTiming, NodeDkgFoldInput,
    NodeDkgFoldProveResult,
};
pub use circuits::aggregation::nodes_fold_accumulator::{
    generate_nodes_fold_step, generate_sequential_nodes_fold, nodes_fold_step_len,
    NODES_FOLD_LEAVES,
};
pub use circuits::dkg::pk::PkCircuit;
pub use circuits::dkg::share_computation::ShareComputationCircuit;
pub use circuits::dkg::share_decryption::ShareDecryptionCircuit as DkgShareDecryptionCircuit;
pub use circuits::dkg::share_encryption::ShareEncryptionCircuit;
pub use circuits::threshold::decrypted_shares_aggregation::DecryptedSharesAggregationCircuit;
pub use circuits::threshold::pk_aggregation::PkAggregationCircuit;
pub use circuits::threshold::pk_generation::PkGenerationCircuit;
pub use circuits::threshold::share_decryption::ShareDecryptionCircuit as ThresholdShareDecryptionCircuit;
pub use circuits::utils::inputs_json_to_input_map;
pub use config::{verify_checksum, BbTarget, CircuitInfo, VersionInfo, ZkConfig};
pub use e3_zk_config::{CircuitName, CircuitVariant};
pub use error::ZkError;
pub use node_fold_public::extract_node_fold_agg_commits;
pub use proof::{DkgFoldAggCommits, Proof};
pub use prover::{Cancel, ZkProver};
pub use traits::Provable;
pub use witness::{input_map, CompiledCircuit, WitnessGenerator};
mod retained_journal;
pub mod synchronized;
