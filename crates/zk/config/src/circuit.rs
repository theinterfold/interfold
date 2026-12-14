// SPDX-License-Identifier: LGPL-3.0-only

//! Static circuit identity, prover variants, and public-signal layout selection.

use crate::{
    CircuitInputLayout, CircuitOutputLayout, DKG_SHARE_DECRYPTION_OUTPUTS, PK_AGGREGATION_OUTPUTS,
    PK_BFV_OUTPUTS, PK_GENERATION_OUTPUTS, SHARE_ENCRYPTION_INPUTS, SHARE_ENCRYPTION_OUTPUTS,
    THRESHOLD_SHARE_DECRYPTION_INPUTS, THRESHOLD_SHARE_DECRYPTION_OUTPUTS,
};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::{BfvDecryptionProtocol, BfvPreset, BfvProfile};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Circuit variants determine the hash oracle used for VK generation and proving.
///
/// - `Default`: poseidon/`noir-recursive-no-zk` — wrapper & fold proofs (no ZK blinding, efficient).
/// - `Recursive`: poseidon/`noir-recursive` — inner/base proofs fed into a wrapper (ZK blinding preserved).
/// - `Evm`: keccak/`evm` — on-chain EVM-verifiable proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum CircuitVariant {
    /// noir-recursive-no-zk: for wrapper & fold proofs — poseidon, no ZK blinding.
    #[default]
    Default,
    /// noir-recursive: for inner/base proofs — poseidon with ZK blinding.
    Recursive,
    /// evm: keccak-based for on-chain Solidity verification.
    Evm,
}

impl CircuitVariant {
    pub fn as_str(&self) -> &'static str {
        match self {
            CircuitVariant::Default => "default",
            CircuitVariant::Recursive => "recursive",
            CircuitVariant::Evm => "evm",
        }
    }

    /// Returns the bb verifier target flag value for this variant.
    pub fn verifier_target(&self) -> &'static str {
        match self {
            CircuitVariant::Default => "noir-recursive-no-zk",
            CircuitVariant::Recursive => "noir-recursive",
            CircuitVariant::Evm => "evm",
        }
    }
}

impl fmt::Display for CircuitVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Circuit identifiers for ZK proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CircuitName {
    /// BFV public key proof (C0).
    PkBfv,
    /// TrBFV public key share proof (C1).
    PkGeneration,
    /// Sk share computation inner proof (C2a, recursive).
    SkShareComputation,
    /// E_SM share computation inner proof (C2b, recursive).
    ESmShareComputation,
    /// Share encryption proof (C3).
    ShareEncryption,
    /// DKG share decryption proof (C4).
    DkgShareDecryption,
    /// Public key aggregation proof (C5).
    PkAggregation,
    /// Decryption share proof (C6).
    ThresholdShareDecryption,
    /// Decrypted shares aggregation proof (C7).
    DecryptedSharesAggregation,
    /// Retired sequential C3 fold; C3 runs over Chonk. Kept so stored encodings keep their indices.
    C3Fold,
    /// Retired `c3_fold` kernel. Kept so stored encodings keep their indices.
    C3FoldKernel,
    /// Retired sequential C6 fold; C6 runs over Chonk, and the C6 tree anchor keeps this name's
    /// artifact path. Kept so stored encodings keep their indices.
    C6Fold,
    /// Retired `c6_fold` kernel. Kept so stored encodings keep their indices.
    C6FoldKernel,
    /// Ad-hoc recursive aggregation: C2a + C2b.
    C2abFold,
    /// Ad-hoc: final sk C3 Chonk accumulator + final e_sm C3 Chonk accumulator.
    C3abFold,
    /// Ad-hoc: C4a + C4b.
    C4abFold,
    /// Per-node DKG fold (C0..C4 links).
    NodeFold,
    /// Sequential fold of `H` `node_fold` proofs (non-ZK) before `dkg_aggregator`.
    NodesFold,
    /// First step of a [`CircuitName::NodesFold`] chain: proves the first node proofs and starts the
    /// accumulator (same ABI; it verifies no accumulator).
    NodesFoldKernel,
    /// DKG aggregator (folded `node_fold` via `nodes_fold` + C5).
    DkgAggregator,
    /// Phase-7 decryption aggregator (the C6 Chonk root + C7).
    DecryptionAggregator,
    /// Chunked C2a: a chunk other than the last (non-ZK, verified by the final C2 circuit).
    SkShareComputationChain,
    /// Chunked C2a: the last chunk.
    SkShareComputationChainLast,
    /// Chunked C2b: a chunk other than the last.
    ESmShareComputationChain,
    /// Chunked C2b: the last chunk.
    ESmShareComputationChainLast,
    /// C3 Chonk stack app: verifies a batch of C3 proofs and writes their rows.
    C3ChonkApp,
    /// C3 Chonk stack kernel that verifies the app.
    C3ChonkInitKernel,
    /// C3 Chonk stack kernel that verifies the init kernel.
    C3ChonkTailKernel,
    /// C3 Chonk stack kernel that verifies the tail kernel and ends the stack.
    C3ChonkHidingKernel,
    /// Rollup proof of one C3 Chonk stack's Chonk proof.
    C3ChonkTube,
    /// Rollup proof merging a C3 Chonk accumulator or tube with a tube.
    C3ChonkAccumulate,
    /// C6 Chonk stack app: verifies a decryption's `T + 1` C6 proofs and writes their columns.
    C6ChonkApp,
    /// C6 Chonk stack kernel that verifies the app.
    C6ChonkInitKernel,
    /// C6 Chonk stack kernel that verifies the init kernel.
    C6ChonkTailKernel,
    /// C6 Chonk stack kernel that verifies the tail kernel and ends the stack.
    C6ChonkHidingKernel,
    /// Rollup proof of the C6 Chonk stack's Chonk proof.
    C6ChonkTube,
    /// Closes the C6 tube's IPA claim; the decryption aggregator verifies it.
    C6ChonkRoot,
    /// Chunked C4: CRT limb 0 (non-ZK, verified by the final C4 circuit).
    DkgShareDecryptionLimb0,
    /// Chunked C4: CRT limb 1.
    DkgShareDecryptionLimb1,
    /// Chunked C4: CRT limb 2.
    DkgShareDecryptionLimb2,
    /// Dealer-local proof of consecutive non-self C3 rows; never a signed or stored proof role.
    /// Insert new wire roles **before** this variant. Serde skips it when numbering variants for
    /// bincode deserialization, but counts it when serializing a later variant.
    #[serde(skip)]
    SynchronizedC3Group,
}

impl CircuitName {
    /// Private-input ZK C0–C4 leaves. C5 is a separate non-ZK public aggregation.
    pub const SYNCHRONIZED_DKG_LEAVES: [Self; 5] = [
        Self::PkBfv,
        Self::PkGeneration,
        Self::SkShareComputation,
        Self::ShareEncryption,
        Self::DkgShareDecryption,
    ];

    /// Disabled definitions, not an admitted or publishable protocol. Missing descendants never
    /// fall back to SS. NodeFold is the dealer join; NodesFold is the per-recipient setup join.
    pub const SYNCHRONIZED_DKG: [Self; 9] = [
        Self::PkBfv,
        Self::PkGeneration,
        Self::SkShareComputation,
        Self::ShareEncryption,
        Self::DkgShareDecryption,
        Self::NodeFold,
        Self::NodesFold,
        Self::PkAggregation,
        Self::DkgAggregator,
    ];

    pub const SYNCHRONIZED_DECRYPTION: [Self; 3] = [
        Self::ThresholdShareDecryption,
        Self::DecryptedSharesAggregation,
        Self::DecryptionAggregator,
    ];

    pub fn synchronized_definitions() -> impl Iterator<Item = Self> {
        Self::SYNCHRONIZED_DKG
            .into_iter()
            .chain(Self::SYNCHRONIZED_DECRYPTION)
    }

    pub fn synchronized_dkg(committee: CiphernodesCommitteeSize) -> Vec<Self> {
        let mut roles = Self::SYNCHRONIZED_DKG.to_vec();
        if crate::synchronized::c3_group_recipients(committee).is_some() {
            roles.insert(
                Self::SYNCHRONIZED_DKG_LEAVES.len(),
                Self::SynchronizedC3Group,
            );
        }
        roles
    }

    /// Synchronized proof targets are independent of SS folding and Chonk variants.
    pub fn synchronized_variant(self) -> Option<CircuitVariant> {
        match self {
            Self::DkgAggregator | Self::DecryptionAggregator => Some(CircuitVariant::Evm),
            Self::NodeFold | Self::NodesFold | Self::PkAggregation | Self::SynchronizedC3Group => {
                Some(CircuitVariant::Default)
            }
            role if Self::synchronized_definitions().any(|r| r == role) => {
                Some(CircuitVariant::Recursive)
            }
            _ => None,
        }
    }

    pub fn source_path(&self, profile: BfvProfile) -> Option<String> {
        match profile.protocol() {
            _ if *self == Self::SynchronizedC3Group => None,
            BfvDecryptionProtocol::SecretShared => Some(self.dir_path()),
            BfvDecryptionProtocol::Synchronized
                if Self::synchronized_definitions().any(|c| c == *self) =>
            {
                // The outer entry points use committee dimensions; other entries use the
                // selected BFV pair. Request builds render the exact profile ID into that module.
                let tree = if profile.threshold_preset() == BfvPreset::SecureThreshold8192
                    && !matches!(self, Self::DecryptionAggregator | Self::DkgAggregator)
                {
                    "synchronized_secure"
                } else {
                    "synchronized"
                };
                Some(format!("{tree}/{}", self.dir_path()))
            }
            BfvDecryptionProtocol::Synchronized => None,
        }
    }

    /// Grouped dealer entry points depend on the exact number of non-self recipients.
    pub fn source_path_for_committee(
        &self,
        profile: BfvProfile,
        committee: CiphernodesCommitteeSize,
    ) -> Option<String> {
        if profile.protocol() == BfvDecryptionProtocol::Synchronized
            && crate::synchronized::c3_group_recipients(committee).is_some()
            && matches!(self, Self::SynchronizedC3Group | Self::NodeFold)
        {
            return Some(format!("synchronized/{committee}/{}", self.dir_path()));
        }
        self.source_path(profile)
    }

    pub fn output_layout_for_profile(&self, profile: BfvProfile) -> Option<CircuitOutputLayout> {
        self.source_path(profile)?;
        Some(match (profile.protocol(), self) {
            (BfvDecryptionProtocol::Synchronized, Self::PkGeneration) => {
                CircuitOutputLayout::Fixed {
                    fields: &[
                        crate::OutputField {
                            name: "sk_commitment",
                        },
                        crate::OutputField {
                            name: "pk_commitment",
                        },
                    ],
                }
            }
            (BfvDecryptionProtocol::Synchronized, Self::DkgShareDecryption) => {
                CircuitOutputLayout::Fixed {
                    fields: &[
                        crate::OutputField {
                            name: "sk_commitment",
                        },
                        crate::OutputField {
                            name: "key_bundle_commitment",
                        },
                    ],
                }
            }
            (BfvDecryptionProtocol::Synchronized, Self::ThresholdShareDecryption) => {
                CircuitOutputLayout::Fixed {
                    fields: &[
                        crate::OutputField {
                            name: "d_commitment",
                        },
                        crate::OutputField {
                            name: "c0_commitment",
                        },
                    ],
                }
            }
            (
                BfvDecryptionProtocol::Synchronized,
                Self::NodeFold | Self::NodesFold | Self::DkgAggregator,
            ) => CircuitOutputLayout::Dynamic,
            _ => self.output_layout(),
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CircuitName::PkBfv => "pk",
            CircuitName::PkGeneration => "pk_generation",
            CircuitName::SkShareComputation => "sk_share_computation",
            CircuitName::ESmShareComputation => "e_sm_share_computation",
            CircuitName::ShareEncryption => "share_encryption",
            CircuitName::DkgShareDecryption => "share_decryption",
            CircuitName::PkAggregation => "pk_aggregation",
            CircuitName::ThresholdShareDecryption => "share_decryption",
            CircuitName::DecryptedSharesAggregation => "decrypted_shares_aggregation",
            CircuitName::C3Fold => "c3_fold",
            CircuitName::C3FoldKernel => "c3_fold_kernel",
            CircuitName::C6Fold => "c6_fold",
            CircuitName::C6FoldKernel => "c6_fold_kernel",
            CircuitName::C2abFold => "c2ab_fold",
            CircuitName::C3abFold => "c3ab_fold",
            CircuitName::C4abFold => "c4ab_fold",
            CircuitName::NodeFold => "node_fold",
            CircuitName::NodesFold => "nodes_fold",
            CircuitName::NodesFoldKernel => "nodes_fold_kernel",
            CircuitName::DkgAggregator => "dkg_aggregator",
            CircuitName::DecryptionAggregator => "decryption_aggregator",
            CircuitName::SkShareComputationChain => "sk_share_computation_chain",
            CircuitName::SkShareComputationChainLast => "sk_share_computation_chain_last",
            CircuitName::ESmShareComputationChain => "e_sm_share_computation_chain",
            CircuitName::ESmShareComputationChainLast => "e_sm_share_computation_chain_last",
            CircuitName::C3ChonkApp => "c3_chonk_app",
            CircuitName::C3ChonkInitKernel => "c3_chonk_init_kernel",
            CircuitName::C3ChonkTailKernel => "c3_chonk_tail_kernel",
            CircuitName::C3ChonkHidingKernel => "c3_chonk_hiding_kernel",
            CircuitName::C3ChonkTube => "c3_chonk_tube",
            CircuitName::C3ChonkAccumulate => "c3_chonk_accumulate",
            CircuitName::C6ChonkApp => "c6_chonk_app",
            CircuitName::C6ChonkInitKernel => "c6_chonk_init_kernel",
            CircuitName::C6ChonkTailKernel => "c6_chonk_tail_kernel",
            CircuitName::C6ChonkHidingKernel => "c6_chonk_hiding_kernel",
            CircuitName::C6ChonkTube => "c6_chonk_tube",
            CircuitName::C6ChonkRoot => "c6_chonk_root",
            CircuitName::DkgShareDecryptionLimb0 => "share_decryption_limb_0",
            CircuitName::DkgShareDecryptionLimb1 => "share_decryption_limb_1",
            CircuitName::DkgShareDecryptionLimb2 => "share_decryption_limb_2",
            CircuitName::SynchronizedC3Group => "c3_group",
        }
    }

    pub fn group(&self) -> &'static str {
        match self {
            CircuitName::PkBfv => "dkg",
            CircuitName::SkShareComputation => "dkg",
            CircuitName::ESmShareComputation => "dkg",
            CircuitName::SkShareComputationChain
            | CircuitName::SkShareComputationChainLast
            | CircuitName::ESmShareComputationChain
            | CircuitName::ESmShareComputationChainLast => "dkg",
            CircuitName::ShareEncryption => "dkg",
            CircuitName::DkgShareDecryption
            | CircuitName::DkgShareDecryptionLimb0
            | CircuitName::DkgShareDecryptionLimb1
            | CircuitName::DkgShareDecryptionLimb2 => "dkg",
            CircuitName::PkGeneration => "threshold",
            CircuitName::ThresholdShareDecryption => "threshold",
            CircuitName::PkAggregation => "threshold",
            CircuitName::DecryptedSharesAggregation => "threshold",
            CircuitName::C3ChonkApp
            | CircuitName::C3ChonkInitKernel
            | CircuitName::C3ChonkTailKernel
            | CircuitName::C3ChonkHidingKernel
            | CircuitName::C6ChonkApp
            | CircuitName::C6ChonkInitKernel
            | CircuitName::C6ChonkTailKernel
            | CircuitName::C6ChonkHidingKernel => "chonk",
            CircuitName::C3Fold
            | CircuitName::SynchronizedC3Group
            | CircuitName::C3FoldKernel
            | CircuitName::C6Fold
            | CircuitName::C6FoldKernel
            | CircuitName::C2abFold
            | CircuitName::C3abFold
            | CircuitName::C4abFold
            | CircuitName::NodeFold
            | CircuitName::NodesFold
            | CircuitName::NodesFoldKernel
            | CircuitName::DkgAggregator
            | CircuitName::DecryptionAggregator
            | CircuitName::C3ChonkTube
            | CircuitName::C3ChonkAccumulate
            | CircuitName::C6ChonkTube
            | CircuitName::C6ChonkRoot => "recursive_aggregation",
        }
    }

    pub fn dir_path(&self) -> String {
        format!("{}/{}", self.group(), self.as_str())
    }

    /// Public output (return value) layout for this circuit.
    pub fn output_layout(&self) -> CircuitOutputLayout {
        match self {
            CircuitName::PkBfv => CircuitOutputLayout::Fixed {
                fields: PK_BFV_OUTPUTS,
            },
            CircuitName::PkGeneration => CircuitOutputLayout::Fixed {
                fields: PK_GENERATION_OUTPUTS,
            },
            CircuitName::SkShareComputation | CircuitName::ESmShareComputation => {
                CircuitOutputLayout::Dynamic
            }
            CircuitName::DkgShareDecryption => CircuitOutputLayout::Fixed {
                fields: DKG_SHARE_DECRYPTION_OUTPUTS,
            },
            CircuitName::PkAggregation => CircuitOutputLayout::Fixed {
                fields: PK_AGGREGATION_OUTPUTS,
            },
            CircuitName::ThresholdShareDecryption => CircuitOutputLayout::Fixed {
                fields: THRESHOLD_SHARE_DECRYPTION_OUTPUTS,
            },
            CircuitName::ShareEncryption => CircuitOutputLayout::Fixed {
                fields: SHARE_ENCRYPTION_OUTPUTS,
            },
            CircuitName::DecryptedSharesAggregation => CircuitOutputLayout::None,
            CircuitName::SynchronizedC3Group
            | CircuitName::C3Fold
            | CircuitName::C3FoldKernel
            | CircuitName::C6Fold
            | CircuitName::C6FoldKernel
            | CircuitName::C2abFold
            | CircuitName::C3abFold
            | CircuitName::C4abFold
            | CircuitName::NodeFold
            | CircuitName::NodesFold
            | CircuitName::NodesFoldKernel
            | CircuitName::DkgAggregator
            | CircuitName::DecryptionAggregator
            | CircuitName::SkShareComputationChain
            | CircuitName::SkShareComputationChainLast
            | CircuitName::ESmShareComputationChain
            | CircuitName::ESmShareComputationChainLast
            | CircuitName::C3ChonkApp
            | CircuitName::C3ChonkInitKernel
            | CircuitName::C3ChonkTailKernel
            | CircuitName::C3ChonkHidingKernel
            | CircuitName::C3ChonkTube
            | CircuitName::C3ChonkAccumulate
            | CircuitName::C6ChonkApp
            | CircuitName::C6ChonkInitKernel
            | CircuitName::C6ChonkTailKernel
            | CircuitName::C6ChonkHidingKernel
            | CircuitName::C6ChonkTube
            | CircuitName::C6ChonkRoot
            | CircuitName::DkgShareDecryptionLimb0
            | CircuitName::DkgShareDecryptionLimb1
            | CircuitName::DkgShareDecryptionLimb2 => CircuitOutputLayout::None,
        }
    }

    /// Public input layout for C3 and C6 circuits (fields at the start of public_signals).
    pub fn input_layout(&self) -> CircuitInputLayout {
        match self {
            CircuitName::ShareEncryption => CircuitInputLayout::Fixed {
                fields: SHARE_ENCRYPTION_INPUTS,
            },
            CircuitName::ThresholdShareDecryption => CircuitInputLayout::Fixed {
                fields: THRESHOLD_SHARE_DECRYPTION_INPUTS,
            },
            _ => CircuitInputLayout::None,
        }
    }
}

impl fmt::Display for CircuitName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.dir_path())
    }
}
