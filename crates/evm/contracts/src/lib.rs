// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Shared, minimal Solidity ABI definitions for Interfold contracts.
//!
//! Instead of bundling full contract ABIs from JSON artifacts, this module
//! defines the functions, events, errors, and structs used by Rust consumers.
//! Confirmation, retry, provider configuration, and recovery belong to callers.
//!
//! All contract types (interfaces, enums) are replaced with their ABI-level
//! counterparts: `address` for contract types, `uint8` for enums.

use alloy_sol_types::sol;

pub mod decryption_errors;
pub mod enums;
pub use enums::{CommitteeSize, E3Stage, FailureReason};
pub mod token;
pub use token::{IERC20Metadata, IInterfoldTicketToken};
pub mod synchronized_dkg;
pub use synchronized_dkg::ISynchronizedDkgPublication;

/// ABI views used to decode already-stored raw observations. If a live admission layout changes,
/// retain its old definition here rather than changing the decoder for existing journals.
pub mod legacy {
    pub use crate::IBondingRegistry::{
        AdmissionPolicy as StoredAdmissionPolicy, AdmissionPolicyUpdated, AdmissionStarted,
    };
}

#[cfg(test)]
mod abi_consistency;

// ── IInterfold ───────────────────────────────────────────────────────────────

sol! {
    #[sol(rpc, abi)]
    #[derive(Debug)]
    interface IInterfold {
        struct E3 {
            uint256 seed;
            uint8 committeeSize;
            uint256 requestBlock;
            uint256[2] inputWindow;
            bytes32 encryptionSchemeId;
            address e3Program;
            uint8 paramSet;
            bytes customParams;
            address decryptionVerifier;
            address pkVerifier;
            bytes32 committeePublicKey;
            bytes32 ciphertextOutput;
            bytes plaintextOutput;
            address requester;
            bytes32 ciphertextCommitment;
        }

        struct E3Deadlines {
            uint256 dkgDeadline;
            uint256 computeDeadline;
            uint256 decryptionDeadline;
        }

        struct E3TimeoutConfig {
            uint256 dkgWindow;
            uint256 computeWindow;
            uint256 decryptionWindow;
        }

        struct E3RequestParams {
            uint8 committeeSize;
            uint256[2] inputWindow;
            address e3Program;
            uint8 paramSet;
            bytes computeProviderParams;
            bytes customParams;
            address expectedFeeToken;
            bytes32 expectedCryptoConfigId;
            uint256 maxFee;
        }

        struct CiphertextOutputReference {
            bytes32 contentHash;
            bytes32 ciphertextCommitment;
            bytes computeProof;
            bytes availabilityProof;
        }

        // ── Write functions ─────────────────────────────────────────────────
        function request(E3RequestParams calldata requestParams) external returns (uint256 e3Id, E3 memory e3);
        function registerE3Program(address e3Program) external;
        function publishCiphertextOutput(uint256 e3Id, bytes calldata encodedOutputReference) external;
        function publishPlaintextOutput(
            uint256 e3Id,
            bytes calldata plaintextOutput,
            bytes calldata proof
        ) external returns (bool success);

        function processE3Failure(uint256 e3Id) external;

        function markE3Failed(uint256 e3Id) external returns (uint8 reason);

        // ── View functions ──────────────────────────────────────────────────
        function nexte3Id() external view returns (uint256);
        function e3Programs(address e3Program) external view returns (bool);
        function paramSetRegistry(uint8 paramSet) external view returns (bytes memory);
        function getE3Quote(E3RequestParams calldata requestParams) external view returns (uint256);
        function getRequester(uint256 e3Id) external view returns (address);
        function getTimeoutConfig() external view returns (E3TimeoutConfig memory);
        function feeToken() external view returns (address);
        function activeCryptoConfigId() external pure returns (bytes32);
        function e3CryptoConfigIds(uint256 e3Id) external view returns (bytes32);

        function getE3(uint256 e3Id) external view returns (E3 memory e3);

        function getE3Stage(uint256 e3Id) external view returns (uint8 stage);

        function getFailureReason(uint256 e3Id) external view returns (uint8 reason);

        function getDeadlines(uint256 e3Id) external view returns (E3Deadlines memory deadlines);

        function getE3TimeoutConfig(
            uint256 e3Id
        ) external view returns (E3TimeoutConfig memory config);

        function getE3LifecycleDeadline(uint256 e3Id) external view returns (uint256 deadline);

        function checkFailureCondition(
            uint256 e3Id
        ) external view returns (bool canFail, uint8 reason);

        function markFailedGracePeriod() external view returns (uint256);

        function nodeReleaseRegistry() external view returns (address);
        function bondingRegistry() external view returns (address);
        function ciphernodeRegistry() external view returns (address);
        function slashingManager() external view returns (address);

        // ── Events ──────────────────────────────────────────────────────────
        event E3Requested(uint256 e3Id, E3 e3, bytes32 indexed cryptoConfigId);
        event InputPublished(uint256 indexed e3Id, bytes data, uint256 inputHash, uint256 index);
        event CiphertextOutputPublished(uint256 indexed e3Id, bytes ciphertextOutput, bytes32 ciphertextCommitment);
        event CiphertextOutputReferencePublished(
            uint256 indexed e3Id,
            bytes32 contentHash,
            bytes32 ciphertextCommitment,
            uint32 availabilityBlock,
            uint128 availabilityLeafIndex
        );
        event PlaintextOutputPublished(uint256 indexed e3Id, bytes plaintextOutput, bytes proof);
        event RewardsDistributed(uint256 indexed e3Id, address[] nodes, uint256[] amounts);
        event RewardCredited(uint256 indexed e3Id, address indexed account, address indexed token, uint256 amount);
        event RewardClaimed(uint256 indexed e3Id, address indexed account, address indexed token, uint256 amount);
        event E3Failed(uint256 indexed e3Id, uint8 failedAtStage, uint8 reason);
        event E3StageChanged(uint256 indexed e3Id, uint8 previousStage, uint8 newStage);
        event SlashingManagerSet(address indexed slashingManager);
        event E3FailureProcessed(uint256 indexed e3Id, uint256 paymentAmount, uint256 honestNodeCount);
        event CommitteeFinalized(uint256 indexed e3Id);

        // ── Errors (only those our called functions can revert with) ────────
        error CiphertextOutputNotPublished(uint256 e3Id);
        error PlaintextOutputAlreadyPublished(uint256 e3Id);
        error E3DoesNotExist(uint256 e3Id);
        error InvalidStage(uint256 e3Id, uint8 expected, uint8 actual);
        error ProofRequired();
        error InvalidOutput(bytes output);
        error E3NotFailed(uint256 e3Id);
        error NoPaymentToRefund(uint256 e3Id);
        error FailureConditionNotMet(uint256 e3Id);
        error E3AlreadyFailed(uint256 e3Id);
        error E3AlreadyComplete(uint256 e3Id);
        error MarkE3FailedInGracePeriod(uint256 e3Id, uint256 gracePeriodEnds);
        error DKGDeadlinePassed(uint256 e3Id, uint256 deadline);
        error CommitteeDutiesCompleted(uint256 e3Id, uint256 expiration);
        // Declared by IE3RefundManager. `processE3Failure` forwards it unchanged.
        error SettlementBlocked();
    }
}

// ── INodeReleaseRegistry ───────────────────────────────────────────────────

sol! {
    #[sol(rpc, abi)]
    #[derive(Debug)]
    interface INodeReleaseRegistry {
        struct OperatorNodeRelease {
            bytes32 releaseId;
            uint32 protocolVersion;
            uint32 nodeGeneration;
        }

        function acknowledgeNodeRelease(bytes32 releaseId, uint32 protocolVersion, uint32 nodeGeneration) external;
        function requiredProtocolVersion() external view returns (uint32);
        function requiredNodeGeneration() external view returns (uint32);
        function operatorNodeRelease(address operator) external view returns (OperatorNodeRelease memory);
        function bondingRegistry() external view returns (address);
        function ciphernodeRegistry() external view returns (address);
    }
}

// ── ISlashingManager ────────────────────────────────────────────────────────

sol! {
    #[sol(rpc, abi)]
    #[derive(Debug)]
    interface ISlashingManager {
        struct SlashPolicy {
            uint256 ticketPenalty;
            uint256 ciphernodeBondPenalty;
            bool requiresProof;
            address proofVerifier;
            bool banNode;
            uint256 appealWindow;
            bool enabled;
            bool affectsCommittee;
            uint8 failureReason;
        }

        // ── Write functions ─────────────────────────────────────────────────
        function proposeSlash(
            uint256 e3Id,
            address operator,
            bytes calldata proof
        ) external returns (uint256 proposalId);

        function proposeSlashByDkgParty(
            uint256 e3Id,
            uint256 partyId,
            bytes calldata proof
        ) external returns (uint256 proposalId);

        // ── View functions ──────────────────────────────────────────────────
        function ciphernodeRegistry() external view returns (address);

        function getSlashPolicy(bytes32 reason) external view returns (SlashPolicy memory policy);

        // ── Events ──────────────────────────────────────────────────────────
        event E3DependenciesReleased(uint256 indexed e3Id);
        event SlashExecuted(
            uint256 indexed proposalId,
            uint256 e3Id,
            address indexed operator,
            bytes32 indexed reason,
            uint256 ticketAmount,
            uint256 ciphernodeBondAmount,
            bool executed,
            uint8 lane
        );

        // ── Errors (only those our called functions can revert with) ────────
        error OperatorNotInCommittee();
        error VoterNotInCommittee();
        error DuplicateEvidence();
        error InsufficientAttestations();
        error InvalidVoteSignature();
        error SignatureExpired();
        error DuplicateVoter();
        error VoterIsAccused();
        error EquivocationDetected();
        error ChainIdMismatch();
        error PartyIdNotInDkgAnchors();
        error ProofRequired();
        error InvalidProof();
        error Unauthorized();
        error ZeroAddress();
        error InvalidAccusationWindow();
        error AccusationIssuedInFuture();
        error SlashSubmissionDeadlinePassed();
        error SlashReasonDisabled();
        error AccusationSlashingDisabled();
    }
}

// ── ICiphernodeRegistry ────────────────────────────────────────────────────

sol! {
    #[sol(rpc, abi)]
    #[derive(Debug)]
    interface ICiphernodeRegistry {
        // ── Write functions ─────────────────────────────────────────────────
        function submitTicket(uint256 e3Id, uint256 ticketNumber) external;

        function finalizeCommittee(uint256 e3Id) external returns (bool success);

        function publishCommittee(
            uint256 e3Id,
            bytes32 pkCommitment,
            bytes calldata proof,
            bytes calldata dkgAttestationBundle
        ) external;

        function publishCommitteePublicKey(
            uint256 e3Id,
            bytes32 candidateHash,
            uint16 chunkIndex,
            uint16 chunkCount,
            uint32 totalLength,
            bytes calldata chunk
        ) external;

        // ── View functions ──────────────────────────────────────────────────
        function isOpen(uint256 e3Id) external view returns (bool);

        function committeeThresholdMet(uint256 e3Id) external view returns (bool);

        function getCommitteeDeadline(uint256 e3Id) external view returns (uint256);

        function committeePublicKey(uint256 e3Id) external view returns (bytes32 publicKeyHash);

        function getDkgAnchors(
            uint256 e3Id
        )
            external
            view
            returns (
                uint256[] memory partyIds,
                bytes32[] memory skAggCommits,
                bytes32[] memory esmAggCommits
            );

        function canonicalCommitteeNodeAt(
            uint256 e3Id,
            uint256 partyId
        ) external view returns (address);

        function getActiveCommitteeNodes(
            uint256 e3Id
        ) external view returns (address[] memory nodes, uint256[] memory scores);

        function isCommitteeMember(uint256 e3Id, address node) external view returns (bool);

        function isCommitteeMemberActive(
            uint256 e3Id,
            address node
        ) external view returns (bool);

        function dkgFoldAttestationVerifier() external view returns (address);

        function accusationVoteValidity() external view returns (uint256);

        function numCiphernodes() external view returns (uint256);

        function randomnessProvider() external view returns (address);

        function sortitionSeed(
            uint256 e3Id
        ) external view returns (bool ready, uint256 seed);

        function getSortitionRequest(
            uint256 e3Id
        )
            external
            view
            returns (
                uint32[2] memory threshold,
                uint256 requestBlock,
                uint256 committeeDeadline,
                uint256 ticketPrice
            );

        // ── Events ──────────────────────────────────────────────────────────
        event CiphernodeAdded(
            address indexed node,
            uint256 index,
            uint256 numNodes,
            uint256 size
        );

        event CiphernodeRemoved(
            address indexed node,
            uint256 index,
            uint256 numNodes,
            uint256 size
        );

        event CommitteeRequested(
            uint256 indexed e3Id,
            uint256 entropyBlock,
            uint32[2] threshold,
            uint256 requestBlock,
            uint256 committeeDeadline,
            uint256 ticketPrice
        );

        event CommitteeRandomnessRequested(
            uint256 indexed e3Id,
            uint256 indexed requestId,
            address indexed provider,
            uint256 randomnessDeadline
        );

        event RandomnessProviderSet(address indexed randomnessProvider);

        event RandomnessCircuitBreakerTripped(
            uint256 indexed e3Id,
            uint256 indexed requestId,
            address indexed randomnessProvider
        );

        event RandomnessRequestTimeoutSet(uint256 randomnessRequestTimeout);

        event CommitteeBondOwnerCapEnabled(uint256 indexed e3Id);
        event AccusationVoteValiditySet(uint256 accusationVoteValidity);
        event SortitionCommitteeFinalized(
            uint256 indexed e3Id,
            address[] committee,
            uint256[] scores
        );

        event DkgFoldAttestationContextEstablished(
            uint256 indexed e3Id,
            address indexed registry,
            address indexed dkgFoldAttestationVerifier
        );

        event CommitteeFormationFailed(
            uint256 indexed e3Id,
            uint256 nodesSubmitted,
            uint256 thresholdRequired
        );

        event CommitteeProofPublished(
            uint256 indexed e3Id,
            address[] nodes,
            bytes32 pkCommitment,
            bytes proof
        );

        event CommitteePublished(
            uint256 indexed e3Id,
            address[] nodes,
            bytes publicKey,
            bytes32 pkCommitment,
            bytes proof
        );

        event CommitteePublicKeyChunkPublished(
            uint256 indexed e3Id,
            address indexed publisher,
            bytes32 indexed candidateHash,
            address[] nodes,
            bytes32 pkCommitment,
            uint16 chunkIndex,
            uint16 chunkCount,
            uint32 totalLength,
            bytes chunk
        );

        event CommitteeActivationChanged(uint256 indexed e3Id, bool active);

        event CommitteeViabilityUpdated(
            uint256 indexed e3Id,
            uint256 activeCount,
            uint256 thresholdM,
            bool viable
        );

        event TicketSubmitted(
            uint256 indexed e3Id,
            address indexed node,
            uint256 ticketId,
            uint256 score
        );

        event CommitteeMemberExpelled(
            uint256 indexed e3Id,
            address indexed node,
            bytes32 reason,
            uint256 activeCountAfter
        );

        // ── Errors (only those our called functions can revert with) ────────
        error CommitteeNotRequested();
        error CommitteeAlreadyFinalized();
        error CommitteeNotFinalized();
        error CommitteeNotPublished();
        error CommitteeAlreadyPublished();
        error SubmissionWindowClosed();
        error SubmissionWindowNotClosed();
        error SortitionSeedUnavailable(uint256 e3Id, uint256 requestId);
        error ThresholdNotMet();
        error NodeAlreadySubmitted();
        error CommitteeDeadlineReached();
        error InvalidTicketNumber();
        error NodeNotEligible();
        error PkCommitmentRequired();
        error DkgProofRequired();
        error InvalidDkgProof();
        error FoldAttestationsRequired();
        error FoldAttestationVerifierNotSet();
        error InvalidFoldAttestation();
        error PartyIdNotInProof();
        error AttestationBindingCountMismatch();
        error PartyIdOutOfBounds(uint256 partyId, uint256 committeeSize);
        error InvalidProof();
        error InvalidPublicInputsLength();
        error VkHashMismatch();
        error PkCommitmentMismatch();
        error DomainBindingMismatch();
        error InvalidPublicKeyLength(uint256 supplied, uint256 maximum);
        error InvalidPublicKeyChunk();
        error PublicKeyPublisherNotCommitteeMember();
        error CommitteeObligationsAlreadyReleased(uint256 e3Id);
    }
}

// ── IRandomnessProvider ────────────────────────────────────────────────────

sol! {
    #[sol(rpc, abi)]
    #[derive(Debug)]
    interface IRandomnessProvider {
        event RandomnessFulfilled(
            uint256 indexed requestId,
            uint256 indexed e3Id,
            uint256 randomWord,
            uint256 fulfilledAt
        );
    }
}

// ── IBondingRegistry ────────────────────────────────────────────────────────

sol! {
    #[sol(rpc, abi)]
    #[derive(Debug)]
    interface IBondingRegistry {
        error NotRegistered();

        function setBondOwner(address bondOwner) external;
        function proposeBondOwner(address operator, address newOwner) external;
        function acceptBondOwner(address operator) external;
        function registerOperatorFor(address operator) external;
        function deregisterOperatorFor(address operator) external;
        function refreshOperatorStatus(address operator) external;
        function claimExitsFor(address operator, uint256 maxTicketAmount, uint256 maxCiphernodeBondAmount) external;
        function bondCiphernodeFor(address operator, uint256 amount) external;
        function unbondCiphernodeFor(address operator, uint256 amount) external;
        function addTicketBalanceFor(address operator, uint256 amount) external;
        function removeTicketBalanceFor(address operator, uint256 amount) external;

        function getCiphernodeBondToken() external view returns (address);
        function getTicketToken() external view returns (address);
        function pendingBondOwnerOf(address operator) external view returns (address);
        function pendingExits(address operator) external view returns (uint256 ticket, uint256 ciphernodeBond);
        function ticketPrice() external view returns (uint256);
        function minTicketBalance() external view returns (uint256);
        function requiredCiphernodeBond() external view returns (uint256);

        function getTicketBalance(address operator) external view returns (uint256);
        function getCiphernodeBond(address operator) external view returns (uint256);
        function bondOwnerOf(address operator) external view returns (address);
        function availableTickets(address operator) external view returns (uint256);
        function isRegistered(address operator) external view returns (bool);
        function isActive(address operator) external view returns (bool);
        function eligibilityAt(
            address operator,
            uint256 timepoint
        ) external view returns (bool active, uint256 activeOperatorCount);
        function numActiveOperators() external view returns (uint256);
        function hasExitInProgress(address operator) external view returns (bool);

        function unresolvedCommitteesOf(address operator) external view returns (uint256);
        function committeeObligationAt(
            address operator,
            uint256 index
        ) external view returns (uint256 e3Id, address registry);

        event TicketBalanceUpdated(
            address indexed operator,
            int256 delta,
            uint256 newBalance,
            bytes32 indexed reason
        );

        event CiphernodeBondUpdated(
            address indexed operator,
            int256 delta,
            uint256 newBond,
            bytes32 indexed reason
        );

        event CiphernodeDeregistrationRequested(address indexed operator, uint64 unlockAt);

        event OperatorActivationChanged(address indexed operator, bool active);
        event IdentityPolicyUpdated(uint48 timepoint, address registry, bool required);

        event BondOwnerSet(address indexed operator, address indexed bondOwner);

        event CommitteeObligationUpdated(
            uint256 indexed e3Id,
            address indexed registry,
            address indexed operator,
            bool active
        );

        struct AdmissionPolicy {
            bool cooldownEnabled;
            bool admissionsPaused;
            uint48 cooldownDuration;
            uint48 pauseTimepoint;
            bool pauseCooldownEnabled;
            uint48 pauseCooldownDuration;
        }
        event AdmissionPolicyUpdated(uint48 timepoint, AdmissionPolicy policy);
        event AdmissionStarted(address indexed operator, uint48 timepoint);

        event ConfigurationUpdated(
            bytes32 indexed parameter,
            uint256 oldValue,
            uint256 newValue
        );

        event EligibilityConfigurationVersionUpdated(uint256 indexed version);

        event BondingAssetConfigUpdated(
            address indexed ticketToken,
            address indexed ciphernodeBondToken,
            uint256 ticketPrice,
            uint256 requiredCiphernodeBond,
            uint8 expectedTicketDecimals,
            uint8 expectedCiphernodeBondDecimals,
            uint64 indexed configurationVersion
        );
    }
}
