// SPDX-License-Identifier: LGPL-3.0-only

//! ABI facts for the separate synchronized publication path, not chain-authority admission.

alloy_sol_types::sol! {
    #[sol(rpc, abi)]
    interface ISynchronizedAttemptTiming {
        function attemptTiming() external view returns (
            uint64 commitmentWindow, uint64 proofWindow, uint64 readyTtl,
            uint64 proposerStagger, uint64 completionReserve
        );
    }

    #[sol(rpc, abi)]
    #[derive(Debug, PartialEq, Eq)]
    interface ISynchronizedDkgPublication {
        struct Publication {
            bytes32 pkCommitment;
            bytes32 dealerBatch;
            uint256[] partyIds;
            bytes proof;
            bytes[] signatures;
        }

        struct Authority {
            uint8 version;
            address verifier;
            bytes32 cryptoConfigId;
            bytes32 setupBinding;
            bytes32 dealerBatch;
            bytes32 pkCommitment;
            uint256[] partyIds;
            bytes32[] thresholdPkCommits;
            bytes32[] skAggCommits;
            bytes32[] keyBundleCommits;
        }

        function publishSynchronizedCommittee(uint256 e3Id, Publication calldata publication) external;
        function getSynchronizedDkgAuthority(uint256 e3Id) external view returns (Authority memory authority);
        event SynchronizedDkgContextEstablished(
            uint256 indexed e3Id, address registry, address verifier, bytes32 cryptoConfigId
        );
        event SynchronizedDkgAuthorityPublished(uint256 indexed e3Id, Authority authority);
        struct Certificate {
            uint32 parent;
            uint64 removed;
            uint64 designated;
            uint8 phase;
            uint64 validUntil;
            bytes[] signatures;
        }
        function advanceDecryptionAttempt(uint256 e3Id, bytes calldata certificate) external;
        function isAuthorizedDecryptionSet(uint256 e3Id, uint64 mask) external view returns (bool);
        event SynchronizedDecryptionAttemptAuthorized(
            uint256 indexed e3Id, uint32 attempt, uint64 removedMask,
            uint64 designatedMask, uint64 eligibleMask, uint64 activatedAt
        );
        error InvalidDecryptionAttempt();
        error InvalidDecryptionReady();
        error StaleDecryptionAttempt();
        error InvalidSynchronizedDkgPublication();
        error SynchronizedDkgPublicationRequired();
        // Forwarded unchanged from SynchronizedDkgPublicationVerifier.
        error InvalidPublication();
    }
}
