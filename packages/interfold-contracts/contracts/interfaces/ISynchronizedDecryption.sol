// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

/// @notice Attempt zero is implicit. Masks index the confirmed DKG authority's H rows.
interface ISynchronizedDecryption {
    error InvalidDecryptionAttempt();
    error InvalidDecryptionReady();
    error StaleDecryptionAttempt();

    struct Certificate {
        uint32 parent;
        uint64 removed;
        uint64 designated;
        uint8 phase;
        uint64 validUntil;
        bytes[] signatures;
    }

    event SynchronizedDecryptionAttemptAuthorized(
        uint256 indexed e3Id,
        uint32 attempt,
        uint64 removedMask,
        uint64 designatedMask,
        uint64 eligibleMask,
        uint64 activatedAt
    );

    /// @param certificate abi.encode(Certificate), signatures in increasing selected roster order.
    function advanceDecryptionAttempt(
        uint256 e3Id,
        bytes calldata certificate
    ) external;

    /// @notice Explicit authorizations only. The wrapper recognizes the implicit prefix.
    function isAuthorizedDecryptionSet(
        uint256 e3Id,
        uint64 mask
    ) external view returns (bool);
}

/// @dev Supplied by the request-frozen masked wrapper. All durations are in seconds.
interface ISynchronizedAttemptTiming {
    function attemptTiming()
        external
        view
        returns (
            uint64 commitmentWindow,
            uint64 proofWindow,
            uint64 readyTtl,
            uint64 proposerStagger,
            uint64 completionReserve
        );
}
