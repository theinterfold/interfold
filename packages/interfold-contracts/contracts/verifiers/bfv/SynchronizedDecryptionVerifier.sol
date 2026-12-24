// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

import { IDecryptionVerifier } from "../../interfaces/IDecryptionVerifier.sol";
import { ICircuitVerifier } from "../../interfaces/ICircuitVerifier.sol";
import { ICiphernodeRegistry } from "../../interfaces/ICiphernodeRegistry.sol";
import {
    ISynchronizedDecryption,
    ISynchronizedAttemptTiming
} from "../../interfaces/ISynchronizedDecryption.sol";
import {
    ISynchronizedDkgPublication
} from "../../interfaces/ISynchronizedDkgPublication.sol";
import { BfvProtocol } from "../../lib/BfvProtocol.sol";
import { CommitteeHashLib } from "../../lib/CommitteeHashLib.sol";

/// @notice Direct C6/C7 verifier for one synchronized configuration and its designated T+1 owners.
/// @dev The lifecycle supplies request-bound call arguments. The fixed registry supplies
/// the independently published v1 setup. Synchronized owner IDs are zero-based in both.
contract SynchronizedDecryptionVerifier is IDecryptionVerifier {
    error InvalidConfiguration();
    error InvalidSynchronizedAuthority();
    error NonCanonicalPublicInput(uint256 index);
    error MessageCoefficientOutOfRange(uint256 index);

    uint256 private constant SCALAR_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private immutable H;
    uint256 public immutable override threshold;
    // setup[2], owner, roster[H], domain[2], SK, bundle, ct, [mask], d, c0.
    uint256 private immutable ROW;
    uint256 private immutable MESSAGE;

    ICircuitVerifier public immutable CIRCUIT_VERIFIER;
    ISynchronizedDkgPublication public immutable REGISTRY;
    bytes32 public immutable CRYPTO_CONFIG_ID;
    bytes32 public immutable C6_KEY_HASH;
    bytes32 public immutable C7_KEY_HASH;

    constructor(address honk, address registry, bytes32 configId) {
        (bytes32 c6, bytes32 c7) = BfvProtocol.synchronizedChildKeys(configId);
        if (
            honk.code.length == 0 ||
            registry.code.length == 0 ||
            c6 == 0 ||
            c7 == 0
        ) revert InvalidConfiguration();
        (, uint32 h, uint32 t) = BfvProtocol.synchronizedDimensions(configId);
        H = h;
        threshold = t;
        ROW = (h > t + 1 ? 11 : 10) + H;
        MESSAGE = 2 + (threshold + 1) * ROW;
        CIRCUIT_VERIFIER = ICircuitVerifier(honk);
        REGISTRY = ISynchronizedDkgPublication(registry);
        CRYPTO_CONFIG_ID = configId;
        C6_KEY_HASH = c6;
        C7_KEY_HASH = c7;
    }

    /// @inheritdoc IDecryptionVerifier
    function verify(
        uint256 e3Id,
        bytes32 decryptionDomain,
        bytes32 plaintextOutputHash,
        bytes32 committeeHash,
        bytes32 ciphertextCommitment,
        bytes calldata proof
    ) external view override returns (bool) {
        (bytes memory raw, bytes32[] memory fields) = abi.decode(
            proof,
            (bytes, bytes32[])
        );
        if (fields.length != MESSAGE + BfvProtocol.MESSAGE_COEFFS_COUNT)
            revert InvalidPublicInputsLength();
        for (uint256 i; i < MESSAGE; ++i) {
            if (uint256(fields[i]) >= SCALAR_MODULUS)
                revert NonCanonicalPublicInput(i);
        }
        if (fields[0] != C6_KEY_HASH || fields[1] != C7_KEY_HASH)
            revert VkHashMismatch();
        ISynchronizedDkgPublication.Authority memory a = REGISTRY
            .getSynchronizedDkgAuthority(e3Id);
        if (
            a.version != 1 ||
            a.cryptoConfigId != CRYPTO_CONFIG_ID ||
            a.partyIds.length != H ||
            a.skAggCommits.length != H ||
            a.keyBundleCommits.length != H
        ) revert InvalidSynchronizedAuthority();
        if (
            ICiphernodeRegistry(address(REGISTRY)).getCommitteeHash(e3Id) !=
            committeeHash
        ) revert DomainBindingMismatch();
        checkRows(e3Id, decryptionDomain, ciphertextCommitment, a, fields);
        bytes memory plaintext = new bytes(BfvProtocol.PLAINTEXT_BYTE_LEN);
        for (uint256 i; i < BfvProtocol.MESSAGE_COEFFS_COUNT; ++i) {
            uint256 coeff = uint256(fields[MESSAGE + i]);
            if (coeff > type(uint64).max)
                revert MessageCoefficientOutOfRange(MESSAGE + i);
            for (uint256 j; j < BfvProtocol.MESSAGE_COEFF_BYTE_LEN; ++j) {
                plaintext[i * BfvProtocol.MESSAGE_COEFF_BYTE_LEN + j] = bytes1(
                    uint8(coeff >> (8 * j))
                );
            }
        }
        if (keccak256(plaintext) != plaintextOutputHash)
            revert PlaintextHashMismatch();
        if (!CIRCUIT_VERIFIER.verify(raw, fields)) revert InvalidProof();
        return true;
    }

    function checkRows(
        uint256 e3Id,
        bytes32 decryptionDomain,
        bytes32 ciphertextCommitment,
        ISynchronizedDkgPublication.Authority memory a,
        bytes32[] memory fields
    ) private view {
        uint256 prefix = (1 << (threshold + 1)) - 1;
        bool masked = H > threshold + 1;
        uint256 mask = masked ? uint256(fields[10 + H]) : prefix;
        if (
            mask >> H != 0 ||
            (mask != prefix &&
                !ISynchronizedDecryption(address(REGISTRY))
                    .isAuthorizedDecryptionSet(e3Id, uint64(mask)))
        ) revert InvalidSynchronizedAuthority();
        uint256 p = 2;
        for (uint256 i; i < H; ++i) {
            if (mask & (1 << i) == 0) continue;
            if (p >= MESSAGE || (masked && uint256(fields[p + 8 + H]) != mask))
                revert InvalidSynchronizedAuthority();
            if (
                fields[p] != CommitteeHashLib.hi(a.setupBinding) ||
                fields[p + 1] != CommitteeHashLib.lo(a.setupBinding) ||
                fields[p + 3 + H] != CommitteeHashLib.hi(decryptionDomain) ||
                fields[p + 4 + H] != CommitteeHashLib.lo(decryptionDomain)
            ) revert DomainBindingMismatch();
            if (
                uint256(fields[p + 2]) != a.partyIds[i] ||
                fields[p + 5 + H] != a.skAggCommits[i] ||
                fields[p + 6 + H] != a.keyBundleCommits[i]
            ) revert DkgAnchorMismatch();
            for (uint256 j; j < H; ++j) {
                if (uint256(fields[p + 3 + j]) != a.partyIds[j])
                    revert DkgAnchorMismatch();
            }
            if (fields[p + 7 + H] != ciphertextCommitment)
                revert CiphertextCommitmentMismatch();
            p += ROW;
        }
        if (p != MESSAGE) revert InvalidSynchronizedAuthority();
    }
}

/// @dev Explicit qualification budgets; the controller's existing E3 deadline is unchanged.
contract SynchronizedFailoverVerifier is
    SynchronizedDecryptionVerifier,
    ISynchronizedAttemptTiming
{
    uint64 private immutable COMMIT;
    uint64 private immutable PROVE;
    uint64 private immutable TTL;
    uint64 private immutable STAGGER;
    uint64 private immutable RESERVE;

    constructor(
        address honk,
        address registry,
        bytes32 configId,
        uint64 commitmentWindow,
        uint64 proofWindow,
        uint64 readyTtl,
        uint64 proposerStagger,
        uint64 completionReserve
    ) SynchronizedDecryptionVerifier(honk, registry, configId) {
        (, uint32 h, uint32 t) = BfvProtocol.synchronizedDimensions(configId);
        if (
            h <= t + 1 ||
            commitmentWindow == 0 ||
            proofWindow == 0 ||
            readyTtl == 0 ||
            completionReserve == 0
        ) revert InvalidConfiguration();
        COMMIT = commitmentWindow;
        PROVE = proofWindow;
        TTL = readyTtl;
        STAGGER = proposerStagger;
        RESERVE = completionReserve;
    }

    function attemptTiming()
        external
        view
        returns (uint64, uint64, uint64, uint64, uint64)
    {
        return (COMMIT, PROVE, TTL, STAGGER, RESERVE);
    }
}
