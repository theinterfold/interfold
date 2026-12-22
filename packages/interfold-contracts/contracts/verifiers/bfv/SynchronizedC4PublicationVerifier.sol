// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import { ICiphernodeRegistry } from "../../interfaces/ICiphernodeRegistry.sol";
import { IInterfold } from "../../interfaces/IInterfold.sol";
import { E3 } from "../../interfaces/IE3.sol";
import { BfvProtocol } from "../../lib/BfvProtocol.sol";
import {
    ISynchronizedDkgRequestContext
} from "../../interfaces/ISynchronizedDkgPublication.sol";
import {
    SynchronizedDkgPublicationVerifier
} from "./SynchronizedDkgPublicationVerifier.sol";

/// @notice Opt-in pre-publication ordering for synchronized DKG. A request freezes this wrapper
/// before sortition. No owner, proposer lease or ability to reopen a published committee.
contract SynchronizedC4PublicationVerifier is
    SynchronizedDkgPublicationVerifier
{
    error InvalidRoster();
    error ClosedWindow();
    error WrongParent();
    error TooEarly();

    event C4RosterAccepted(
        uint256 indexed e3Id,
        bytes32 parent,
        bytes32 digest,
        uint256 deadline,
        uint256 replaceAfter,
        uint256[] dealers,
        bytes32[] versions
    );

    struct Round {
        bytes32 digest;
        uint256 replaceAfter;
        uint256 active;
        uint256 retired;
        mapping(uint256 => bytes32) versions;
    }

    ICiphernodeRegistry public immutable REGISTRY;
    uint256 public immutable GRACE;
    mapping(uint256 => Round) private rounds;

    constructor(
        address verifier,
        address deployment,
        bytes32 configId,
        bytes32 treeHash,
        bytes32 c5Hash,
        uint256 committeeN,
        uint256 committeeH,
        ICiphernodeRegistry registry,
        uint256 grace
    )
        SynchronizedDkgPublicationVerifier(
            verifier,
            deployment,
            configId,
            treeHash,
            c5Hash,
            committeeN,
            committeeH
        )
    {
        if (
            address(registry).code.length == 0 ||
            grace == 0 ||
            committeeN > 256 ||
            configId == BfvProtocol.SYNC_SECURE_8192_MINIMUM_CONFIG_ID ||
            configId == BfvProtocol.SYNC_INSECURE_64_MINIMUM_CONFIG_ID
        ) revert InvalidConfiguration();
        REGISTRY = registry;
        GRACE = grace;
    }

    function currentRoster(uint256 e3Id) external view returns (bytes32) {
        return rounds[e3Id].digest;
    }

    function _deadline(uint256 e3Id) private view returns (uint256 deadline) {
        IInterfold controller = IInterfold(INTERFOLD);
        E3 memory e3 = controller.getE3(e3Id);
        deadline = controller.getDeadlines(e3Id).dkgDeadline;
        if (e3.inputWindow[1] < deadline) deadline = e3.inputWindow[1];
        if (
            controller.getE3Stage(e3Id) !=
            IInterfold.E3Stage.CommitteeFinalized ||
            address(e3.pkVerifier) != address(this) ||
            ISynchronizedDkgRequestContext(INTERFOLD).e3CryptoConfigIds(e3Id) !=
            CRYPTO_CONFIG_ID ||
            e3.committeePublicKey != bytes32(0) ||
            block.timestamp > deadline
        ) revert ClosedWindow();
    }

    function _mask(
        uint256[] calldata dealers
    ) private view returns (uint256 mask) {
        if (dealers.length != H) revert InvalidRoster();
        for (uint256 i; i < H; ++i) {
            uint256 id = dealers[i];
            if (id >= N || (i != 0 && dealers[i - 1] >= id))
                revert InvalidRoster();
            mask |= 1 << id;
        }
    }

    function _allInactive(
        uint256 e3Id,
        uint256 removed
    ) private view returns (bool) {
        for (uint256 i; removed != 0; ++i) {
            if (
                (removed & 1) != 0 &&
                REGISTRY.isCommitteeMemberActive(
                    e3Id,
                    REGISTRY.canonicalCommitteeNodeAt(e3Id, i)
                )
            ) return false;
            removed >>= 1;
        }
        return true;
    }

    struct Proposal {
        uint256[] dealers;
        bytes32[] versions;
        bytes[] approvals;
    }

    function _digest(
        uint256 e3Id,
        uint256 deadline,
        bytes32 parent,
        Proposal calldata proposal
    ) private view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    keccak256("interfold:sync-c4-roster:v1"),
                    block.chainid,
                    INTERFOLD,
                    REGISTRY,
                    address(this),
                    CRYPTO_CONFIG_ID,
                    e3Id,
                    deadline,
                    parent,
                    keccak256(abi.encode(proposal.dealers, proposal.versions))
                )
            );
    }

    /// @dev Any relayer can assemble approvals. Each signer attests to mutual readiness on the
    /// exact PK/C2 versions. Silence after GRACE is a liveness trigger and carries no penalty.
    function advanceRoster(
        uint256 e3Id,
        bytes32 parent,
        Proposal calldata proposal
    ) external {
        uint256 deadline = _deadline(e3Id);
        Round storage round = rounds[e3Id];
        if (round.digest != parent) revert WrongParent();
        uint256 active = _mask(proposal.dealers);
        if (
            proposal.versions.length != H ||
            proposal.approvals.length != H ||
            active == round.active ||
            (active & round.retired) != 0
        ) revert InvalidRoster();
        uint256 removed = round.active & ~active;
        if (
            block.timestamp < round.replaceAfter && !_allInactive(e3Id, removed)
        ) revert TooEarly();
        bytes32 digest = _digest(e3Id, deadline, parent, proposal);
        for (uint256 i; i < H; ++i) {
            uint256 id = proposal.dealers[i];
            address node = REGISTRY.canonicalCommitteeNodeAt(e3Id, id);
            bytes32 prior = round.versions[id];
            if (
                proposal.versions[i] == bytes32(0) ||
                (prior != bytes32(0) && prior != proposal.versions[i]) ||
                !REGISTRY.isCommitteeMemberActive(e3Id, node) ||
                ECDSA.recover(digest, proposal.approvals[i]) != node
            ) revert InvalidRoster();
            round.versions[id] = proposal.versions[i];
        }
        // Equal H and permanent retirement bound the sequence to 1 + N - H.
        round.retired |= removed;
        round.active = active;
        round.digest = digest;
        round.replaceAfter = block.timestamp + GRACE;
        emit C4RosterAccepted(
            e3Id,
            parent,
            digest,
            deadline,
            round.replaceAfter,
            proposal.dealers,
            proposal.versions
        );
    }

    function verify(
        uint256 e3Id,
        address[] calldata committee,
        uint256[] calldata dealers,
        bytes32 pkCommitment,
        bytes32 dealerBatch,
        bytes calldata proof
    )
        public
        view
        override
        returns (bytes32[] memory, bytes32[] memory, bytes32[] memory)
    {
        // The registry verifies every H consent on this same batch and installs the key in
        // the same transaction. An old H can never recur, even after multiple replacements.
        if (
            msg.sender != address(REGISTRY) ||
            rounds[e3Id].active != _mask(dealers)
        ) revert InvalidPublication();
        _deadline(e3Id);
        return
            super.verify(
                e3Id,
                committee,
                dealers,
                pkCommitment,
                dealerBatch,
                proof
            );
    }
}
