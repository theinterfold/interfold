// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {
    ISynchronizedDecryption as Dec,
    ISynchronizedAttemptTiming
} from "../interfaces/ISynchronizedDecryption.sol";
import {
    ISynchronizedDkgPublication as Dkg
} from "../interfaces/ISynchronizedDkgPublication.sol";
import {
    ICiphernodeRegistry as Registry
} from "../interfaces/ICiphernodeRegistry.sol";
import { IInterfold } from "../interfaces/IInterfold.sol";
import { E3 } from "../interfaces/IE3.sol";
import { BfvProtocol } from "./BfvProtocol.sol";

library SynchronizedDecryptionLib {
    struct State {
        uint32 number;
        uint64 designated;
        uint64 eligible;
        uint64 activatedAt;
        mapping(uint64 mask => bool) authorized;
    }

    bytes32 private constant READY =
        keccak256(
            "DecryptionReady(uint256 e3Id,bytes32 scope,uint32 parentAttempt,uint64 designatedMask,"
            "uint8 phase,uint64 removedMask,uint64 validUntil,uint256 partyId)"
        );

    struct Ready {
        uint256 id;
        bytes32 scope;
        uint32 parent;
        uint64 designated;
        uint8 phase;
        uint64 removed;
        uint64 validUntil;
    }

    function advance(
        State storage state,
        Dkg.Authority storage authority,
        Registry.Committee storage committee,
        IInterfold controller,
        uint256 id,
        Dec.Certificate memory cert
    ) internal {
        if (state.number != cert.parent) revert Dec.StaleDecryptionAttempt();
        (, uint32 h, uint32 t) = BfvProtocol.synchronizedDimensions(
            authority.cryptoConfigId
        );
        if (
            authority.version != 1 ||
            h <= t + 1 ||
            authority.partyIds.length != h ||
            committee.stage != Registry.CommitteeStage.Finalized ||
            controller.getE3Stage(id) != IInterfold.E3Stage.CiphertextReady ||
            cert.phase > 1 ||
            cert.parent + 1 >= h - t
        ) revert Dec.InvalidDecryptionAttempt();

        uint64 parent = cert.parent == 0
            ? (uint64(1) << (t + 1)) - 1
            : state.designated;
        uint64 eligible = cert.parent == 0
            ? (uint64(1) << h) - 1
            : state.eligible;
        eligible &= ~cert.removed;
        // A nonempty removal from the parent permanently prevents recurrence of that set.
        if (
            cert.removed == 0 ||
            cert.removed & ~parent != 0 ||
            cert.designated & ~eligible != 0 ||
            cert.signatures.length != t + 1
        ) revert Dec.InvalidDecryptionAttempt();

        Ready memory ready;
        ready.id = id;
        ready.parent = cert.parent;
        ready.designated = parent;
        ready.phase = cert.phase;
        ready.removed = cert.removed;
        ready.validUntil = cert.validUntil;
        E3 memory e3 = controller.getE3(id);
        checkWindow(
            controller,
            address(e3.decryptionVerifier),
            state.activatedAt,
            ready
        );
        verify(committee, authority, e3, ready, cert);
        record(state, id, eligible, cert);
    }

    function checkWindow(
        IInterfold controller,
        address verifier,
        uint64 activated,
        Ready memory ready
    ) private view {
        (
            uint256 commitment,
            uint256 proof,
            uint256 ttl,
            ,
            uint256 reserve
        ) = ISynchronizedAttemptTiming(verifier).attemptTiming();
        uint256 deadline = controller.getDeadlines(ready.id).decryptionDeadline;
        uint256 start = activated;
        if (ready.parent == 0) {
            uint256 window = controller
                .getE3TimeoutConfig(ready.id)
                .decryptionWindow;
            if (deadline < window) revert Dec.InvalidDecryptionAttempt();
            start = deadline - window;
        }
        uint256 cutoff = start + commitment + (ready.phase == 1 ? proof : 0);
        // The entire successor, including reconstruction and publication, must still fit.
        if (
            block.timestamp <= cutoff ||
            block.timestamp >= ready.validUntil ||
            ready.validUntil > block.timestamp + ttl ||
            uint256(ready.validUntil) + commitment + proof + reserve > deadline
        ) revert Dec.InvalidDecryptionAttempt();
    }

    function record(
        State storage state,
        uint256 id,
        uint64 eligible,
        Dec.Certificate memory cert
    ) private {
        state.number = cert.parent + 1;
        state.designated = cert.designated;
        state.eligible = eligible;
        state.activatedAt = uint64(block.timestamp);
        state.authorized[cert.designated] = true;
        emit Dec.SynchronizedDecryptionAttemptAuthorized(
            id,
            state.number,
            cert.removed,
            cert.designated,
            eligible,
            state.activatedAt
        );
    }

    function verify(
        Registry.Committee storage committee,
        Dkg.Authority storage authority,
        E3 memory e3,
        Ready memory ready,
        Dec.Certificate memory cert
    ) private view {
        ready.scope = keccak256(
            abi.encode(
                authority.setupBinding,
                authority.dealerBatch,
                keccak256(abi.encode(authority.partyIds)),
                e3.ciphertextOutput,
                e3.ciphertextCommitment
            )
        );
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("InterfoldSynchronizedDecryption"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
        uint256 index;
        for (uint256 i; i < authority.partyIds.length; ++i) {
            if (cert.designated & (1 << i) == 0) continue;
            uint256 party = authority.partyIds[i];
            address node = committee.topNodes[party];
            bytes32 statement = keccak256(abi.encode(READY, ready, party));
            if (
                index >= cert.signatures.length ||
                committee.memberStatus[node] != Registry.MemberStatus.Active
            ) revert Dec.InvalidDecryptionReady();
            (address signer, ECDSA.RecoverError err, ) = ECDSA.tryRecover(
                keccak256(abi.encodePacked("\x19\x01", domain, statement)),
                cert.signatures[index]
            );
            if (err != ECDSA.RecoverError.NoError || signer != node)
                revert Dec.InvalidDecryptionReady();
            ++index;
        }
        if (index != cert.signatures.length)
            revert Dec.InvalidDecryptionReady();
    }
}
