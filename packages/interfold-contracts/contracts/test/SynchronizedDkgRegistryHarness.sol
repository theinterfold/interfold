// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

import {
    CiphernodeRegistryOwnable
} from "../registry/CiphernodeRegistryOwnable.sol";
import { IInterfold } from "../interfaces/IInterfold.sol";
import { E3 } from "../interfaces/IE3.sol";
import { IPkVerifier } from "../interfaces/IPkVerifier.sol";
import { BfvProtocol } from "../lib/BfvProtocol.sol";
import { DkgPublicationLib } from "../lib/DkgPublicationLib.sol";
import { ICiphernodeRegistry } from "../interfaces/ICiphernodeRegistry.sol";
import {
    ISynchronizedDkgRequestContext
} from "../interfaces/ISynchronizedDkgPublication.sol";

/// @dev Keep test-only checkpoint setup out of the inherited registry's EIP-170 budget.
library SynchronizedDkgSeedLib {
    function seed(
        ICiphernodeRegistry.Committee storage c,
        CiphernodeRegistryOwnable.CommitteeDependencies storage dependencies,
        address[] calldata nodes,
        address controller,
        uint256 e3Id
    ) external {
        require(c.stage == ICiphernodeRegistry.CommitteeStage.None);
        c.stage = ICiphernodeRegistry.CommitteeStage.Finalized;
        (uint32 n, uint32 h, ) = BfvProtocol.synchronizedDimensions(
            ISynchronizedDkgRequestContext(controller).e3CryptoConfigIds(e3Id)
        );
        c.threshold = [h, n];
        c.activeCount = nodes.length;
        for (uint256 i; i < nodes.length; ++i) {
            c.topNodes.push(nodes[i]);
            c.memberStatus[nodes[i]] = ICiphernodeRegistry.MemberStatus.Active;
        }
        dependencies.interfoldContract = IInterfold(controller);
        DkgPublicationLib.establishRequestContext(IInterfold(controller), e3Id);
    }
}

/// @dev Test-only finalized checkpoint, below disabled request/profile admission.
contract SynchronizedDkgRegistryHarness is CiphernodeRegistryOwnable {
    function seed(
        uint256 e3Id,
        address controller,
        address[] calldata nodes
    ) external {
        SynchronizedDkgSeedLib.seed(
            committees[e3Id],
            _committeeDependencies[e3Id],
            nodes,
            controller,
            e3Id
        );
    }

    function exclude(uint256 e3Id, address node) external {
        committees[e3Id].memberStatus[node] = MemberStatus.Expelled;
    }
}

/// @dev Metadata-only stand-in for a wrapper configured before the DKG pins were bound.
contract SynchronizedDkgMetadataHarness {
    address public immutable INTERFOLD;
    bytes32 public immutable CRYPTO_CONFIG_ID;
    bytes32 public immutable SETUP_TREE_HASH;
    bytes32 public immutable C5_KEY_HASH;
    uint256 public constant N = BfvProtocol.MINIMUM_N;
    uint256 public constant H = BfvProtocol.MINIMUM_H;

    constructor(address controller, bytes32 id, bytes32 tree, bytes32 c5) {
        INTERFOLD = controller;
        CRYPTO_CONFIG_ID = id;
        SETUP_TREE_HASH = tree;
        C5_KEY_HASH = c5;
    }
}

/// @dev Mock only the lifecycle callback; publication/consent/storage use the real registry.
contract SynchronizedDkgControllerHarness {
    error CallbackRejected();
    mapping(uint256 => E3) internal _requests;
    mapping(uint256 => bytes32) public e3CryptoConfigIds;
    mapping(uint256 => address) public registries;
    bool public reject;

    function configure(
        uint256 e3Id,
        address registry,
        address verifier,
        bytes32 configId
    ) external {
        _requests[e3Id].pkVerifier = IPkVerifier(verifier);
        registries[e3Id] = registry;
        e3CryptoConfigIds[e3Id] = configId;
    }

    function getE3(uint256 e3Id) external view returns (E3 memory) {
        return _requests[e3Id];
    }

    function getE3Stage(
        uint256 e3Id
    ) public view virtual returns (IInterfold.E3Stage) {
        return
            _requests[e3Id].committeePublicKey == bytes32(0)
                ? IInterfold.E3Stage.Requested
                : IInterfold.E3Stage.KeyPublished;
    }

    function setReject(bool value) external {
        reject = value;
    }

    function onCommitteePublished(uint256 e3Id, bytes32 pk) external {
        require(msg.sender == registries[e3Id]);
        if (reject) revert CallbackRejected();
        _requests[e3Id].committeePublicKey = pk;
        emit IInterfold.E3StageChanged(
            e3Id,
            IInterfold.E3Stage.CommitteeFinalized,
            IInterfold.E3Stage.KeyPublished
        );
    }
}
