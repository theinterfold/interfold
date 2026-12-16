// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

import { InterfoldLifecycle } from "../lib/InterfoldLifecycle.sol";
import { IPkVerifier } from "../interfaces/IPkVerifier.sol";
import { IDecryptionVerifier } from "../interfaces/IDecryptionVerifier.sol";
import { ICiphertextVerifier } from "../interfaces/ICiphertextVerifier.sol";

/// Exercise the real setters and request binder below the SS-only request admission check.
contract SynchronizedRouteHarness {
    mapping(bytes32 => IPkVerifier) private pkRoutes;
    mapping(bytes32 => IDecryptionVerifier) private decryptionRoutes;

    function setPk(bytes32 id, IPkVerifier pk) external {
        InterfoldLifecycle.setPkVerifier(pkRoutes, id, pk);
    }

    function setDecryption(
        bytes32 id,
        IDecryptionVerifier decryption,
        address registry
    ) external {
        InterfoldLifecycle.setDecryptionVerifier(
            decryptionRoutes,
            id,
            decryption,
            registry
        );
    }

    function bind(
        bytes32 scheme,
        bytes32 id,
        address registry
    ) external returns (IPkVerifier, IDecryptionVerifier) {
        InterfoldLifecycle.setCiphertextVerifier(
            scheme,
            ICiphertextVerifier(address(this))
        );
        return
            InterfoldLifecycle.bindCryptoConfig(
                1,
                scheme,
                "",
                id,
                registry,
                pkRoutes,
                decryptionRoutes
            );
    }
}
