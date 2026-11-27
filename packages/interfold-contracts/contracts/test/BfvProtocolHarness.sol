// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

import { ActiveCryptoConfig } from "../lib/ActiveCryptoConfig.sol";
import { BfvProtocol } from "../lib/BfvProtocol.sol";
import { BfvDecryptionLayout } from "../lib/BfvDecryptionLayout.sol";
import { IInterfold } from "../interfaces/IInterfold.sol";

contract BfvProtocolHarness {
    function committeeOrdinals() external pure returns (uint8[4] memory) {
        return [
            uint8(IInterfold.CommitteeSize.Minimum),
            uint8(IInterfold.CommitteeSize.Micro),
            uint8(IInterfold.CommitteeSize.Small),
            uint8(IInterfold.CommitteeSize.Medium)
        ];
    }

    function identity(
        uint8 paramSet,
        uint8 committeeSize
    )
        external
        pure
        returns (
            bytes32 scheme,
            bytes32 version,
            bytes32 params,
            bytes32 configId
        )
    {
        configId = ActiveCryptoConfig.configIdForRequest(
            paramSet,
            committeeSize
        );
        if (paramSet == BfvProtocol.INSECURE_PARAM_SET) {
            params = BfvProtocol.INSECURE_PARAM_SET_HASH;
        } else if (paramSet == BfvProtocol.SECURE_PARAM_SET) {
            params = BfvProtocol.SECURE_PARAM_SET_HASH;
        } else if (paramSet == BfvProtocol.SECURE_16384_PARAM_SET) {
            params = BfvProtocol.SECURE_16384_PARAM_SET_HASH;
        } else {
            params = BfvProtocol.INSECURE_LBFV_PARAM_SET_HASH;
        }
        return (
            BfvProtocol.ENCRYPTION_SCHEME_ID,
            BfvProtocol.CIRCUIT_VERSION,
            params,
            configId
        );
    }

    function committee(
        uint8 size
    ) external pure returns (uint32 threshold, uint32 honest, uint32 total) {
        return ActiveCryptoConfig.committeeParams(size);
    }

    function dimensions()
        external
        pure
        returns (
            uint256 coefficients,
            uint256 coefficientBytes,
            uint256 fieldBytes,
            uint256 plaintextBytes
        )
    {
        return (
            BfvProtocol.MESSAGE_COEFFS_COUNT,
            BfvProtocol.MESSAGE_COEFF_BYTE_LEN,
            BfvProtocol.FIELD_BYTE_LEN,
            BfvProtocol.PLAINTEXT_BYTE_LEN
        );
    }

    function layout(
        uint256 threshold
    )
        external
        pure
        returns (
            uint256 partyId,
            uint256 sk,
            uint256 esm,
            uint256 message,
            uint256 inputs
        )
    {
        return (
            BfvDecryptionLayout.partyIdOffset(),
            BfvDecryptionLayout.skOffset(threshold),
            BfvDecryptionLayout.esmOffset(threshold),
            BfvDecryptionLayout.messageOffset(threshold),
            BfvDecryptionLayout.publicInputsLength(threshold)
        );
    }
}
