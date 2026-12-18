// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

export {
  getThresholdBfvParamsSet,
  generatePublicKey,
  computeCiphertextCommitment,
  computeEncryptionKeyCommitment,
  computePublicKeyCommitment,
  encryptNumber,
  encryptVector,
  encryptNumberAndGenInputs,
  encryptNumberAndGenProof,
  encryptVectorAndGenInputs,
  encryptVectorAndGenProof,
  verifyUserDataEncryptionBinding,
} from './encrypt'

export { generateProof, getUserDataEncryptionVkChains } from './user-data-encryption'
export type { UserDataEncryptionVkChains } from './user-data-encryption'

export type { BfvParams, ThresholdBfvParamsPresetName, VerifiableEncryptionResult, EncryptedValueAndPublicInputs } from './types'

export { ThresholdBfvParamsPresetNames } from './types'
