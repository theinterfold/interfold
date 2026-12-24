// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { SDKError } from '../utils'
import type { BfvProfile } from '@interfold/contracts/bfv'
export type { BfvProfile } from '@interfold/contracts/bfv'

export interface ContractAddresses {
  interfold: `0x${string}`
  ciphernodeRegistry: `0x${string}`
  feeToken: `0x${string}`
}

/** On-chain `IInterfold.CommitteeSize`; these enum values are part of the published SDK ABI. */
export enum CommitteeSize {
  Minimum = 0,
  Micro = 1,
  Small = 2,
  Medium = 3,
}

/** Fail fast on out-of-range committee sizes before they hit the contract. */
export function validateCommitteeSize(value: number | CommitteeSize): CommitteeSize {
  if (!Number.isInteger(value) || value < CommitteeSize.Minimum || value > CommitteeSize.Medium) {
    throw new SDKError(
      `Invalid committeeSize ${value}. Use CommitteeSize.Minimum (0), CommitteeSize.Micro (1), CommitteeSize.Small (2), or CommitteeSize.Medium (3).`,
      'INVALID_COMMITTEE_SIZE',
    )
  }
  return value
}

export enum ParamSet {
  Insecure64 = 4,
  Secure8192 = 3,
  Secure16384 = 5,
  /** Insecure l-BFV preset (N=128). Test-only; not cryptographically secure. */
  InsecureLbfv = 6,
}

export interface E3 {
  seed: bigint
  committeeSize: number
  requestBlock: bigint
  inputWindow: readonly [bigint, bigint]
  encryptionSchemeId: string
  e3Program: string
  paramSet: number
  decryptionVerifier: string
  committeePublicKey: string
  ciphertextOutput: string
  ciphertextCommitment: string
  plaintextOutput: string
}

export interface RequestParams {
  gasLimit?: bigint
}

export interface E3RequestParams extends RequestParams {
  committeeSize: number
  inputWindow: readonly [bigint, bigint]
  e3Program: `0x${string}`
  profile: BfvProfile
  computeProviderParams: `0x${string}`
  customParams?: `0x${string}`
  /** Maximum fee token amount accepted. Defaults to a fresh quote. */
  maxFee?: bigint
}

/** Proof-backed reference to an aggregate ciphertext published on the configured DA layer. */
export interface CiphertextOutputReference {
  contentHash: `0x${string}`
  ciphertextCommitment: `0x${string}`
  computeProof: `0x${string}`
  availabilityProof: `0x${string}`
}

export enum E3Stage {
  None,
  Requested,
  CommitteeFinalized,
  KeyPublished,
  CiphertextReady,
  Complete,
  Failed,
}

export enum FailureReason {
  None,
  CommitteeFormationTimeout,
  InsufficientCommitteeMembers,
  DKGTimeout,
  DKGInvalidShares,
  NoInputsReceived,
  ComputeTimeout,
  ComputeProviderExpired,
  ComputeProviderFailed,
  RequesterCancelled,
  DecryptionTimeout,
  DecryptionInvalidShares,
  VerificationFailed,
}
