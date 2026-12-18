// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import initializeWasm from '@interfold/wasm/init'
import {
  bfv_encrypt_number,
  bfv_encrypt_vector,
  generate_public_key,
  bfv_verifiable_encrypt_number,
  bfv_verifiable_encrypt_vector,
  compute_ct_commitment,
  compute_encryption_key_commitment,
  compute_pk_commitment,
  get_bfv_params,
} from '@interfold/wasm'
import { bytesToBigInt } from 'viem'
import { generateProof, getUserDataEncryptionVkChains, type CircuitInputs } from './user-data-encryption'
import type { BfvParams, EncryptedValueAndPublicInputs, ThresholdBfvParamsPresetName, VerifiableEncryptionResult } from './types'

async function resolveParams(presetName: ThresholdBfvParamsPresetName): Promise<BfvParams> {
  await initializeWasm()
  const params = get_bfv_params(presetName)
  return {
    degree: Number(params.degree),
    plaintextModulus: params.plaintext_modulus as bigint,
    moduli: params.moduli as bigint[],
    error1Variance: params.error1_variance,
  }
}

// The wasm writes witness values below 2^63 as JSON numbers. JSON.parse rounds those above 2^53, and
// noir_js rejects them, so quote them first. String tokens are matched whole to leave their digits intact.
export function parseCircuitInputs(json: string): CircuitInputs {
  const exact = json.replace(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g, (token) =>
    /^-?\d+$/.test(token) && !Number.isSafeInteger(Number(token)) ? `"${token}"` : token,
  )
  return JSON.parse(exact)
}

export async function getThresholdBfvParamsSet(presetName: ThresholdBfvParamsPresetName): Promise<BfvParams> {
  return resolveParams(presetName)
}

export async function generatePublicKey(presetName: ThresholdBfvParamsPresetName): Promise<Uint8Array> {
  const params = await resolveParams(presetName)
  return generate_public_key(params.degree, params.plaintextModulus, BigUint64Array.from(params.moduli))
}

export async function computePublicKeyCommitment(pk: Uint8Array, presetName: ThresholdBfvParamsPresetName): Promise<Uint8Array> {
  const params = await resolveParams(presetName)
  return compute_pk_commitment(pk, params.degree, params.plaintextModulus, BigUint64Array.from(params.moduli))
}

/**
 * Computes the commitment of the key that a user-data encryption proof encrypts under. The proof outputs
 * it as its public-key commitment (public input 2 of an l-BFV proof).
 *
 * For a plain key this equals `computePublicKeyCommitment`. For an l-BFV key envelope it commits to the
 * component-0 encryption key (row 0 of the committee key). `computePublicKeyCommitment` of an envelope is
 * a different value: the whole-envelope commitment that the registry stores and `getE3PublicKey` returns.
 */
export async function computeEncryptionKeyCommitment(pk: Uint8Array, presetName: ThresholdBfvParamsPresetName): Promise<Uint8Array> {
  const params = await resolveParams(presetName)
  return compute_encryption_key_commitment(pk, params.degree, params.plaintextModulus, BigUint64Array.from(params.moduli))
}

/**
 * Checks that an l-BFV user-data encryption proof is bound to the committee key of one E3. This is the
 * verifier-side check that goes with the proof's own verification. Pass `proof.publicInputs`, the
 * assembled committee key (an l-BFV key envelope) of the E3, and the E3's registry commitment
 * (`getE3PublicKey(e3Id)`). It returns `true` only when all of these hold:
 *
 * 1. The envelope hashes to the registry commitment, so it is the key that the DKG proof authenticated.
 *    This covers every row of the key, including row 0.
 * 2. Public inputs 0 and 1 equal the VK chains of the preset's proof bundle
 *    (`getUserDataEncryptionVkChains`).
 * 3. Public input 2 equals the commitment of row 0 of that envelope (`computeEncryptionKeyCommitment`).
 *    It is not the whole-envelope commitment of step 1: the circuit commits only to the key it
 *    encrypts under, which is `aggregate_pk[0]`.
 *
 * A proof for the key of one E3 fails this check for the key of another E3. It does not check the
 * proof itself, nor public input 3 (compare it to `computeCiphertextCommitment` of the ciphertext) or 4.
 * It returns `false` for a wrong public-input vector. It throws for a preset without an l-BFV proof
 * tree and for key bytes that do not decode.
 */
export async function verifyUserDataEncryptionBinding(
  publicInputs: readonly string[],
  committeeKey: Uint8Array,
  pkCommitment: Uint8Array,
  presetName: ThresholdBfvParamsPresetName,
): Promise<boolean> {
  const chains = await getUserDataEncryptionVkChains(presetName)
  if (publicInputs.length !== 5 || pkCommitment.length !== 32) return false

  let inputs: bigint[]
  try {
    inputs = publicInputs.map((input) => BigInt(input))
  } catch {
    return false
  }
  if (inputs[0] !== BigInt(chains.ct0) || inputs[1] !== BigInt(chains.ct1)) return false

  if (bytesToBigInt(await computePublicKeyCommitment(committeeKey, presetName)) !== bytesToBigInt(pkCommitment)) return false
  return inputs[2] === bytesToBigInt(await computeEncryptionKeyCommitment(committeeKey, presetName))
}

export async function computeCiphertextCommitment(ciphertext: Uint8Array, presetName: ThresholdBfvParamsPresetName): Promise<Uint8Array> {
  const params = await resolveParams(presetName)
  return compute_ct_commitment(ciphertext, params.degree, params.plaintextModulus, BigUint64Array.from(params.moduli))
}

export async function encryptNumber(data: bigint, pk: Uint8Array, presetName: ThresholdBfvParamsPresetName): Promise<Uint8Array> {
  const params = await resolveParams(presetName)
  return bfv_encrypt_number(data, pk, params.degree, params.plaintextModulus, BigUint64Array.from(params.moduli))
}

export async function encryptVector(data: BigUint64Array, pk: Uint8Array, presetName: ThresholdBfvParamsPresetName): Promise<Uint8Array> {
  const params = await resolveParams(presetName)
  return bfv_encrypt_vector(data, pk, params.degree, params.plaintextModulus, BigUint64Array.from(params.moduli))
}

export async function encryptNumberAndGenInputs(
  data: bigint,
  pk: Uint8Array,
  presetName: ThresholdBfvParamsPresetName,
): Promise<EncryptedValueAndPublicInputs> {
  const params = await resolveParams(presetName)
  const [encryptedData, circuitInputs] = bfv_verifiable_encrypt_number(
    data,
    pk,
    params.degree,
    params.plaintextModulus,
    BigUint64Array.from(params.moduli),
  )
  return { encryptedData, circuitInputs: parseCircuitInputs(circuitInputs) }
}

export async function encryptNumberAndGenProof(
  data: bigint,
  pk: Uint8Array,
  presetName: ThresholdBfvParamsPresetName,
): Promise<VerifiableEncryptionResult> {
  const { circuitInputs, encryptedData } = await encryptNumberAndGenInputs(data, pk, presetName)
  const proof = await generateProof(circuitInputs, presetName)
  return { encryptedData, proof }
}

export async function encryptVectorAndGenInputs(
  data: BigUint64Array,
  pk: Uint8Array,
  presetName: ThresholdBfvParamsPresetName,
): Promise<EncryptedValueAndPublicInputs> {
  const params = await resolveParams(presetName)
  const [encryptedData, circuitInputs] = bfv_verifiable_encrypt_vector(
    data,
    pk,
    params.degree,
    params.plaintextModulus,
    BigUint64Array.from(params.moduli),
  )
  return { encryptedData, circuitInputs: parseCircuitInputs(circuitInputs) }
}

export async function encryptVectorAndGenProof(
  data: BigUint64Array,
  pk: Uint8Array,
  presetName: ThresholdBfvParamsPresetName,
): Promise<VerifiableEncryptionResult> {
  const { circuitInputs, encryptedData } = await encryptVectorAndGenInputs(data, pk, presetName)
  const proof = await generateProof(circuitInputs, presetName)
  return { encryptedData, proof }
}
