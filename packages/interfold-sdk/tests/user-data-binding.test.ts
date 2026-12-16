// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import { bytesToHex, toHex } from 'viem'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import {
  computeEncryptionKeyCommitment,
  computePublicKeyCommitment,
  generatePublicKey,
  verifyUserDataEncryptionBinding,
} from '../src/crypto/encrypt'

// The VK chains come from the compiled proof bundle, which the integration suite checks. Fix them here, so the
// binding check runs without compiled circuits. The envelopes and commitments below are real.
const chains = vi.hoisted(() => ({
  ct0: '0x0000000000000000000000000000000000000000000000000000000000000011',
  ct1: '0x0000000000000000000000000000000000000000000000000000000000000022',
}))
vi.mock('../src/crypto/user-data-encryption', () => ({
  generateProof: vi.fn(),
  getUserDataEncryptionVkChains: vi.fn(async () => chains),
}))

const preset = 'INSECURE_THRESHOLD_LBFV'
// Two committees' key envelopes. They come from `crates/bfv/client/tests/fixtures`.
const fixture = (name: string) =>
  new Uint8Array(readFileSync(new URL(`../../../crates/bfv/client/tests/fixtures/${name}`, import.meta.url)))
const ciphertextCommitment = toHex(3n, { size: 32 })
const k1Commitment = toHex(4n, { size: 32 })

describe('l-BFV user-data encryption proof binding', () => {
  let envelopeA: Uint8Array
  let envelopeB: Uint8Array
  let pkCommitmentA: Uint8Array
  let pkCommitmentB: Uint8Array
  let rowZeroA: Uint8Array
  let rowZeroB: Uint8Array

  // The public inputs of a proof that encrypts under row 0 of one committee key. The Rust test
  // `encryption_key_commitment_is_the_proof_commitment_of_row_zero` (`e3-bfv-client`) checks that the
  // real chunked witness commits to the value that `computeEncryptionKeyCommitment` returns.
  const publicInputsFor = (publicKeyCommitment: Uint8Array) => [
    chains.ct0,
    chains.ct1,
    bytesToHex(publicKeyCommitment),
    ciphertextCommitment,
    k1Commitment,
  ]

  beforeAll(async () => {
    envelopeA = fixture('lbfv-envelope-a.bin')
    envelopeB = fixture('lbfv-envelope-b.bin')
    pkCommitmentA = await computePublicKeyCommitment(envelopeA, preset)
    pkCommitmentB = await computePublicKeyCommitment(envelopeB, preset)
    rowZeroA = await computeEncryptionKeyCommitment(envelopeA, preset)
    rowZeroB = await computeEncryptionKeyCommitment(envelopeB, preset)
  })

  it('commits to row 0, not to the whole envelope', async () => {
    expect(rowZeroA).toHaveLength(32)
    expect(rowZeroA).not.toEqual(rowZeroB)
    expect(rowZeroA).not.toEqual(pkCommitmentA)
    expect(pkCommitmentA).not.toEqual(pkCommitmentB)
  })

  it('equals the key commitment for a plain key, which has no rows', async () => {
    const plainKey = await generatePublicKey('INSECURE_THRESHOLD_64')
    expect(await computeEncryptionKeyCommitment(plainKey, 'INSECURE_THRESHOLD_64')).toEqual(
      await computePublicKeyCommitment(plainKey, 'INSECURE_THRESHOLD_64'),
    )
  })

  it('accepts the proof of round A for A and rejects it for B', async () => {
    const publicInputs = publicInputsFor(rowZeroA)
    expect(await verifyUserDataEncryptionBinding(publicInputs, envelopeA, pkCommitmentA, preset)).toBe(true)
    expect(await verifyUserDataEncryptionBinding(publicInputs, envelopeB, pkCommitmentB, preset)).toBe(false)
    // The proof of round B is bound to B in the same way.
    const publicInputsB = publicInputsFor(rowZeroB)
    expect(await verifyUserDataEncryptionBinding(publicInputsB, envelopeB, pkCommitmentB, preset)).toBe(true)
    expect(await verifyUserDataEncryptionBinding(publicInputsB, envelopeA, pkCommitmentA, preset)).toBe(false)
  })

  it('rejects an envelope that does not match the registry commitment of its E3', async () => {
    // The proof is for A and the envelope is A, but the registry commitment is that of B.
    expect(await verifyUserDataEncryptionBinding(publicInputsFor(rowZeroA), envelopeA, pkCommitmentB, preset)).toBe(false)
    // A proof for B and the envelope of B do not make B the key of an E3 whose registry commitment is that of A.
    expect(await verifyUserDataEncryptionBinding(publicInputsFor(rowZeroB), envelopeB, pkCommitmentA, preset)).toBe(false)
  })

  it('rejects the whole-envelope commitment as the proof commitment', async () => {
    expect(await verifyUserDataEncryptionBinding(publicInputsFor(pkCommitmentA), envelopeA, pkCommitmentA, preset)).toBe(false)
  })

  it('rejects other VK chains and a malformed public-input vector', async () => {
    const publicInputs = publicInputsFor(rowZeroA)
    expect(
      await verifyUserDataEncryptionBinding([chains.ct1, chains.ct0, ...publicInputs.slice(2)], envelopeA, pkCommitmentA, preset),
    ).toBe(false)
    expect(await verifyUserDataEncryptionBinding(publicInputs.slice(0, 4), envelopeA, pkCommitmentA, preset)).toBe(false)
    expect(await verifyUserDataEncryptionBinding([...publicInputs, k1Commitment], envelopeA, pkCommitmentA, preset)).toBe(false)
    expect(await verifyUserDataEncryptionBinding(['not a field', ...publicInputs.slice(1)], envelopeA, pkCommitmentA, preset)).toBe(false)
    expect(await verifyUserDataEncryptionBinding(publicInputs, envelopeA, pkCommitmentA.slice(1), preset)).toBe(false)
  })
})
