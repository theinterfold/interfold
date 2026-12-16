// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { getProgramRunnerConfig } from './utils'

export interface ComputeDomain {
  chainId: number
  interfoldAddress: string
  encryptionSchemeId: string
  committeePublicKeyHash: string
}

/**
 * Submit one E3 to the program runner.
 *
 * `committeePublicKey` is the published committee key, already checked against the on-chain
 * commitment: the plain public key for a trBFV E3, and the key envelope that carries the
 * relinearization key for an l-BFV E3. The runner binds it to `domain.committeePublicKeyHash` and
 * refuses an l-BFV E3 that arrives without it.
 */
export async function callFheRunner(
  e3Id: bigint,
  domain: ComputeDomain,
  committeePublicKey: string,
  params: string,
  ciphertextInputs: Array<[string, number]>,
): Promise<void> {
  const { PROGRAM_RUNNER_URL, CALLBACK_URL } = getProgramRunnerConfig()

  const payload = {
    e3_id: e3Id.toString(),
    chain_id: domain.chainId,
    interfold_address: domain.interfoldAddress,
    encryption_scheme_id: domain.encryptionSchemeId,
    committee_public_key_hash: domain.committeePublicKeyHash,
    committee_public_key: committeePublicKey,
    params,
    ciphertext_inputs: ciphertextInputs,
    callback_url: CALLBACK_URL,
  }
  console.log(`Submitting E3 ${e3Id} to FHE runner with ${ciphertextInputs.length} ciphertext input(s)`)

  const response = await fetch(`${PROGRAM_RUNNER_URL}/run_compute`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  })

  if (!response.ok) {
    throw new Error(`FHE Runner failed: ${response.status} ${response.statusText}`)
  }

  const result = await response.json()
  console.log(`✓ FHE Runner accepted E3 ${e3Id}:`, result)
}
