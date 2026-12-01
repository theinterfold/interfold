// SPDX-License-Identifier: LGPL-3.0-only
import { getBytes, hexlify } from "ethers";

import { CIRCUIT_DIMENSIONS } from "../bfv";

export function decodeBenchmarkPlaintext(value: unknown): Uint8Array {
  if (
    !Array.isArray(value) ||
    value.length !== CIRCUIT_DIMENSIONS.plaintextByteLen
  )
    throw new Error(
      `Expected ${CIRCUIT_DIMENSIONS.plaintextByteLen} plaintext bytes`,
    );
  for (const byte of value) {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255)
      throw new Error("Invalid plaintext byte");
  }
  return Uint8Array.from(value);
}

/** Decode the same nonempty proof and whole public fields as Rust's artifact_measures. */
export function decodeBenchmarkProof(
  proofHex: string,
  publicInputsHex: string,
) {
  const bytes = (hex: string) =>
    getBytes(hex.startsWith("0x") ? hex : `0x${hex}`);
  const proof = bytes(proofHex);
  const inputs = bytes(publicInputsHex);
  if (proof.length === 0) throw new Error("Empty folded proof");
  if (inputs.length === 0 || inputs.length % 32 !== 0)
    throw new Error("Expected nonempty 32-byte-aligned public inputs");
  const fields: string[] = [];
  for (let i = 0; i < inputs.length; i += 32)
    fields.push(hexlify(inputs.subarray(i, i + 32)));
  return { proof, fields };
}
