// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { hexToBytes, isHex, keccak256, type Hex } from 'viem'

import type { CommitteePublicKeyChunkPublishedData } from './events/types'

export const MAX_COMMITTEE_PUBLIC_KEY_BYTES = 16 * 1024 * 1024
export const MAX_COMMITTEE_PUBLIC_KEY_CHUNK_BYTES = 90 * 1024
export const DEFAULT_MAX_TRACKED_COMMITTEE_KEYS = 128
export const DEFAULT_MAX_BUFFERED_COMMITTEE_KEY_BYTES = 64 * 1024 * 1024
const LBFV_KEY_ENVELOPE_MAGIC = new TextEncoder().encode('IFLBFVKE')
const LBFV_KEY_ENVELOPE_HEADER_BYTES = 18
const LBFV_KEY_ENVELOPE_SCHEMA_VERSION = 3

/**
 * A complete committee public key. `publicKey` is NOT authenticated: validate it against `pkCommitment`
 * with `InterfoldSDK.validatePublicKeyCommitment` before you encrypt to it.
 */
export interface AssembledCommitteePublicKey {
  e3Id: bigint
  nodes: string[]
  pkCommitment: Hex
  publicKey: Uint8Array
}

/** One distinct chunk value. Every assembly that received these exact bytes holds a reference to the same copy. */
interface StoredChunk {
  bytes: Uint8Array
  references: number
}

interface Assembly {
  nodes: string[]
  pkCommitment: Hex
  candidateHash: Hex
  totalLength: number
  chunks: Array<StoredChunk | undefined>
  /** The bytes of the chunks this assembly holds, shared or not. */
  receivedBytes: number
  /** The order in which the assembler first saw this candidate from its publisher; lower is earlier. */
  sequence: number
  /** The prefix of the keys of this assembly's chunks in the chunk store: E3, candidate hash and a chunk index follow. */
  chunkKeyPrefix: string
}

/**
 * Reassembles the deterministic public-key chunks emitted by the registry.
 *
 * The first candidate emitted by each publisher is the only candidate accepted
 * from that publisher. This matches ciphernode and indexer recovery behavior.
 * The registry lets only committee members publish, so an E3 has at most one
 * candidate per committee member: the assembler tracks at most `nodes.length`
 * candidates for an E3, the committee size that every chunk event carries.
 *
 * Each publisher has its own assembly. Publishers of the same E3 that send the
 * same bytes for a chunk of the same candidate share one stored copy, and the
 * buffer limit counts each stored copy once. Honest publishers all stream the
 * same key, so they cost one copy. A publisher that claims a candidate hash but
 * sends other bytes gets its own copy, fails its own hash check, and does not
 * change the assemblies of the other publishers.
 *
 * When the buffer is full, the assembler evicts other E3s first. Then it evicts
 * assemblies of the same E3 that rank lower than the assembly that needs room.
 * Support is the number of publishers that selected the same candidate hash.
 * An assembly with less support ranks lower. Among equal support, an assembly
 * with fewer bytes ranks lower, then one that started later. An evicted honest
 * assembly can recover, because each later honest publisher streams the whole key.
 *
 * SECURITY: `add` returns the first candidate that completes. The chunks match
 * the candidate hash, but that hash comes from the publisher. The key is NOT
 * authenticated: a single committee member can publish a key of its own, and
 * the assembler returns it if it completes first. The caller MUST check the
 * returned `publicKey` against the returned `pkCommitment` (the proven
 * on-chain commitment) with `InterfoldSDK.validatePublicKeyCommitment`, and
 * MUST NOT encrypt to a key that fails the check. When a key fails the check,
 * keep calling `add`: another publisher can still complete the correct key.
 * The assembler does not check this itself, because it has no BFV parameter preset.
 */
export class CommitteePublicKeyAssembler {
  private readonly selectedCandidates = new Map<string, Hex>()
  private readonly assemblies = new Map<string, Assembly>()
  /** The distinct chunk copies, by E3, candidate hash and chunk index. Their bytes are what the buffer limit counts. */
  private readonly storedChunks = new Map<string, StoredChunk[]>()
  private readonly invalidAssemblies = new Set<string>()
  private readonly completedAssemblies = new Set<string>()
  private readonly trackedE3s = new Map<string, true>()
  /** E3s the caller has called `clear` on; their late chunks are ignored instead of re-buffered. */
  private readonly clearedE3s = new Set<string>()
  private bufferedBytes = 0
  private nextSequence = 0

  constructor(
    private readonly maxTrackedE3s = DEFAULT_MAX_TRACKED_COMMITTEE_KEYS,
    private readonly maxBufferedBytes = DEFAULT_MAX_BUFFERED_COMMITTEE_KEY_BYTES,
  ) {
    if (!Number.isInteger(maxTrackedE3s) || maxTrackedE3s < 1) {
      throw new Error('Maximum tracked committee-key count must be a positive integer')
    }
    if (!Number.isInteger(maxBufferedBytes) || maxBufferedBytes < MAX_COMMITTEE_PUBLIC_KEY_BYTES) {
      throw new Error('Maximum buffered committee-key bytes must support one complete key')
    }
  }

  add(event: CommitteePublicKeyChunkPublishedData): AssembledCommitteePublicKey | undefined {
    const e3Key = event.e3Id.toString()
    const metadata = validateEvent(event)
    if (this.clearedE3s.has(e3Key)) return undefined
    this.track(e3Key)
    const publisherKey = `${e3Key}:${event.publisher.toLowerCase()}`
    const selectedCandidate = this.selectedCandidates.get(publisherKey)
    if (selectedCandidate && selectedCandidate.toLowerCase() !== metadata.candidateHash.toLowerCase()) {
      return undefined
    }
    if (!selectedCandidate) {
      // One candidate per committee member: the committee size bounds the candidates of this E3.
      if (this.selectedCandidateCount(e3Key) >= event.nodes.length) return undefined
      this.selectedCandidates.set(publisherKey, metadata.candidateHash)
    }

    const candidateKey = metadata.candidateHash.toLowerCase()
    const assemblyKey = `${publisherKey}:${candidateKey}`
    if (this.completedAssemblies.has(assemblyKey)) return undefined
    if (this.invalidAssemblies.has(assemblyKey)) return undefined
    const assembly = this.assemblies.get(assemblyKey) ?? {
      nodes: [...event.nodes],
      pkCommitment: metadata.pkCommitment,
      candidateHash: metadata.candidateHash,
      totalLength: event.totalLength,
      chunks: Array.from<StoredChunk | undefined>({ length: event.chunkCount }).fill(undefined),
      receivedBytes: 0,
      sequence: this.nextSequence++,
      chunkKeyPrefix: `${e3Key}:${candidateKey}:`,
    }

    if (!metadataMatches(assembly, event, metadata.pkCommitment)) {
      this.discardAssembly(assemblyKey, true)
      return undefined
    }

    const existing = assembly.chunks[event.chunkIndex]
    if (existing && !bytesEqual(existing.bytes, metadata.chunk)) {
      this.discardAssembly(assemblyKey, true)
      return undefined
    }
    if (!existing) {
      // A full buffer is a capacity condition, not evidence against this candidate: drop the chunk only.
      const stored = this.acquireChunk(assemblyKey, e3Key, assembly, event.chunkIndex, metadata.chunk)
      if (!stored) return undefined
      assembly.chunks[event.chunkIndex] = stored
      assembly.receivedBytes += stored.bytes.length
    }
    this.assemblies.set(assemblyKey, assembly)

    if (assembly.chunks.some((chunk) => chunk === undefined)) return undefined

    const publicKey = new Uint8Array(assembly.totalLength)
    let offset = 0
    for (const chunk of assembly.chunks as StoredChunk[]) {
      publicKey.set(chunk.bytes, offset)
      offset += chunk.bytes.length
    }
    if (offset !== assembly.totalLength || keccak256(publicKey).toLowerCase() !== assembly.candidateHash.toLowerCase()) {
      this.discardAssembly(assemblyKey, true)
      return undefined
    }

    if (isLbfvKeyEnvelope(publicKey) && !hasValidLbfvKeyEnvelopeHeader(publicKey)) {
      this.discardAssembly(assemblyKey, true)
      return undefined
    }

    this.completedAssemblies.add(assemblyKey)
    this.discardAssembly(assemblyKey, false)
    return {
      e3Id: event.e3Id,
      nodes: assembly.nodes,
      pkCommitment: assembly.pkCommitment,
      publicKey,
    }
  }

  /**
   * Releases the state for one E3 and ignores its later chunks. Other publishers keep emitting the same key
   * after the first one completes; without this, those chunks would be buffered again and never complete.
   */
  clear(e3Id: bigint): void {
    const e3Key = e3Id.toString()
    this.trackedE3s.delete(e3Key)
    this.dropE3(e3Key)
    this.clearedE3s.delete(e3Key)
    this.clearedE3s.add(e3Key)
    while (this.clearedE3s.size > this.maxTrackedE3s) {
      const oldest = this.clearedE3s.values().next().value
      if (oldest === undefined) return
      this.clearedE3s.delete(oldest)
    }
  }

  /** The bytes of the distinct chunk copies retained in incomplete assemblies. A copy that many assemblies share counts once. */
  get bufferedByteLength(): number {
    return this.bufferedBytes
  }

  private track(e3Key: string): void {
    this.trackedE3s.delete(e3Key)
    this.trackedE3s.set(e3Key, true)
    while (this.trackedE3s.size > this.maxTrackedE3s) {
      const oldest = this.trackedE3s.keys().next().value
      if (oldest === undefined) return
      this.trackedE3s.delete(oldest)
      this.dropE3(oldest)
    }
  }

  private dropE3(e3Key: string): void {
    const prefix = `${e3Key}:`
    for (const key of this.selectedCandidates.keys()) {
      if (key.startsWith(prefix)) this.selectedCandidates.delete(key)
    }
    for (const key of [...this.assemblies.keys()]) {
      if (key.startsWith(prefix)) this.discardAssembly(key, false)
    }
    for (const key of this.invalidAssemblies) {
      if (key.startsWith(prefix)) this.invalidAssemblies.delete(key)
    }
    for (const key of this.completedAssemblies) {
      if (key.startsWith(prefix)) this.completedAssemblies.delete(key)
    }
  }

  /**
   * Returns the stored copy of `bytes` for chunk `index` of `assembly`. An identical copy is shared. A new
   * copy needs room: when none is possible, it returns `undefined` and stores nothing.
   */
  private acquireChunk(assemblyKey: string, e3Key: string, assembly: Assembly, index: number, bytes: Uint8Array): StoredChunk | undefined {
    const storeKey = `${assembly.chunkKeyPrefix}${index}`
    const shared = this.storedChunks.get(storeKey)?.find((stored) => bytesEqual(stored.bytes, bytes))
    if (shared) {
      shared.references += 1
      return shared
    }
    if (!this.makeRoom(assemblyKey, e3Key, assembly, bytes.length)) return undefined

    const stored: StoredChunk = { bytes, references: 1 }
    const variants = this.storedChunks.get(storeKey)
    if (variants) variants.push(stored)
    else this.storedChunks.set(storeKey, [stored])
    this.bufferedBytes += bytes.length
    return stored
  }

  /**
   * Frees room for `bytes` more stored bytes, or returns `false`.
   *
   * It evicts the least recently used other E3s first. Then it evicts assemblies of the same E3 that rank
   * lower than `assembly`, the lowest first. The rank is the support of the candidate hash, then the bytes
   * held, then an earlier start. An assembly never evicts one that ranks higher, so a publisher that
   * streams fast cannot push out candidates that more publishers back. The highest-ranked assembly can
   * evict all the others, and one key is at most `MAX_COMMITTEE_PUBLIC_KEY_BYTES`, which the buffer holds.
   * So at least one candidate can always finish.
   */
  private makeRoom(assemblyKey: string, e3Key: string, assembly: Assembly, bytes: number): boolean {
    const limit = this.maxBufferedBytes - bytes
    if (this.bufferedBytes <= limit) return true

    for (const other of [...this.trackedE3s.keys()]) {
      if (other === e3Key || !this.hasAssembly(other)) continue
      this.trackedE3s.delete(other)
      this.dropE3(other)
      if (this.bufferedBytes <= limit) return true
    }

    const prefix = `${e3Key}:`
    const support = new Map<string, number>()
    for (const [key, candidateHash] of this.selectedCandidates) {
      if (key.startsWith(prefix)) support.set(candidateHash.toLowerCase(), (support.get(candidateHash.toLowerCase()) ?? 0) + 1)
    }
    const compare = (left: Assembly, right: Assembly): number =>
      (support.get(left.candidateHash.toLowerCase()) ?? 0) - (support.get(right.candidateHash.toLowerCase()) ?? 0) ||
      left.receivedBytes - right.receivedBytes ||
      right.sequence - left.sequence
    const lowerRanked = [...this.assemblies]
      .filter(([key, other]) => key !== assemblyKey && key.startsWith(prefix) && compare(other, assembly) < 0)
      .sort(([, left], [, right]) => compare(left, right))
    for (const [key] of lowerRanked) {
      this.discardAssembly(key, false)
      if (this.bufferedBytes <= limit) return true
    }
    return false
  }

  private hasAssembly(e3Key: string): boolean {
    const prefix = `${e3Key}:`
    for (const key of this.assemblies.keys()) {
      if (key.startsWith(prefix)) return true
    }
    return false
  }

  private selectedCandidateCount(e3Key: string): number {
    const prefix = `${e3Key}:`
    let count = 0
    for (const key of this.selectedCandidates.keys()) {
      if (key.startsWith(prefix)) count += 1
    }
    return count
  }

  /** Removes an assembly and releases its chunks. A stored copy is freed when no assembly refers to it. */
  private discardAssembly(assemblyKey: string, invalid: boolean): void {
    const assembly = this.assemblies.get(assemblyKey)
    if (assembly) {
      assembly.chunks.forEach((chunk, index) => {
        if (!chunk) return
        chunk.references -= 1
        if (chunk.references > 0) return
        const storeKey = `${assembly.chunkKeyPrefix}${index}`
        const variants = this.storedChunks.get(storeKey)?.filter((stored) => stored !== chunk) ?? []
        if (variants.length > 0) this.storedChunks.set(storeKey, variants)
        else this.storedChunks.delete(storeKey)
        this.bufferedBytes -= chunk.bytes.length
      })
      this.assemblies.delete(assemblyKey)
    }
    if (invalid) this.invalidAssemblies.add(assemblyKey)
  }
}

/** Checks the fixed header of an l-BFV key envelope: magic, schema version, zero PK length and exact total length. */
function hasValidLbfvKeyEnvelopeHeader(encoded: Uint8Array): boolean {
  if (encoded.length < LBFV_KEY_ENVELOPE_HEADER_BYTES) return false
  const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength)
  const publicKeyLength = view.getUint32(10, false)
  const relinearizationKeyLength = view.getUint32(14, false)
  return (
    view.getUint16(8, false) === LBFV_KEY_ENVELOPE_SCHEMA_VERSION &&
    publicKeyLength === 0 &&
    relinearizationKeyLength !== 0 &&
    LBFV_KEY_ENVELOPE_HEADER_BYTES + relinearizationKeyLength === encoded.length
  )
}

function isLbfvKeyEnvelope(encoded: Uint8Array): boolean {
  return encoded.length >= LBFV_KEY_ENVELOPE_MAGIC.length && LBFV_KEY_ENVELOPE_MAGIC.every((byte, index) => encoded[index] === byte)
}

function validateEvent(event: CommitteePublicKeyChunkPublishedData): {
  candidateHash: Hex
  pkCommitment: Hex
  chunk: Uint8Array
} {
  if (!isBytes32(event.candidateHash) || !isBytes32(event.pkCommitment)) {
    throw new Error('Committee public-key chunk contains an invalid bytes32 value')
  }
  if (!Number.isInteger(event.totalLength) || event.totalLength <= 0 || event.totalLength > MAX_COMMITTEE_PUBLIC_KEY_BYTES) {
    throw new Error('Committee public-key total length is outside the supported range')
  }
  const expectedChunkCount = Math.ceil(event.totalLength / MAX_COMMITTEE_PUBLIC_KEY_CHUNK_BYTES)
  if (!Number.isInteger(event.chunkCount) || event.chunkCount !== expectedChunkCount) {
    throw new Error('Committee public-key chunk count does not match the total length')
  }
  if (!Number.isInteger(event.chunkIndex) || event.chunkIndex < 0 || event.chunkIndex >= event.chunkCount) {
    throw new Error('Committee public-key chunk index is outside the candidate range')
  }
  if (!isHex(event.chunk)) {
    throw new Error('Committee public-key chunk is not valid hex')
  }

  const chunk = hexToBytes(event.chunk)
  const remaining = event.totalLength - event.chunkIndex * MAX_COMMITTEE_PUBLIC_KEY_CHUNK_BYTES
  const expectedLength = Math.min(remaining, MAX_COMMITTEE_PUBLIC_KEY_CHUNK_BYTES)
  if (chunk.length !== expectedLength) {
    throw new Error('Committee public-key chunk length does not match its index')
  }

  return {
    candidateHash: event.candidateHash as Hex,
    pkCommitment: event.pkCommitment as Hex,
    chunk,
  }
}

function metadataMatches(assembly: Assembly, event: CommitteePublicKeyChunkPublishedData, pkCommitment: Hex): boolean {
  return (
    assembly.totalLength === event.totalLength &&
    assembly.chunks.length === event.chunkCount &&
    assembly.pkCommitment.toLowerCase() === pkCommitment.toLowerCase() &&
    assembly.nodes.length === event.nodes.length &&
    assembly.nodes.every((node, index) => node.toLowerCase() === event.nodes[index]?.toLowerCase())
  )
}

function isBytes32(value: string): value is Hex {
  return /^0x[0-9a-fA-F]{64}$/.test(value)
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index])
}
