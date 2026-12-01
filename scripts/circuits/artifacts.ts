#!/usr/bin/env tsx
// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { execFileSync, execSync } from 'child_process'
import { createHash } from 'crypto'
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'fs'
import { dirname, join, relative, resolve } from 'path'
import { isDeepStrictEqual } from 'node:util'
import type { CircuitCommittee, CircuitPreset } from './constants'
import requiredArtifacts from '../../crates/zk/prover/required-artifacts.json'
import supportedConfigurations from '../../crates/zk/prover/supported-configurations.json'
import secureDkg from '../../circuits/qualification/sync-secure-8192/minimum/dkg-publication.json'
import secureDecryption from '../../circuits/qualification/sync-secure-8192/minimum/manifest.json'

const BRANCH = 'circuit-artifacts'
const ROOT = resolve(__dirname, '../..')
const DIST = join(ROOT, 'dist', 'circuits')
const METADATA_FILES = new Set(['.git', 'SOURCE_HASH', 'SHA256SUMS', 'checksums.json'])
// The release matrix is the file that the Rust installer requires, so both read the same pairs.
export const RELEASE_REQUIRED_PAIRS = supportedConfigurations.map(
  ([preset, committee]) => [preset as CircuitPreset, committee as CircuitCommittee] as const,
)
const SYNC_MINIMUM_FILES = new Set([
  ...requiredArtifactMarkers('sync-secure-8192', 'minimum'),
  join('sync-secure-8192', 'minimum', '.build-stamp.json'),
])

const run = (cmd: string, cwd = ROOT) => execSync(cmd, { encoding: 'utf-8', cwd, stdio: 'pipe' }).trim()
const runV = (cmd: string, cwd = ROOT) => execSync(cmd, { cwd, stdio: 'inherit' })

function copyArtifactsInto(target: string): void {
  for (const preset of readdirSync(DIST)) {
    if (METADATA_FILES.has(preset)) continue
    const presetPath = join(DIST, preset)
    if (!statSync(presetPath).isDirectory()) continue

    for (const committee of readdirSync(presetPath)) {
      const localPair = join(presetPath, committee)
      if (!statSync(localPair).isDirectory()) continue

      const remotePair = join(target, preset, committee)
      if (existsSync(remotePair)) rmSync(remotePair, { recursive: true })
      mkdirSync(join(target, preset), { recursive: true })
      cpSync(localPair, remotePair, { recursive: true })
    }
  }
}

function artifactFiles(dir: string, base = dir): string[] {
  const files: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const file = relative(base, full)
    const synchronized = file.startsWith('sync-')
    if (!synchronized && METADATA_FILES.has(entry)) continue
    const stat = synchronized ? lstatSync(full) : statSync(full)
    if (stat.isDirectory()) {
      files.push(...artifactFiles(full, base))
      continue
    }
    if (synchronized && (!stat.isFile() || !SYNC_MINIMUM_FILES.has(file))) throw new Error(`Unexpected synchronized artifact: ${file}`)
    if (stat.isFile()) files.push(file)
  }
  return files.sort()
}

function refreshChecksums(dir: string): void {
  const sums: Record<string, string> = {}
  const lines: string[] = []

  for (const file of artifactFiles(dir)) {
    const hash = createHash('sha256')
      .update(readFileSync(join(dir, file)))
      .digest('hex')
    sums[file] = hash
    lines.push(`${hash}  ${file}`)
  }

  writeFileSync(join(dir, 'SHA256SUMS'), lines.join('\n') + '\n')
  writeFileSync(
    join(dir, 'checksums.json'),
    JSON.stringify({ algorithm: 'sha256', generated: new Date().toISOString(), files: sums }, null, 2) + '\n',
  )
}

/**
 * Check `checksums.json` as a node's installer does (`crates/zk/prover/src/backend/download.rs`):
 * sha256, at least one file, plain relative paths, every listed file present with its digest, and
 * every artifact listed. Build stamps and the root manifests need no entry.
 */
export function validateChecksums(dir: string): void {
  const manifestPath = join(dir, 'checksums.json')
  if (!existsSync(manifestPath)) throw new Error('checksums.json is missing')
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { algorithm?: string; files?: Record<string, string> }
  if (manifest.algorithm !== 'sha256') throw new Error('checksums.json must use sha256')
  const files = Object.entries(manifest.files ?? {})
  if (files.length === 0) throw new Error('checksums.json lists no files')
  const artifacts = artifactFiles(dir)
  const listed = new Set<string>()
  for (const [file, digest] of files) {
    if (file.startsWith('/') || file.split('/').some((part) => part === '' || part === '.' || part === '..')) {
      throw new Error(`checksums.json lists an invalid path: ${file}`)
    }
    const path = join(dir, file)
    if (!existsSync(path) || !statSync(path).isFile()) throw new Error(`checksums.json lists a missing file: ${file}`)
    const actual = createHash('sha256').update(readFileSync(path)).digest('hex')
    if (actual !== digest) throw new Error(`checksums.json has the wrong digest for ${file}`)
    listed.add(file)
  }
  for (const file of artifacts) {
    if (!file.endsWith('.build-stamp.json') && !listed.has(file)) {
      throw new Error(`checksums.json does not list ${file}`)
    }
  }
}

function stampFiles(dir: string): string[] {
  const stamps: string[] = []
  for (const file of artifactFiles(dir)) {
    if (file.endsWith('.build-stamp.json')) stamps.push(file)
  }
  return stamps
}

export function requiredArtifactMarkers(preset: string, committee: string): string[] {
  if (preset === 'sync-secure-8192') {
    if (committee !== 'minimum') throw new Error(`Unsupported synchronized committee ${committee}`)
    const files = ['dkg-publication.json', 'manifest.json']
    for (const { path, role, soliditySha256 } of [...secureDkg.circuits, ...secureDecryption.circuits]) {
      files.push(...['json', 'vk', 'vk_hash'].map((ext) => `${path}/${role}.${ext}`))
      if (soliditySha256) files.push(`${path}/SynchronizedHonk.sol`)
    }
    return files.map((file) => join(preset, committee, file))
  }
  return requiredArtifacts.map((artifact) => join(preset, committee, artifact))
}

type BuildStamp = {
  preset?: string
  committee?: string
  sourceHash?: string
}

function sourceHashForPair(preset: string, committee: string): string {
  return execFileSync('pnpm', ['--silent', 'build:circuits', 'hash', '--preset', preset, '--committee', committee], {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

function validatePair(
  dir: string,
  preset: string,
  committee: string,
  expectedSourceHash: (preset: string, committee: string) => string,
): void {
  const stampFile = join(preset, committee, '.build-stamp.json')
  const stampPath = join(dir, stampFile)
  if (!existsSync(stampPath)) {
    throw new Error(`Missing circuit build stamp: ${stampFile}`)
  }

  let stamp: BuildStamp
  try {
    stamp = JSON.parse(readFileSync(stampPath, 'utf8')) as BuildStamp
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new Error(`Invalid circuit build stamp ${stampFile}: ${message}`)
  }
  if (stamp.preset !== preset || stamp.committee !== committee || !stamp.sourceHash) {
    throw new Error(`Invalid circuit build stamp ${stampFile}: expected preset=${preset}, committee=${committee}, and a sourceHash`)
  }

  const expected = expectedSourceHash(preset, committee)
  if (stamp.sourceHash !== expected) {
    throw new Error(
      `Stale circuit artifacts at ${preset}/${committee}: ` +
        `stamp=${stamp.sourceHash}, expected=${expected}. Rebuild that pair before pushing.`,
    )
  }

  const missing = requiredArtifactMarkers(preset, committee).filter((marker) => !existsSync(join(dir, marker)))
  if (missing.length > 0) {
    throw new Error(`Incomplete circuit artifacts at ${preset}/${committee}: missing ${missing[0]}. Rebuild that pair before pushing.`)
  }
}

function argValue(name: string): string | undefined {
  const arg = process.argv.find((value) => value.startsWith(`${name}=`))
  if (arg) return arg.slice(name.length + 1)

  const index = process.argv.indexOf(name)
  if (index >= 0) return process.argv[index + 1]

  return undefined
}

function validateSourceHash(dir: string, expectedHash: string): void {
  const sourceHashPath = join(dir, 'SOURCE_HASH')
  if (!existsSync(sourceHashPath)) {
    throw new Error('circuit-artifacts branch is missing SOURCE_HASH; cannot verify it matches the released source.')
  }

  const pulledHash = readFileSync(sourceHashPath, 'utf8').trim()
  if (pulledHash !== expectedHash) {
    throw new Error(
      `circuit-artifacts is stale (SOURCE_HASH=${pulledHash}, expected ${expectedHash}). ` +
        'Rebuild and re-push the required preset/committee pairs, then run: pnpm store:circuits push',
    )
  }
}

export function validateReleaseArtifacts(
  dir: string,
  expectedSourceHash: (preset: string, committee: string) => string = sourceHashForPair,
): void {
  for (const [preset, committee] of RELEASE_REQUIRED_PAIRS) {
    validatePair(dir, preset, committee, expectedSourceHash)
  }
}

export function validateArtifactSet(
  dir: string,
  expectedSourceHash: (preset: string, committee: string) => string = sourceHashForPair,
): void {
  const requiredStamps = new Set(RELEASE_REQUIRED_PAIRS.map(([preset, committee]) => join(preset, committee, '.build-stamp.json')))
  const retainedStamps = stampFiles(dir)
  for (const stampFile of retainedStamps) {
    if (!requiredStamps.has(stampFile)) {
      throw new Error(`Unexpected circuit build stamp: ${stampFile}`)
    }
  }
  if (retainedStamps.length !== requiredStamps.size) {
    throw new Error(`Expected exactly ${requiredStamps.size} circuit build stamps, got ${retainedStamps.length}`)
  }
  validateReleaseArtifacts(dir, expectedSourceHash)
}

async function push() {
  if (!existsSync(DIST)) {
    console.error('❌ No artifacts. Run: pnpm build:circuits')
    process.exit(1)
  }

  const replace = process.argv.includes('--replace')
  const hash = sourceHashForPair('all', 'all')
  const remote = run('git remote get-url origin')
  const tmp = join(ROOT, '.tmp-circuits')

  if (existsSync(tmp)) rmSync(tmp, { recursive: true })

  const branchExists = run(`git ls-remote --heads origin ${BRANCH}`).includes(BRANCH)

  if (branchExists) {
    runV(`git clone --depth 1 --branch ${BRANCH} --single-branch ${remote} ${tmp}`)
    if (replace) {
      for (const f of readdirSync(tmp)) if (f !== '.git') rmSync(join(tmp, f), { recursive: true })
    }
  } else {
    mkdirSync(tmp)
    run('git init', tmp)
    run(`git remote add origin ${remote}`, tmp)
    run(`git checkout -b ${BRANCH}`, tmp)
  }

  copyArtifactsInto(tmp)
  prepareRelease(tmp, hash)

  run('git add -A', tmp)
  try {
    run(`git commit -m "circuits: ${hash}"`, tmp)
  } catch {
    console.log('✅ No changes')
    rmSync(tmp, { recursive: true })
    return
  }
  runV(`git push origin ${BRANCH}`, tmp)
  console.log(`✅ Pushed (${hash})`)

  rmSync(tmp, { recursive: true })
}

function prepareRelease(directory: string, hash: string): void {
  validateArtifactSet(directory)
  // A partial push can combine pairs from two builds. Derive the catalogue from the
  // complete tree before writing its lookup key; never replace a pair's build stamp.
  execFileSync('pnpm', ['build:circuits', 'prepare-vk-commitments', '--output', directory], { cwd: ROOT, stdio: 'inherit' })
  if (!readFileSync(join(directory, 'vk-commitments.json')).equals(readFileSync(join(ROOT, 'circuits/vk-commitments.json')))) {
    throw new Error('Prepared archive catalogue does not match the exact checkout catalogue')
  }
  writeFileSync(join(directory, 'SOURCE_HASH'), hash)
  refreshChecksums(directory)
}

/**
 * Rewrite the published build stamps after a change of the source-hash scheme.
 *
 * The circuit artifacts do not change. The operator supplies the hash that the current tree
 * produced under the previous scheme. That value proves that the published artifacts come from
 * this tree, so the recomputed stamps describe the same build and no rebuild is necessary.
 */
async function restamp() {
  const previousHash = argValue('--expect-source-hash')
  if (!previousHash) {
    console.error('❌ restamp requires --expect-source-hash <hash the current tree produced under the previous scheme>')
    process.exit(1)
  }

  const hash = sourceHashForPair('all', 'all')
  const remote = run('git remote get-url origin')
  const tmp = join(ROOT, '.tmp-circuits')
  if (existsSync(tmp)) rmSync(tmp, { recursive: true })
  runV(`git clone --depth 1 --branch ${BRANCH} --single-branch ${remote} ${tmp}`)

  const published = readFileSync(join(tmp, 'SOURCE_HASH'), 'utf8').trim()
  if (published !== previousHash) {
    console.error(
      `❌ circuit-artifacts records SOURCE_HASH=${published}, not ${previousHash}. That branch holds another build; rebuild it instead.`,
    )
    process.exit(1)
  }
  if (published === hash) {
    console.log('✅ Stamps already match this tree')
    rmSync(tmp, { recursive: true })
    return
  }

  for (const [preset, committee] of RELEASE_REQUIRED_PAIRS) {
    const stampPath = join(tmp, preset, committee, '.build-stamp.json')
    const stamp = JSON.parse(readFileSync(stampPath, 'utf8')) as BuildStamp
    writeFileSync(stampPath, JSON.stringify({ ...stamp, sourceHash: sourceHashForPair(preset, committee) }, null, 2) + '\n')
  }
  writeFileSync(join(tmp, 'SOURCE_HASH'), hash)
  refreshChecksums(tmp)

  // Status columns do not survive the trim in `run`. Name-only listings carry paths alone.
  const touchedArtifacts = [run('git diff --name-only HEAD', tmp), run('git ls-files --others --exclude-standard', tmp)]
    .join('\n')
    .split('\n')
    .map((line) => line.trim())
    .filter((path) => path.length > 0 && !METADATA_FILES.has(path) && !path.endsWith('.build-stamp.json'))
  if (touchedArtifacts.length > 0) {
    console.error(`❌ restamp changed a circuit artifact (${touchedArtifacts[0]}). It may only rewrite build stamps.`)
    process.exit(1)
  }

  validateArtifactSet(tmp)
  run('git add -A', tmp)
  run(`git commit -m "circuits: restamp ${published} -> ${hash}"`, tmp)
  runV(`git push origin ${BRANCH}`, tmp)
  console.log(`✅ Restamped (${published} -> ${hash})`)

  rmSync(tmp, { recursive: true })
}

export function findArtifactRevision(root: string, reference: string, sourceHash?: string): string {
  const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
  if (sourceHash === undefined) return git('rev-parse', reference)
  const revisions = git('rev-list', '--first-parent', reference).split('\n')
  for (const revision of revisions) {
    if (!git('ls-tree', '--name-only', revision, '--', 'SOURCE_HASH')) continue
    if (git('show', `${revision}:SOURCE_HASH`) === sourceHash) return revision
  }
  throw new Error(`No published circuit artifacts match SOURCE_HASH=${sourceHash}. Build and push the required preset/committee pairs.`)
}

async function pull() {
  const latest = process.argv.includes('--latest')
  const compatible = process.argv.includes('--compatible')
  if (latest && compatible) throw new Error('Select --latest or --compatible, not both')
  try {
    run(`git fetch origin ${BRANCH}`)
  } catch (e: any) {
    const isNetworkError =
      e.message?.includes('Could not resolve host') || e.message?.includes('unable to access') || e.message?.includes('Connection refused')
    if (isNetworkError) {
      console.error('❌ Network error fetching branch')
    } else {
      console.error(`❌ Branch '${BRANCH}' not found`)
    }
    process.exit(1)
  }

  // Non-release consumers can use the newest published build. Release pulls stay source-bound.
  if (compatible) {
    const revision = findCompatibleRevision(ROOT, `origin/${BRANCH}`)
    mkdirSync(dirname(DIST), { recursive: true })
    const job = mkdtempSync(join(dirname(DIST), '.published-circuits-'))
    const staged = join(job, 'new')
    const backup = join(job, 'previous')
    try {
      mkdirSync(staged)
      execFileSync('bash', ['-o', 'pipefail', '-c', 'git archive "$1" | tar -x -C "$2"', 'extract', revision, staged], { cwd: ROOT })
      validateChecksums(staged)
      checkCompatibleCommitments(staged)
      installVerifiedArtifacts(staged, DIST, backup)
    } finally {
      if (!existsSync(backup)) rmSync(job, { recursive: true, force: true })
    }
    console.log(`Verified published ${revision} against ${join(ROOT, 'circuits/vk-commitments.json')}`)
    return
  }
  const hash = latest ? undefined : sourceHashForPair('all', 'all')
  const revision = findArtifactRevision(ROOT, `origin/${BRANCH}`, hash)

  if (existsSync(DIST)) rmSync(DIST, { recursive: true })
  mkdirSync(DIST, { recursive: true })

  runV(`git archive ${revision} | tar -x -C "${DIST}"`)
  console.log(`✅ Pulled ${revision} (SOURCE_HASH=${readFileSync(join(DIST, 'SOURCE_HASH'), 'utf8').trim()}) to ${DIST}`)
}

/** Development CI also consumes publications from before the synchronized pair shipped. */
function checkCompatibleCommitments(dir: string): void {
  const check = (preset: string) =>
    execFileSync('pnpm', ['build:circuits', 'check-vk-commitments', '--preset', preset, '--committee', 'all', '--output', dir], {
      cwd: ROOT,
      stdio: 'inherit',
    })
  if (existsSync(join(dir, 'sync-secure-8192'))) {
    check('all')
    return
  }
  // Partial Rust checks verify each pair against its own stored metadata. Bind those
  // records to the checkout's SS catalogue as the full-matrix check would.
  const { pairs } = JSON.parse(readFileSync(join(ROOT, 'circuits/vk-commitments.json'), 'utf8'))
  const presets = new Set<string>()
  for (const pair of pairs) {
    const path = join(dir, pair.preset, pair.committee, 'vk-commitments.json')
    if (!isDeepStrictEqual(pair, JSON.parse(readFileSync(path, 'utf8')))) throw new Error(`Stale VK commitments: ${path}`)
    presets.add(pair.preset)
  }
  for (const preset of presets) check(preset)
}

/** Keep the old installation recoverable until promotion succeeds. All paths are on one filesystem. */
export function installVerifiedArtifacts(staged: string, destination: string, backup: string): void {
  if (!existsSync(destination)) return renameSync(staged, destination)
  renameSync(destination, backup)
  try {
    renameSync(staged, destination)
  } catch (error) {
    try {
      renameSync(backup, destination)
    } catch (restore) {
      throw new AggregateError([error, restore], `Could not restore circuit artifacts. Recovery paths: ${backup}, ${staged}`)
    }
    throw error
  }
  rmSync(backup, { recursive: true })
}

/** CI may reuse a different source revision, but never a different verifier genealogy. */
export function findCompatibleRevision(root: string, reference: string): string {
  const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
  const expected = git('hash-object', 'circuits/vk-commitments.json')
  for (const revision of git('rev-list', '--first-parent', reference).split('\n')) {
    if (git('ls-tree', '--object-only', revision, '--', 'vk-commitments.json') === expected) return revision
  }
  throw new Error(
    'No published circuit artifacts match the checkout VK catalogue; build from this checkout or publish a verified archive for this catalogue',
  )
}

async function verifyRelease() {
  const expectedHash = argValue('--source-hash') ?? sourceHashForPair('all', 'all')

  try {
    validateSourceHash(DIST, expectedHash)
    validateArtifactSet(DIST)
    validateChecksums(DIST)
    execFileSync('pnpm', ['build:circuits', 'check-vk-commitments', '--preset', 'all', '--committee', 'all'], {
      cwd: ROOT,
      stdio: 'inherit',
    })
  } catch (error: any) {
    console.error(`❌ ${error.message}`)
    process.exit(1)
  }

  console.log(`✅ circuit-artifacts verified (SOURCE_HASH=${expectedHash}, required chain artifacts present and checksummed)`)
}

if (require.main === module) {
  const cmd = process.argv[2]
  if (cmd === 'push') push()
  else if (cmd === 'pull') pull()
  else if (cmd === 'verify-release') verifyRelease()
  else if (cmd === 'prepare-release') prepareRelease(DIST, sourceHashForPair('all', 'all'))
  else if (cmd === 'restamp') restamp()
  else if (cmd === 'checksums') refreshChecksums(resolve(argValue('--dir') ?? DIST))
  else
    console.log(
      'Usage: pnpm store:circuits [push [--replace]|pull [--latest | --compatible]|prepare-release|verify-release [--source-hash <hash>]|checksums [--dir <path>]|restamp --expect-source-hash <hash>]',
    )
}
