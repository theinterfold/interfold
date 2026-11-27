#!/usr/bin/env tsx
// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

/**
 * Generate (or verify) Solidity verifier contracts from compiled Noir circuits.
 *
 * The Honk Solidity verifiers are committed to git. To keep the committed
 * files in sync with the recursive VKs, this script has two modes:
 *
 *   - `--check` (used by test/benchmark flows): regenerate in memory and
 *     diff against the committed files. Exits non-zero on drift without
 *     touching the working tree. Integration prebuild and CI use this mode so
 *     verifier drift fails instead of rewriting committed contracts mid-test.
 *
 *   - `--write` (default for manual runs): regenerate and overwrite the
 *     committed `.sol` files. Use this when you intentionally bump circuits.
 *
 * Prerequisites:
 *   - `nargo` and `bb` (Barretenberg CLI) must be installed and in PATH
 *   - The default all-pairs mode requires a complete `dist/circuits` matrix.
 *     Use `pnpm store:circuits pull` or build each supported pair first.
 *
 * Usage:
 *   pnpm generate:verifiers                       # Write all supported on-chain verifiers
 *   pnpm generate:verifiers --check               # Verify committed verifiers match VKs (no writes)
 *   pnpm generate:verifiers --circuits pk,fold    # Specific circuits
 *   pnpm generate:verifiers --clean               # Remove existing verifiers first (write mode only)
 *   pnpm generate:verifiers --dry-run             # Show what would be generated
 *   pnpm generate:verifiers --no-compile          # Use artifacts from build:circuits (skips target cleanup)
 */

import { execFileSync, execSync } from 'child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, relative, resolve } from 'path'
import {
  ALL_COMMITTEES,
  ALL_GROUPS,
  ALL_PRESETS,
  CIRCUIT_COMMITTEES,
  CIRCUIT_GROUPS,
  CIRCUIT_PRESETS,
  isPresetCommitteeSupported,
  SUPPORTED_PRESET_COMMITTEE_PAIRS,
  type CircuitCommittee,
  type CircuitGroup,
  type CircuitPreset,
} from './constants'

// ---------------------------------------------------------------------------
// Types & constants
// ---------------------------------------------------------------------------

const LICENSE_HEADER = `// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
`

/**
 * Canonical BFV preset for the committed Honk Solidity verifiers.
 *
 * The on-chain `DkgAggregatorVerifier.sol` / `DecryptionAggregatorVerifier.sol` bake in the
 * recursive VKs of `dkg_aggregator` / `decryption_aggregator`, which are
 * **preset-dependent**: different BFV parameter sets compile to different VKs and therefore
 * different `.sol` bytes. The root directory is pinned to `insecure-64/minimum` because that is
 * the development/CI/benchmark default.
 *
 * Both `--check` and `--write` refuse to run unless the pair's build stamp matches the requested
 * preset, committee, and current source hash. This prevents silently using stale or wrong VKs,
 * for example after
 * `pnpm build:circuits --preset secure-8192 --committee small`, where `circuits/bin/` holds
 * secure artifacts that would generate different `.sol` bytes.
 *
 * The repository commits all supported preset and committee pairs. Rebuild the selected pair and
 * run the generator when its circuits change. Non-canonical outputs land under
 * `honk/<preset>/<committee>/`, not over the canonical files.
 */
const CANONICAL_PRESET = 'insecure-64'

/**
 * Canonical committee for the committed Honk Solidity verifiers under
 * `contracts/verifiers/bfv/honk/`. The committee determines `H` and `T` of the
 * `dkg_aggregator` / `decryption_aggregator` circuits — different presets and committees compile
 * to different recursive VKs, so each non-canonical pair's verifiers must land in a separate
 * directory to coexist on disk. `minimum` is the development/CI default; other pairs generate
 * under `honk/<preset>/<committee>/`.
 */
const CANONICAL_COMMITTEE: CircuitCommittee = CIRCUIT_COMMITTEES.MINIMUM

const BASE_ON_CHAIN_VERIFIER_CIRCUITS = ['dkg_aggregator', 'decryption_aggregator']

function onChainVerifierCircuits(preset: CircuitPreset, committee: CircuitCommittee): string[] {
  if (!isPresetCommitteeSupported(preset, committee)) {
    throw new Error(`Unsupported preset/committee pair (${preset}, ${committee})`)
  }
  return preset === CIRCUIT_PRESETS.INSECURE_LBFV || preset === CIRCUIT_PRESETS.SECURE_16384
    ? [...BASE_ON_CHAIN_VERIFIER_CIRCUITS, 'dkg_aggregator_v2']
    : [...BASE_ON_CHAIN_VERIFIER_CIRCUITS]
}

function verifierContractName(circuit: string): string {
  const pascal = circuit
    .split(/[_-]+/)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join('')
  return `${pascal}Verifier`
}

function verifierPairRelativeDir(preset: CircuitPreset, committee: CircuitCommittee): string {
  return preset === CANONICAL_PRESET && committee === CANONICAL_COMMITTEE ? '' : join(preset, committee)
}

function expectedVerifierRelativePaths(): string[] {
  return SUPPORTED_PRESET_COMMITTEE_PAIRS.flatMap(({ preset, committee }) => {
    const pairDir = verifierPairRelativeDir(preset, committee)
    return onChainVerifierCircuits(preset, committee).map((circuit) => join(pairDir, `${verifierContractName(circuit)}.sol`))
  }).sort()
}

function verifierSolidityFiles(dir: string, base = dir): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter((entry) => !entry.startsWith('.'))
    .flatMap((entry) => {
      const path = join(dir, entry)
      return statSync(path).isDirectory() ? verifierSolidityFiles(path, base) : path.endsWith('.sol') ? [relative(base, path)] : []
    })
}

function assertExactVerifierInventory(rootDir: string): void {
  const verifierDir = join(rootDir, 'packages', 'interfold-contracts', 'contracts', 'verifiers', 'bfv', 'honk')
  const expected = expectedVerifierRelativePaths()
  const actual = verifierSolidityFiles(verifierDir).sort()
  if (actual.join('\n') !== expected.join('\n')) {
    const missing = expected.filter((path) => !actual.includes(path))
    const unexpected = actual.filter((path) => !expected.includes(path))
    throw new Error(
      `Generated verifier inventory does not match the supported circuit matrix.` +
        `${missing.length > 0 ? `\nMissing: ${missing.join(', ')}` : ''}` +
        `${unexpected.length > 0 ? `\nUnexpected: ${unexpected.join(', ')}` : ''}`,
    )
  }
}

function unsupportedVerifierDirs(rootDir: string): string[] {
  const verifierDir = join(rootDir, 'packages', 'interfold-contracts', 'contracts', 'verifiers', 'bfv', 'honk')
  const unsupported: string[] = []
  for (const preset of ALL_PRESETS) {
    for (const committee of ALL_COMMITTEES) {
      if (isPresetCommitteeSupported(preset, committee)) continue
      const pairDir = join(verifierDir, preset, committee)
      if (!existsSync(pairDir)) continue
      unsupported.push(relative(verifierDir, pairDir))
    }
  }
  return unsupported.sort()
}

function pruneUnsupportedVerifierDirs(rootDir: string): string[] {
  const verifierDir = join(rootDir, 'packages', 'interfold-contracts', 'contracts', 'verifiers', 'bfv', 'honk')
  const removed = unsupportedVerifierDirs(rootDir)
  for (const pairDir of removed) {
    rmSync(join(verifierDir, pairDir), { recursive: true })
  }
  return removed
}

function prepareAllSupportedOutput(rootDir: string, options: Pick<GenerateOptions, 'check' | 'clean' | 'dryRun'>): void {
  if (options.check || options.dryRun) return
  if (options.clean) {
    rmSync(join(rootDir, 'packages', 'interfold-contracts', 'contracts', 'verifiers', 'bfv', 'honk'), {
      recursive: true,
      force: true,
    })
    return
  }
  pruneUnsupportedVerifierDirs(rootDir)
}

interface CircuitInfo {
  name: string
  group: CircuitGroup
  path: string
  packageName: string
}

interface GenerateOptions {
  groups?: CircuitGroup[]
  circuits?: string[]
  clean?: boolean
  dryRun?: boolean
  compile?: boolean // compile circuits before generating verifiers
  noCleanTargets?: boolean // skip deleting nargo target dirs before generation
  /**
   * Check mode: generate verifiers into memory and diff against the committed
   * files. Exit non-zero on any drift. No writes to the working tree.
   * Used by test/benchmark/CI flows that must not silently mutate committed
   * verifier contracts.
   */
  check?: boolean
  /** BFV preset whose artifacts in `circuits/bin/` are used for generation/check. */
  preset?: string
  /**
   * Committee whose `H`/`T` baked into the wrapper verifiers should be used.
   * When unset, read from `circuits/bin/.active-preset.json`. Non-canonical
   * pairs land under `honk/<preset>/<committee>/` so they don't overwrite the
   * committed canonical `.sol` files.
   */
  committee?: CircuitCommittee
  /** Override output directory (write mode only). Defaults to committed honk/ path. */
  outputDir?: string
  /** Read prebuilt EVM artifacts from one dist pair without hydrating circuits/bin. */
  artifactDir?: string
}

// ---------------------------------------------------------------------------
// Main class
// ---------------------------------------------------------------------------

class VerifierGenerator {
  private rootDir: string
  private circuitsDir: string
  private verifierDir: string
  private options: GenerateOptions

  constructor(rootDir?: string, options: GenerateOptions = {}) {
    this.rootDir = rootDir ?? resolve(__dirname, '../..')
    this.circuitsDir = join(this.rootDir, 'circuits', 'bin')
    this.options = {
      groups: ALL_GROUPS,
      clean: false,
      compile: true,
      ...options,
    }
    const preset = this.targetPreset()
    const committee = this.targetCommittee()
    // `generate` rejects presets without verifiers; the constructor checks only the committee of a verifier preset.
    if (ALL_PRESETS.some((supported) => supported === preset) && !isPresetCommitteeSupported(preset as CircuitPreset, committee)) {
      throw new Error(`Unsupported preset/committee pair (${preset}, ${committee})`)
    }
    this.verifierDir = options.outputDir !== undefined ? resolve(options.outputDir) : this.defaultVerifierDir(preset, committee)
  }

  private defaultVerifierDir(preset: string, committee: CircuitCommittee): string {
    const honkBase = join(this.rootDir, 'packages', 'interfold-contracts', 'contracts', 'verifiers', 'bfv', 'honk')
    if (preset === CANONICAL_PRESET && committee === CANONICAL_COMMITTEE) {
      return honkBase
    }
    // Non-canonical pairs include both preset and committee so secure-minimum cannot clobber the
    // canonical insecure-minimum verifier.
    return join(honkBase, preset, committee)
  }

  /** Reads `.active-preset.json::committee` or falls back to the canonical committee. */
  private targetCommittee(): CircuitCommittee {
    if (this.options.committee) return this.options.committee
    const activePath = join(this.circuitsDir, '.active-preset.json')
    if (existsSync(activePath)) {
      try {
        const v = JSON.parse(readFileSync(activePath, 'utf-8')) as { committee?: string }
        if (v.committee && (ALL_COMMITTEES as string[]).includes(v.committee)) {
          return v.committee as CircuitCommittee
        }
      } catch {
        // fall through
      }
    }
    return CANONICAL_COMMITTEE
  }

  async generate(): Promise<void> {
    const mode = this.options.check ? 'Checking' : 'Generating'
    console.log(`🔮 ${mode} Solidity verifiers from Noir circuits...\n`)

    const targetPreset = this.targetPreset()
    if (!ALL_PRESETS.some((preset) => preset === targetPreset)) throw new Error(`Unsupported verifier preset: ${targetPreset}`)
    this.checkTool('nargo --version', 'nargo')
    this.checkTool('bb --version', 'bb')

    const targetCommittee = this.targetCommittee()

    if (!this.options.dryRun) {
      this.assertPresetBuilt(targetPreset)
      if (!this.options.artifactDir) {
        this.assertCircuitsBinActivePreset(targetPreset)
        this.assertCircuitsBinActiveCommittee(targetCommittee)
      }
    }

    const circuits = this.discoverCircuits()
    const found = new Set(circuits.map((circuit) => circuit.name))
    const missing = [...new Set(this.options.circuits || [])].filter((name) => !found.has(name))
    if (missing.length > 0) {
      throw new Error(`Cannot find requested circuits: ${missing.join(', ')}`)
    }
    if (circuits.length === 0) {
      throw new Error(`No circuits found in ${this.circuitsDir}`)
    }

    console.log(`   Found ${circuits.length} circuit(s)\n`)

    if (this.options.dryRun) {
      console.log('   Would generate verifiers for:', circuits.map((c) => `${c.group}/${c.name}`).join(', '))
      console.log(`   Output directory: ${this.verifierDir}`)
      return
    }

    // Clean stale nargo build caches unless caller just ran build:circuits (--no-compile / --no-clean-targets).
    if (!this.options.noCleanTargets && this.options.compile !== false) {
      this.cleanTargetDirs(circuits)
    }

    if (this.options.check && this.options.clean) {
      throw new Error('--check and --clean are mutually exclusive (check must not mutate the working tree)')
    }

    // In write mode, prepare output directory.
    if (!this.options.check) {
      if (this.options.clean && existsSync(this.verifierDir)) {
        rmSync(this.verifierDir, { recursive: true })
        console.log('   🗑️  Cleaned existing verifier directory')
      }
      mkdirSync(this.verifierDir, { recursive: true })
    } else if (!existsSync(this.verifierDir)) {
      throw new Error(`--check requires the committed verifier directory to exist: ${this.verifierDir}`)
    }

    // Pre-flight: two circuits with the same leaf name would silently overwrite each other's .sol.
    const seen = new Map<string, string>()
    for (const circuit of circuits) {
      const contractFile = `${this.toContractName(circuit.name)}.sol`
      const prior = seen.get(contractFile)
      if (prior) {
        throw new Error(
          `Duplicate Solidity verifier filename ${contractFile} for circuits ` +
            `${prior} and ${circuit.group}/${circuit.name}; rename one of the circuits or ` +
            `extend toContractName to include the group prefix.`,
        )
      }
      seen.set(contractFile, `${circuit.group}/${circuit.name}`)
    }

    const processed: string[] = []
    const drift: { circuit: string; file: string; reason: string }[] = []
    const errors: string[] = []

    for (const circuit of circuits) {
      try {
        const result = this.generateVerifier(circuit)
        processed.push(result.outputPath)
        if (this.options.check) {
          if (!existsSync(result.outputPath)) {
            drift.push({
              circuit: `${circuit.group}/${circuit.name}`,
              file: result.outputPath,
              reason: 'committed file is missing',
            })
          } else {
            const committed = readFileSync(result.outputPath, 'utf-8')
            if (committed !== result.content) {
              drift.push({
                circuit: `${circuit.group}/${circuit.name}`,
                file: result.outputPath,
                reason: 'content differs from committed file',
              })
            }
          }
        }
      } catch (error: any) {
        errors.push(`${circuit.group}/${circuit.name}: ${error.message}`)
        console.error(`   ✗ ${circuit.group}/${circuit.name}: ${error.message}`)
      }
    }

    if (errors.length > 0) {
      console.error(`\n❌ ${errors.length} error(s):`)
      for (const e of errors) console.error(`   • ${e}`)
      throw new Error(`${errors.length} Solidity verifier generation error(s)`)
    }

    if (this.options.check) {
      if (drift.length > 0) {
        console.error(`\n❌ ${drift.length} Solidity verifier(s) drift from current circuit VKs:`)
        for (const d of drift) {
          console.error(`   • ${d.circuit} (${basename(d.file)}): ${d.reason}`)
        }
        console.error(
          `\n   The committed Honk verifiers under contracts/verifiers/bfv/honk are out of sync\n` +
            `   with the circuits' recursive VKs. This usually means:\n` +
            `     - You ran 'pnpm build:circuits' against a different Noir/bb version, or\n` +
            `     - A circuit / VK changed without regenerating the committed Solidity files.\n` +
            `\n   To fix:\n` +
            `     1. Verify your Noir/bb versions match (see crates/zk/prover/versions.json).\n` +
            `     2. Run 'pnpm build:circuits --preset insecure-64' (or the relevant preset).\n` +
            `     3. Run 'pnpm generate:verifiers --write' (or omit --check) to refresh the\n` +
            `        committed .sol files, then commit the diff.\n`,
        )
        throw new Error(`${drift.length} Solidity verifier(s) drift from current circuit VKs`)
      }
      console.log(`\n✅ Checked ${processed.length} Solidity verifier(s) — all in sync with current VKs.\n`)
      for (const f of processed) console.log(`   • ${basename(f)}`)
    } else {
      console.log(`\n✅ Generated ${processed.length} Solidity verifier(s) in:`)
      console.log(`   ${this.verifierDir}\n`)
      for (const f of processed) console.log(`   • ${basename(f)}`)
    }
  }

  // -------------------------------------------------------------------------
  // Discovery
  // -------------------------------------------------------------------------

  private discoverCircuits(): CircuitInfo[] {
    const circuits: CircuitInfo[] = []
    if (!existsSync(this.circuitsDir)) return circuits

    // When --circuits not specified, include all circuits
    const circuitFilter = this.options.circuits?.length ? this.options.circuits : undefined

    // l-BFV circuits live beside the shared tree under circuits/bin/lbfv/<group>.
    for (const group of this.options.groups ?? ALL_GROUPS) {
      for (const groupDir of [join(this.circuitsDir, group), join(this.circuitsDir, 'lbfv', group)]) {
        if (!existsSync(groupDir)) continue

        for (const entry of readdirSync(groupDir)) {
          const circuitPath = join(groupDir, entry)
          if (statSync(circuitPath).isDirectory() && existsSync(join(circuitPath, 'Nargo.toml'))) {
            if (!circuitFilter || circuitFilter.includes(entry)) {
              const packageName = this.getPackageName(circuitPath)
              circuits.push({ name: entry, group, path: circuitPath, packageName })
            }
          }
        }
      }
    }
    return circuits
  }

  private getPackageName(circuitPath: string): string {
    try {
      const content = readFileSync(join(circuitPath, 'Nargo.toml'), 'utf-8')
      const match = content.match(/^name\s*=\s*"([^"]+)"/m)
      if (match) return match[1]
    } catch {
      // fall through
    }
    return basename(circuitPath)
  }

  // -------------------------------------------------------------------------
  // Generation pipeline  (compile → write_vk → write_solidity_verifier)
  // -------------------------------------------------------------------------

  private generateVerifier(circuit: CircuitInfo): { content: string; outputPath: string } {
    const { name, group, packageName } = circuit

    // 1. Compile if needed
    const jsonFile = this.ensureCompiled(circuit)

    // 2. Generate VK
    const targetDir = this.findTargetDir(circuit, packageName)
    const vkPath = this.ensureVk(jsonFile, targetDir, packageName)

    const contractName = this.toContractName(name)
    const outputFileName = `${contractName}.sol`
    const outputPath = join(this.verifierDir, outputFileName)
    const solidity = this.renderFromKey(vkPath, name, outputPath)

    if (!this.options.check) {
      writeFileSync(outputPath, solidity)
      console.log(`   ✓ ${group}/${name} → ${outputFileName}`)
    } else {
      console.log(`   • ${group}/${name} → ${outputFileName} (checking)`)
    }
    return { content: solidity, outputPath }
  }

  renderFromKey(vkPath: string, name: string, outputPath: string, bb = 'bb'): string {
    const job = mkdtempSync(join(tmpdir(), 'interfold-solidity-verifier-'))
    try {
      const rawSolPath = join(job, 'verifier.sol')
      execFileSync(bb, ['write_solidity_verifier', '-k', vkPath, '-o', rawSolPath], { stdio: 'pipe' })
      if (!existsSync(rawSolPath)) throw new Error('bb write_solidity_verifier did not produce output')
      const contractName = this.toContractName(name)
      let solidity = readFileSync(rawSolPath, 'utf-8')

      // Replace the default contract name (HonkVerifier) with our descriptive name
      solidity = solidity.replace(/contract\s+HonkVerifier/g, `contract ${contractName}`)

      // Replace license header – bb produces Apache-2.0 by default
      solidity = solidity.replace(/\/\/\s*SPDX-License-Identifier:[^\n]*\n(\/\/[^\n]*\n)*/, LICENSE_HEADER)

      // Correct the hardcoded `ModExpFailed()` selector emitted by bb.
      solidity = this.fixModExpFailedSelector(solidity)

      // Bind the verifier's immutable parameters to the VK emitted by bb.
      solidity = this.addVerificationKeyValidation(solidity, contractName)

      // Normalize with prettier so the on-disk format matches what the rest of
      // the repo's `pnpm prettier:write` produces. Without this, --check would
      // always fail because bb emits a different whitespace style than
      // prettier-plugin-solidity.
      return this.formatSolidity(solidity, outputPath)
    } finally {
      rmSync(job, { recursive: true, force: true })
    }
  }

  /**
   * bb hardcodes 0xf8d61709 for the `ModExpFailed()` revert in `FrLib.invert` / `FrLib.pow`,
   * but `bytes4(keccak256("ModExpFailed()"))` is 0x1f7ec5f0. Left as emitted, a modexp
   * precompile failure reverts with a selector no consumer can decode. Throws rather than
   * silently passing through, so a future bb release that fixes this is not missed.
   */
  private fixModExpFailedSelector(solidity: string): string {
    const emitted = 'bytes4 internal constant FRLIB_MODEXP_FAILED_SELECTOR = 0xf8d61709;'
    const corrected = 'bytes4 internal constant FRLIB_MODEXP_FAILED_SELECTOR = 0x1f7ec5f0;'

    // Count both forms before deciding. Returning early on `corrected` alone would skip
    // the guard below, so output carrying both declarations would keep the stale one.
    const emittedCount = solidity.split(emitted).length - 1
    const correctedCount = solidity.split(corrected).length - 1

    if (emittedCount === 0 && correctedCount === 1) return solidity
    if (emittedCount !== 1 || correctedCount !== 0) {
      throw new Error(
        `Expected one generated FRLIB_MODEXP_FAILED_SELECTOR declaration ` + `(found ${emittedCount} emitted, ${correctedCount} corrected)`,
      )
    }

    return solidity.replace(emitted, corrected)
  }

  private addVerificationKeyValidation(solidity: string, contractName: string): string {
    const errorMarker = '    error ConsistencyCheckFailed();'
    if (solidity.split(errorMarker).length !== 2) {
      throw new Error('Expected one generated Errors.ConsistencyCheckFailed declaration')
    }
    solidity = solidity.replace(errorMarker, `${errorMarker}\n    error VerificationKeyConfigurationMismatch();`)

    const constructorPattern =
      /(constructor\(uint256 _N, uint256 _logN, uint256 _vkHash, uint256 _numPublicInputs\)\s*\{[\s\S]*?\n\s*\})(\s*function verify\s*\()/
    if (!constructorPattern.test(solidity)) {
      throw new Error('Expected generated Honk verifier base constructor')
    }
    solidity = solidity.replace(
      constructorPattern,
      `$1\n\n    function validateVerificationKey(Honk.VerificationKey memory vk) internal view {\n` +
        `        require($N == vk.circuitSize, Errors.VerificationKeyConfigurationMismatch());\n` +
        `        require($LOG_N == vk.logCircuitSize, Errors.VerificationKeyConfigurationMismatch());\n` +
        `        require($NUM_PUBLIC_INPUTS == vk.publicInputsSize, Errors.VerificationKeyConfigurationMismatch());\n` +
        `    }$2`,
    )

    const contractHeader = `contract ${contractName} is BaseZKHonkVerifier(N, LOG_N, VK_HASH, NUMBER_OF_PUBLIC_INPUTS) {`
    if (solidity.split(contractHeader).length !== 2) {
      throw new Error(`Expected one generated ${contractName} contract header`)
    }
    return solidity.replace(
      contractHeader,
      `${contractHeader}\n    constructor() {\n        validateVerificationKey(HonkVerificationKey.loadVerificationKey());\n    }`,
    )
  }

  /**
   * Format Solidity through prettier-plugin-solidity so output matches the
   * project's standard formatting. Run from `packages/interfold-contracts` so
   * prettier picks up the local `.prettierrc` and plugin resolution.
   */
  private formatSolidity(content: string, outputPath: string): string {
    const contractsDir = join(this.rootDir, 'packages', 'interfold-contracts')
    // Use prettier --stdin-filepath so plugin selection is by extension.
    const result = execFileSync('pnpm', ['exec', 'prettier', '--stdin-filepath', outputPath], {
      cwd: contractsDir,
      input: content,
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    return result.toString('utf-8')
  }

  /**
   * Ensure the circuit is compiled and return the path to the JSON artifact.
   */
  private ensureCompiled(circuit: CircuitInfo): string {
    const targetDirs = this.candidateTargetDirs(circuit)

    // Check if already compiled
    for (const dir of targetDirs) {
      const candidate = join(dir, `${circuit.packageName}.json`)
      if (existsSync(candidate)) return candidate
    }

    // Compile
    if (!this.options.compile) {
      throw new Error(`Compiled artifact ${circuit.packageName}.json not found. Run 'pnpm build:circuits' first or remove --no-compile.`)
    }

    console.log(`   ⏳ Compiling ${circuit.group}/${circuit.name}...`)
    execSync('nargo compile', { cwd: circuit.path, stdio: 'pipe' })

    // Search again
    for (const dir of targetDirs) {
      const candidate = join(dir, `${circuit.packageName}.json`)
      if (existsSync(candidate)) return candidate
    }

    throw new Error(`Compiled artifact ${circuit.packageName}.json not found after compilation`)
  }

  /**
   * Ensure VK exists and return its path.
   */
  private ensureVk(jsonFile: string, targetDir: string, packageName: string): string {
    const vkFile = join(targetDir, `${packageName}.vk`)

    // Check if VK already exists
    if (existsSync(vkFile)) return vkFile

    // Also check for a bare 'vk' file
    const defaultVk = join(targetDir, 'vk')
    if (existsSync(defaultVk)) {
      if (this.options.compile === false) return defaultVk
      copyFileSync(defaultVk, vkFile)
      return vkFile
    }

    if (this.options.compile === false) {
      throw new Error(`Verification key ${packageName}.vk not found. Run 'pnpm build:circuits' first.`)
    }

    // Generate VK (EVM target for Solidity verifiers)
    execFileSync('bb', ['write_vk', '-b', jsonFile, '-o', targetDir, '-t', 'evm'], { stdio: 'pipe' })

    // bb writes to 'vk' by default, rename to <packageName>.vk
    if (existsSync(defaultVk) && !existsSync(vkFile)) {
      copyFileSync(defaultVk, vkFile)
      rmSync(defaultVk, { force: true })
    }

    if (!existsSync(vkFile)) {
      throw new Error(`Failed to generate verification key for ${packageName}`)
    }

    return vkFile
  }

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------

  private candidateTargetDirs(circuit: CircuitInfo): string[] {
    if (this.options.artifactDir) {
      return [join(this.options.artifactDir, 'evm', circuit.group, circuit.name)]
    }
    const groupDir = dirname(circuit.path)
    return [join(groupDir, 'target'), join(this.circuitsDir, 'target'), join(circuit.path, 'target')]
  }

  private findTargetDir(circuit: CircuitInfo, packageName: string): string {
    for (const dir of this.candidateTargetDirs(circuit)) {
      const candidate = join(dir, `${packageName}.json`)
      if (existsSync(candidate)) return dir
    }
    throw new Error(`Target directory not found for ${circuit.group}/${circuit.name}`)
  }

  /**
   * Convert circuit folder name to a PascalCase Solidity contract name.
   * e.g. dkg_aggregator → DkgAggregatorVerifier, decryption_aggregator → DecryptionAggregatorVerifier
   */
  private toContractName(name: string): string {
    return verifierContractName(name)
  }

  /**
   * Remove all nargo target directories to prevent stale cached artifacts
   * from being picked up instead of freshly compiled ones.
   */
  private cleanTargetDirs(circuits: CircuitInfo[]): void {
    const cleaned = new Set<string>()
    for (const circuit of circuits) {
      const groupTarget = join(dirname(circuit.path), 'target')
      if (!cleaned.has(groupTarget) && existsSync(groupTarget)) {
        rmSync(groupTarget, { recursive: true })
        cleaned.add(groupTarget)
      }
      const circuitTarget = join(circuit.path, 'target')
      if (!cleaned.has(circuitTarget) && existsSync(circuitTarget)) {
        rmSync(circuitTarget, { recursive: true })
        cleaned.add(circuitTarget)
      }
    }
    const rootTarget = join(this.circuitsDir, 'target')
    if (existsSync(rootTarget)) {
      rmSync(rootTarget, { recursive: true })
      cleaned.add(rootTarget)
    }
    if (cleaned.size > 0) {
      console.log(`   🧹 Cleaned ${cleaned.size} stale target dir(s)`)
    }
  }

  private checkTool(cmd: string, name: string): void {
    try {
      execSync(cmd, { stdio: ['pipe', 'pipe', 'pipe'] })
    } catch {
      throw new Error(`${name} is not installed or not in PATH`)
    }
  }

  private targetPreset(): string {
    return this.options.preset ?? CANONICAL_PRESET
  }

  /**
   * Require a build stamp for the requested pair and current circuit sources.
   */
  private assertPresetBuilt(preset: string): void {
    const committee = this.targetCommittee()
    const stampPath = join(this.rootDir, 'dist', 'circuits', preset, committee, '.build-stamp.json')
    if (!existsSync(stampPath)) {
      throw new Error(
        `Preset '${preset}' is not built (missing ${stampPath}).\n` +
          `\n` +
          `   To fix, run from the repo root:\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee}\n` +
          `   then retry.`,
      )
    }
    let stamp: { preset?: string; committee?: string; sourceHash?: string } = {}
    try {
      stamp = JSON.parse(readFileSync(stampPath, 'utf-8'))
    } catch (err: any) {
      throw new Error(`Failed to parse ${stampPath}: ${err.message}`)
    }
    if (stamp.preset !== preset) {
      throw new Error(
        `Build stamp at ${stampPath} reports preset '${stamp.preset ?? '(missing)'}', expected '${preset}'.\n` +
          `   Run:\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee}\n` +
          `   then retry.`,
      )
    }
    if (stamp.committee !== committee) {
      throw new Error(
        `Build stamp at ${stampPath} reports committee '${stamp.committee ?? '(missing)'}', expected '${committee}'.\n` +
          `   Run:\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee}\n` +
          `   then retry.`,
      )
    }
    // A compiling run rebuilds the VKs itself, so only a run that reads existing artifacts needs
    // them to come from the current sources.
    if (this.options.compile === false || this.options.artifactDir) {
      const currentSourceHash = execFileSync('pnpm', ['--silent', 'build:circuits', 'hash', '--preset', preset, '--committee', committee], {
        cwd: this.rootDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      }).trim()
      if (stamp.sourceHash !== currentSourceHash) {
        throw new Error(
          `Build stamp at ${stampPath} has a stale source hash.\n` +
            `   Run:\n` +
            `     pnpm build:circuits --preset ${preset} --committee ${committee}\n` +
            `   then retry.`,
        )
      }
    }
    console.log(`   ✓ Preset '${preset}/${committee}' build stamp present in dist/circuits.\n`)
  }

  /**
   * Ensure `circuits/bin/` was last populated by `build:circuits` for the same preset.
   * Without this, a build for one preset could leave its VKs in bin while `--check` diffs
   * against committed verifier files for another preset.
   */
  private assertCircuitsBinActivePreset(preset: string): void {
    const committee = this.targetCommittee()
    const activePath = join(this.circuitsDir, '.active-preset.json')
    if (!existsSync(activePath)) {
      throw new Error(
        `Missing ${activePath} (which preset last built circuits/bin is unknown).\n` +
          `   If dist/circuits/${preset}/${committee}/ is already built, hydrate bin in seconds:\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee} --skip-if-built --no-clean --no-clean-targets\n` +
          `   Otherwise run a full compile:\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee}`,
      )
    }
    let active: { preset?: string } = {}
    try {
      active = JSON.parse(readFileSync(activePath, 'utf-8'))
    } catch (err: any) {
      throw new Error(`Failed to parse ${activePath}: ${err.message}`)
    }
    if (active.preset !== preset) {
      throw new Error(
        `circuits/bin was last built for preset '${active.preset ?? '(missing)'}', but this run targets '${preset}'.\n` +
          `   Fast fix (reuses dist/circuits/${preset}/${committee}/, no full recompile):\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee} --skip-if-built --no-clean --no-clean-targets\n` +
          `   Full compile only if dist is missing or stale:\n` +
          `     pnpm build:circuits --preset ${preset} --committee ${committee}`,
      )
    }
    console.log(`   ✓ circuits/bin active preset matches '${preset}'.\n`)
  }

  /**
   * Mirror of `assertCircuitsBinActivePreset` for the committee axis. When the active
   * committee on disk doesn't match the one we're generating for, the resulting `.sol`
   * verifiers would bake in the wrong H/T and silently disagree with on-chain calldata.
   */
  private assertCircuitsBinActiveCommittee(committee: CircuitCommittee): void {
    const activePath = join(this.circuitsDir, '.active-preset.json')
    if (!existsSync(activePath)) return // already errored in preset check; nothing extra to say
    let active: { committee?: string } = {}
    try {
      active = JSON.parse(readFileSync(activePath, 'utf-8'))
    } catch {
      return
    }
    if (!active.committee) {
      console.warn(`   ⚠️  ${activePath} has no \`committee\` field (older build). Skipping committee cross-check.\n`)
      return
    }
    if (active.committee !== committee) {
      throw new Error(
        `circuits/bin was last built for committee '${active.committee}', but this run targets '${committee}'.\n` +
          `   Rebuild with:\n` +
          `     pnpm build:circuits --committee ${committee}`,
      )
    }
    console.log(`   ✓ circuits/bin active committee matches '${committee}'.\n`)
  }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

async function main() {
  const args = process.argv.slice(2)
  const options: GenerateOptions = {}
  let allSupported = false
  let onChain = false
  let pruneUnsupported = false

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (arg === '-h' || arg === '--help') {
      showHelp()
      process.exit(0)
    } else if (arg === '--dry-run') {
      options.dryRun = true
    } else if (arg === '--clean') {
      options.clean = true
    } else if (arg === '--no-compile') {
      options.compile = false
      options.noCleanTargets = true
    } else if (arg === '--no-clean-targets') {
      options.noCleanTargets = true
    } else if (arg === '--check') {
      options.check = true
    } else if (arg === '--write') {
      options.check = false
    } else if (arg === '--all-supported') {
      allSupported = true
    } else if (arg === '--on-chain') {
      onChain = true
    } else if (arg === '--prune-unsupported') {
      pruneUnsupported = true
    } else if (arg === '--preset') {
      const value = args[++i]
      if (!value || value.startsWith('--')) {
        console.error('Error: --preset requires a value (insecure-64 | insecure-lbfv | secure-8192 | secure-16384)')
        process.exit(1)
      }
      if (!ALL_PRESETS.includes(value as (typeof ALL_PRESETS)[number])) {
        console.error(`Error: unknown preset '${value}'. Expected one of: ${ALL_PRESETS.join(', ')}`)
        process.exit(1)
      }
      options.preset = value
    } else if (arg === '--committee') {
      const value = args[++i]
      if (!value || value.startsWith('--')) {
        console.error(`Error: --committee requires a value (${ALL_COMMITTEES.join('|')})`)
        process.exit(1)
      }
      if (!(ALL_COMMITTEES as readonly string[]).includes(value)) {
        console.error(`Error: unknown committee '${value}'. Expected one of: ${ALL_COMMITTEES.join(', ')}`)
        process.exit(1)
      }
      options.committee = value as CircuitCommittee
    } else if (arg === '--output-dir') {
      const value = args[++i]
      if (!value || value.startsWith('--')) {
        console.error('Error: --output-dir requires a path')
        process.exit(1)
      }
      options.outputDir = value
    } else if (arg === '--group') {
      const value = args[++i]
      if (!value || value.startsWith('--')) {
        console.error('Error: --group requires a value')
        process.exit(1)
      }
      options.groups = value.split(',') as CircuitGroup[]
    } else if (arg === '--circuits') {
      const value = args[++i]
      if (!value || value.startsWith('--')) {
        console.error('Error: --circuits requires a value')
        process.exit(1)
      }
      options.circuits = value.split(',').map((s) => s.trim())
    }
  }

  const rootDir = resolve(__dirname, '../..')
  if (!allSupported && !pruneUnsupported && !onChain && !options.preset && !options.committee && !options.circuits && !options.outputDir) {
    allSupported = true
  }
  if (pruneUnsupported) {
    if (options.check || allSupported || onChain || options.circuits || options.outputDir) {
      throw new Error('--prune-unsupported cannot be combined with generation options')
    }
    const removed = unsupportedVerifierDirs(rootDir)
    if (!options.dryRun) pruneUnsupportedVerifierDirs(rootDir)
    console.log(
      removed.length > 0
        ? `${options.dryRun ? 'Would remove' : 'Removed'} unsupported verifier directories: ${removed.join(', ')}`
        : 'No unsupported verifier directories found.',
    )
    return
  }
  if (allSupported) {
    if (onChain || options.circuits || options.outputDir || options.preset || options.committee) {
      throw new Error('--all-supported cannot be combined with pair or circuit selection')
    }
    if (options.check && options.clean) {
      throw new Error('--check and --clean are mutually exclusive (check must not mutate the working tree)')
    }
    prepareAllSupportedOutput(rootDir, options)
    const pairs = SUPPORTED_PRESET_COMMITTEE_PAIRS.filter(
      ({ preset, committee }) => preset !== CANONICAL_PRESET || committee !== CANONICAL_COMMITTEE,
    ).concat([{ preset: CANONICAL_PRESET, committee: CANONICAL_COMMITTEE }])
    for (const { preset, committee } of pairs) {
      const generator = new VerifierGenerator(rootDir, {
        ...options,
        preset,
        committee,
        circuits: onChainVerifierCircuits(preset, committee),
        compile: false,
        clean: false,
        noCleanTargets: true,
        artifactDir: join(rootDir, 'dist', 'circuits', preset, committee),
      })
      await generator.generate()
    }
    if (!options.dryRun) assertExactVerifierInventory(rootDir)
    return
  }
  if (onChain) {
    if (options.circuits) {
      throw new Error('--on-chain and --circuits are mutually exclusive')
    }
    const preset = (options.preset ?? CANONICAL_PRESET) as CircuitPreset
    const committee = options.committee ?? CANONICAL_COMMITTEE
    options.circuits = onChainVerifierCircuits(preset, committee)
  } else if (!options.circuits) {
    const preset = (options.preset ?? CANONICAL_PRESET) as CircuitPreset
    const committee = options.committee ?? CANONICAL_COMMITTEE
    options.circuits = onChainVerifierCircuits(preset, committee)
  }

  const generator = new VerifierGenerator(rootDir, options)
  await generator.generate()
}

function showHelp() {
  console.log(`
Usage: generate-verifiers [options]

Generates (or verifies) Solidity Honk verifier contracts from compiled Noir
circuits and places them in packages/interfold-contracts/contracts/verifiers/bfv/honk/.

The Solidity verifiers are committed to git. Test and benchmark flows run
this script with --check so accidental drift between committed verifiers and
current circuit VKs is surfaced as a failure rather than a silent rewrite.

Options:
  --check                Verify committed verifiers match current VKs (no writes).
                         Exits non-zero on drift. Used by test/benchmark/CI flows.
  --all-supported        Process every supported preset and committee pair, then verify the
                         exact generated-contract inventory. Reads artifacts directly from dist.
  --on-chain             Generate the on-chain verifier circuits for one supported pair.
  --prune-unsupported    Remove generated directories for unsupported pairs, then exit.
  --preset <name>        BFV preset for circuits/bin (insecure-64 | insecure-lbfv | secure-8192 | secure-16384).
                         Selecting a preset processes one pair. Check mode compares the committed
                         verifier for that pair.
  --committee <name>     Committee size (minimum | micro | small | medium). In one-pair mode, an omitted
                         committee is read from circuits/bin/.active-preset.json. Non-canonical pairs write to
                         honk/<preset>/<committee>/ so committed canonical files are not clobbered.
  --output-dir <path>    Write generated verifiers here instead of the committed honk/ dir.
  --write                Write/overwrite committed verifiers (this is the default
                         when neither --check nor --write is passed).
  --circuits <list>      Circuit names (comma-separated). This selects one-pair mode. Without a
                         pair or circuit selection, the command processes all supported pairs.
  --group <groups>       Circuit groups (comma-separated: dkg,threshold,recursive_aggregation)
  --clean                Remove existing verifier directory before generating (write mode only).
  --no-compile           Don't compile circuits automatically (fail if not already compiled);
                         also skips cleaning nargo target dirs (use after build:circuits).
  --no-clean-targets     Don't delete nargo target dirs before generating verifiers.
  --dry-run              Show what would be generated without doing anything.
  -h, --help             Show this help message.

Examples:
  pnpm generate:verifiers                                # Rewrite all supported verifier pairs (manual)
  pnpm generate:verifiers --check                        # Verify all supported pairs (CI/tests)
  pnpm generate:verifiers --circuits dkg_aggregator      # Single circuit
  pnpm generate:verifiers --check --no-compile           # Verify against existing artifacts only
`)
}

if (require.main === module) {
  main().catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err)
    console.error(`\n❌ ${msg}\n`)
    process.exit(1)
  })
}

export function renderSolidityVerifier(root: string, key: string, circuit: string, outputPath: string, bb = 'bb'): string {
  return new VerifierGenerator(root, { outputDir: dirname(outputPath), check: true, compile: false }).renderFromKey(
    key,
    circuit,
    outputPath,
    bb,
  )
}

export {
  VerifierGenerator,
  GenerateOptions,
  CircuitGroup,
  CIRCUIT_GROUPS,
  assertExactVerifierInventory,
  expectedVerifierRelativePaths,
  onChainVerifierCircuits,
  pruneUnsupportedVerifierDirs,
  unsupportedVerifierDirs,
  prepareAllSupportedOutput,
}
