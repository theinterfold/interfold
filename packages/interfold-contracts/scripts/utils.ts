// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
import {
  ContractTransactionReceipt,
  ContractTransactionResponse,
  getBytes,
  hexlify,
  zeroPadValue,
} from "ethers";
import fs from "fs";
import type { HardhatRuntimeEnvironment } from "hardhat/types/hre";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import path from "path";

import {
  BFV_PRESETS,
  COMMITTEES,
  DECRYPTION_INPUT_INDICES,
  bfvConfiguration,
  decryptionAggregatorLayout,
} from "../bfv.js";

/**
 * Reconstruct `keccak256(abi.encodePacked(topNodes))` from aggregator public-input
 * limbs. Each limb is a bytes32 with 128 bits right-aligned (`CommitteeHashLib`).
 */
export function committeeHashFromLimbs(hi: string, lo: string): string {
  const hiBytes = getBytes(zeroPadValue(hi, 32));
  const loBytes = getBytes(zeroPadValue(lo, 32));
  const hash = new Uint8Array(32);
  hash.set(hiBytes.subarray(16, 32), 0);
  hash.set(loBytes.subarray(16, 32), 16);
  return hexlify(hash);
}

export const deploymentsFile = path.join("deployed_contracts.json");

/** Hardhat network names used for local development. */
export const LOCAL_DEPLOYMENT_NETWORKS = [
  "localhost",
  "hardhat",
  "anvil",
  "ganache",
] as const;

/**
 * Legacy deployment bucket keys written when scripts used `provider.getNetwork().name`
 * (ethers reports "default" / "undefined" on local chains). Cleared with local deploys.
 */
export const LEGACY_LOCAL_DEPLOYMENT_ALIASES = [
  "default",
  "undefined",
] as const;

/**
 * Chain key for `deployed_contracts.json`. Use Hardhat's network name, not the provider's
 * `network.name` (which is often `"default"` on localhost and does not match clean/deploy).
 */
export const getDeploymentChain = (hre: HardhatRuntimeEnvironment): string =>
  hre.globalOptions.network ?? "localhost";

export const isLocalDeploymentChain = (chain: string): boolean =>
  (LOCAL_DEPLOYMENT_NETWORKS as readonly string[]).includes(chain) ||
  (LEGACY_LOCAL_DEPLOYMENT_ALIASES as readonly string[]).includes(chain);

/**
 * Monorepo root (`interfold/`), or `undefined` when this package is installed outside it. Works
 * from `scripts/` and compiled `dist/scripts/`.
 */
export function findMonorepoRoot(): string | undefined {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  const root = path.parse(dir).root;
  while (dir !== root) {
    const pkgPath = path.join(dir, "package.json");
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
          name?: string;
        };
        if (pkg.name === "@interfold/main") {
          return dir;
        }
      } catch {
        // keep walking
      }
    }
    dir = path.dirname(dir);
  }
  return undefined;
}

let _repoRoot: string | undefined;

/** Monorepo root, resolved on first call. Throws when this package is installed outside it. */
export function getRepoRoot(): string {
  _repoRoot ??= findMonorepoRoot();
  if (!_repoRoot) {
    throw new Error(
      "Could not find interfold repo root (expected package.json name @interfold/main)",
    );
  }
  return _repoRoot;
}

// The circuit builder switches these names; all numerical values come from the shared binding.
export const ACTIVE_BFV_PRESET: BfvArtifactPreset = "insecure-64";
export const ACTIVE_BFV_COMMITTEE: BfvCommittee = "minimum";

export type BfvArtifactPreset = keyof typeof BFV_PRESETS;
export type BfvCommittee = keyof typeof COMMITTEES;

export interface ActiveBfvConfig {
  preset: BfvArtifactPreset;
  committee: BfvCommittee;
  paramSet: number;
  paramSetHash: string;
  configId: string;
  committeeSize: number;
  h: number;
  t: number;
  n: number;
}

/** On-chain index of the degree-128 insecure parameters on the l-BFV path. */
export const INSECURE_LBFV_PARAM_SET = BFV_PRESETS["insecure-lbfv"].paramSet;

/** Parameter sets on the l-BFV path: secure-16384 (5) and insecure l-BFV (6). */
export function isLbfvParamSet(paramSet: number): boolean {
  return (
    paramSet === BFV_PRESETS["secure-16384"].paramSet ||
    paramSet === INSECURE_LBFV_PARAM_SET
  );
}

function bfvConfig(
  preset: BfvArtifactPreset,
  committee: BfvCommittee,
): ActiveBfvConfig {
  const parameters = BFV_PRESETS[preset];
  const members = COMMITTEES[committee];
  return {
    preset,
    committee,
    paramSet: parameters.paramSet,
    paramSetHash: parameters.paramSetHash,
    configId: bfvConfiguration(parameters.profile, members.committeeSize)
      .configId,
    committeeSize: members.committeeSize,
    h: members.h,
    t: members.t,
    n: members.n,
  };
}

// Generated from scripts/circuits/build-pairs.json and canonical committee values.
export const INSECURE_MINIMUM_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-64",
  "minimum",
);

export const INSECURE_MICRO_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-64",
  "micro",
);

export const INSECURE_SMALL_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-64",
  "small",
);

export const INSECURE_MEDIUM_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-64",
  "medium",
);

export const INSECURE_LBFV_MINIMUM_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-lbfv",
  "minimum",
);

export const INSECURE_LBFV_MICRO_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-lbfv",
  "micro",
);

export const INSECURE_LBFV_SMALL_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "insecure-lbfv",
  "small",
);

export const SECURE_MINIMUM_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-8192",
  "minimum",
);

export const SECURE_MICRO_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-8192",
  "micro",
);

export const SECURE_SMALL_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-8192",
  "small",
);

export const SECURE_MEDIUM_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-8192",
  "medium",
);

export const SECURE_16384_MINIMUM_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-16384",
  "minimum",
);

export const SECURE_16384_MICRO_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-16384",
  "micro",
);

export const SECURE_16384_SMALL_BFV_CONFIG: ActiveBfvConfig = bfvConfig(
  "secure-16384",
  "small",
);

export const PRODUCTION_BFV_CONFIG: ActiveBfvConfig = SECURE_SMALL_BFV_CONFIG;

export const TESTNET_BFV_CONFIG: ActiveBfvConfig = INSECURE_MINIMUM_BFV_CONFIG;

export const MAINNET_BFV_CONFIGS: readonly ActiveBfvConfig[] = [
  SECURE_SMALL_BFV_CONFIG,
  SECURE_MICRO_BFV_CONFIG,
  SECURE_MINIMUM_BFV_CONFIG,
] as const;

export const TESTNET_BFV_CONFIGS: readonly ActiveBfvConfig[] = [
  INSECURE_MINIMUM_BFV_CONFIG,
  INSECURE_MICRO_BFV_CONFIG,
  INSECURE_SMALL_BFV_CONFIG,
  INSECURE_MEDIUM_BFV_CONFIG,
  INSECURE_LBFV_MINIMUM_BFV_CONFIG,
  INSECURE_LBFV_MICRO_BFV_CONFIG,
  INSECURE_LBFV_SMALL_BFV_CONFIG,
  SECURE_MINIMUM_BFV_CONFIG,
  SECURE_MICRO_BFV_CONFIG,
  SECURE_SMALL_BFV_CONFIG,
  SECURE_MEDIUM_BFV_CONFIG,
  SECURE_16384_MINIMUM_BFV_CONFIG,
  SECURE_16384_MICRO_BFV_CONFIG,
  SECURE_16384_SMALL_BFV_CONFIG,
] as const;

/** Local artifact selection, independent of the production/testnet admission defaults. */
export const ACTIVE_BFV_CONFIG = bfvConfig(
  ACTIVE_BFV_PRESET,
  ACTIVE_BFV_COMMITTEE,
);

/**
 * The l-BFV pair for local V2 artifacts: the active pair when it is l-BFV, otherwise the insecure
 * l-BFV pair of the same committee (trBFV pairs have no V2 aggregator). The medium committee is
 * trBFV-only, so it falls back to the insecure l-BFV minimum pair.
 */
export const ACTIVE_LBFV_CONFIG: ActiveBfvConfig = isLbfvParamSet(
  ACTIVE_BFV_CONFIG.paramSet,
)
  ? ACTIVE_BFV_CONFIG
  : (TESTNET_BFV_CONFIGS.find(
      (config) =>
        isLbfvParamSet(config.paramSet) &&
        config.preset === "insecure-lbfv" &&
        config.committee === ACTIVE_BFV_COMMITTEE,
    ) ?? INSECURE_LBFV_MINIMUM_BFV_CONFIG);

export const BFV_DKG_H = ACTIVE_BFV_CONFIG.h;
export const BFV_THRESHOLD_T = ACTIVE_BFV_CONFIG.t;
export const ACTIVE_BFV_PARAM_SET = ACTIVE_BFV_CONFIG.paramSet;
export const ACTIVE_BFV_COMMITTEE_SIZE = ACTIVE_BFV_CONFIG.committeeSize;
export const ACTIVE_BFV_COMMITTEE_N = ACTIVE_BFV_CONFIG.n;

/** Source namespace shared by protocol deployment and local Ignition modules. */
export function bfvHonkSource(
  config: ActiveBfvConfig,
  contractName:
    | "DkgAggregatorVerifier"
    | "DecryptionAggregatorVerifier"
    | "DkgAggregatorV2Verifier",
): string {
  const pair =
    config.preset === "insecure-64" && config.committee === "minimum"
      ? ""
      : `${config.preset}/${config.committee}/`;
  return `contracts/verifiers/bfv/honk/${pair}${contractName}.sol`;
}

/**
 * Names a circuit directory in the release-archive layout (`<preset>/<committee>/default/...`):
 * the `circuits/` directory of `circuits-<version>.tar.gz`, or the directory that
 * `interfold noir setup` installs, from the release of this package. Only a package installed
 * outside the monorepo reads it; the monorepo reads its own selected circuit build.
 */
const CIRCUITS_DIR_ENV = "INTERFOLD_CIRCUITS_DIR";

export function isTestnetOrLocalChainId(chainId: number): boolean {
  return chainId === 11155111 || chainId === 31337 || chainId === 1337;
}

export function activeBfvConfigForChain(chainId: number): ActiveBfvConfig {
  return isTestnetOrLocalChainId(chainId)
    ? TESTNET_BFV_CONFIG
    : PRODUCTION_BFV_CONFIG;
}

export function bfvConfigsForChain(
  chainId: number,
): readonly ActiveBfvConfig[] {
  return isTestnetOrLocalChainId(chainId)
    ? TESTNET_BFV_CONFIGS
    : MAINNET_BFV_CONFIGS;
}

export function bfvParamSetConfigsForChain(chainId: number): ActiveBfvConfig[] {
  const seen = new Set<number>();
  const configs: ActiveBfvConfig[] = [];
  for (const config of bfvConfigsForChain(chainId)) {
    if (seen.has(config.paramSet)) continue;
    seen.add(config.paramSet);
    configs.push(config);
  }
  return configs;
}

/**
 * The `[H, N]` committee thresholds of every committee size that the chain's BFV routes use, in
 * route order. `Interfold.setCommitteeThresholds` takes one pair per size, so the presets must agree
 * on each size.
 */
export function committeeThresholdsForChain(
  chainId: number,
): Pick<ActiveBfvConfig, "committeeSize" | "h" | "n">[] {
  const thresholds = new Map<
    number,
    Pick<ActiveBfvConfig, "committeeSize" | "h" | "n">
  >();
  for (const { committeeSize, h, n } of bfvConfigsForChain(chainId)) {
    const existing = thresholds.get(committeeSize);
    if (existing && (existing.h !== h || existing.n !== n)) {
      throw new Error(
        `BFV presets disagree on committee size ${committeeSize}`,
      );
    }
    thresholds.set(committeeSize, { committeeSize, h, n });
  }
  return [...thresholds.values()];
}

/** `dkg_aggregator` EVM public-input count for honest-set size `h`. */
export function bfvPkExpectedPublicInputsLen(h: number): number {
  // trBFV dkg_aggregator public inputs: nodes_fold + c5 key hashes (2), party_ids (h),
  // committee hash limbs (2), sk/esm agg commits (2h), aggregated pk commit (1), plus the
  // returned key hash (1).
  return 3 * h + 6;
}

/** `publicInputs` indices for `committee_hash_hi` / `committee_hash_lo` (matches `BfvPkVerifier`). */
export function bfvDkgCommitteeHashIndices(h: number): {
  hi: number;
  lo: number;
} {
  return { hi: 2 + h, lo: 3 + h };
}

/** l-BFV rows compiled into a pair: secure-16384 has six CRT moduli, insecure l-BFV has three. */
export function lbfvRowCount(preset: BfvArtifactPreset): number {
  return preset === "secure-16384" ? 6 : 3;
}

/**
 * `dkg_aggregator_v2` EVM public-input layout for honest-set size `h` and `rows` l-BFV rows
 * (matches `BfvPkVerifierV2`): nodes-fold key hash (1), party_ids (h), committee hash limbs (2),
 * legacy VK binding (15), then the returned legacy key hash, C2a/C2b chunk key hashes (3),
 * sk/esm agg commits (2h), key envelope commitment, V2 key hash, session limbs (2), aggregator
 * id, accepted-set limbs (2), aggregate pk/d0/d2 (3 * rows) and the V2 VK binding (11).
 */
export function bfvPkV2PublicInputLayout(
  h: number,
  rows: number,
): {
  length: number;
  committeeHash: { hi: number; lo: number };
  legacyVkBindingStart: number;
  skC2ChunkKeyHash: number;
  esmC2ChunkKeyHash: number;
  pkCommitment: number;
  v2VkBindingStart: number;
} {
  return {
    length: 39 + 3 * h + 3 * rows,
    committeeHash: { hi: 1 + h, lo: 2 + h },
    legacyVkBindingStart: 3 + h,
    skC2ChunkKeyHash: 19 + h,
    esmC2ChunkKeyHash: 20 + h,
    pkCommitment: 21 + 3 * h,
    v2VkBindingStart: 28 + 3 * h + 3 * rows,
  };
}

/** `decryption_aggregator` EVM public-input count for BFV threshold `t`. */
export function bfvDecExpectedPublicInputsLen(threshold: number): number {
  return decryptionAggregatorLayout(threshold).publicInputsLength;
}

/** `publicInputs` indices for decryption-aggregator committee hash limbs. */
export function bfvDecCommitteeHashIndices(): { hi: number; lo: number } {
  return {
    hi: DECRYPTION_INPUT_INDICES.committee_hash_hi,
    lo: DECRYPTION_INPUT_INDICES.committee_hash_lo,
  };
}

/**
 * `publicInputs` start indices for the `party_ids`/`expected_sk`/`expected_esm`
 * columns (each `threshold + 1` wide), matching `BfvDecryptionVerifier`'s
 * `partyIdColOffset`/`skColOffset`/`esmColOffset`.
 */
export function bfvDecPartyColOffsets(threshold: number): {
  partyId: number;
  sk: number;
  esm: number;
} {
  const layout = decryptionAggregatorLayout(threshold);
  return {
    partyId: layout.partyIdOffset,
    sk: layout.skOffset,
    esm: layout.esmOffset,
  };
}

/** `publicInputs` indices for decryption-aggregator E3 domain limbs. */
export function bfvDecDomainIndices(): { hi: number; lo: number } {
  return {
    hi: DECRYPTION_INPUT_INDICES.domain_hi,
    lo: DECRYPTION_INPUT_INDICES.domain_lo,
  };
}

/** `publicInputs` index for the final circuit-compatible ciphertext commitment. */
export function bfvDecCiphertextCommitmentIndex(): number {
  return DECRYPTION_INPUT_INDICES.ciphertext_commitment;
}

/**
 * Release-layout directory of a preset/committee pair, or `undefined` for the monorepo circuit
 * build under `circuits/bin`. In the monorepo, a selected `config` reads `dist/circuits`. Outside
 * it, `INTERFOLD_CIRCUITS_DIR` is required, and a missing `config` selects the active pair.
 */
function releaseCircuitRoot(config?: ActiveBfvConfig): string | undefined {
  const root = findMonorepoRoot();
  if (root) {
    return config
      ? path.join(root, "dist/circuits", config.preset, config.committee)
      : undefined;
  }
  const dir = process.env[CIRCUITS_DIR_ENV];
  if (!dir) {
    throw new Error(
      `Outside the Interfold monorepo, set ${CIRCUITS_DIR_ENV} to a release circuit directory to read BFV VK hashes`,
    );
  }
  const { preset, committee } = config ?? ACTIVE_BFV_CONFIG;
  return path.join(dir, preset, committee);
}

function localCircuitArtifactPath(
  group: string,
  circuit: string,
  fileName: string,
): string {
  const root = getRepoRoot();
  // l-BFV-only circuits live under circuits/bin/lbfv/<group>; each tree may use per-circuit or
  // per-group nargo target directories.
  const candidates = ["circuits/bin", "circuits/bin/lbfv"].flatMap((tree) => [
    path.join(root, tree, group, circuit, "target", fileName),
    path.join(root, tree, group, "target", fileName),
  ]);
  return (
    candidates.find((candidate) => fs.existsSync(candidate)) ?? candidates[1]
  );
}

type BfvVkVariant = "default" | "recursive";

function localRecursiveVkHashPath(
  group: string,
  circuit: string,
  variant: BfvVkVariant = "default",
): string {
  return localCircuitArtifactPath(
    group,
    circuit,
    `${circuit}.${variant === "recursive" ? "vk_noir_hash" : "vk_recursive_hash"}`,
  );
}

/** Complete VK-tree anchor emitted next to a fold circuit (`*.vk_tree_hash`). */
function localVkTreeHashPath(group: string, circuit: string): string {
  return localCircuitArtifactPath(group, circuit, `${circuit}.vk_tree_hash`);
}

/** Complete nodes-fold VK-tree anchor and C5 recursive VK hash. */
export function getBfvPkSubCircuitVkHashPaths(config?: ActiveBfvConfig) {
  const releaseRoot = releaseCircuitRoot(config);
  if (releaseRoot) {
    return {
      nodesFold: path.join(
        releaseRoot,
        "default/recursive_aggregation/nodes_fold/nodes_fold.vk_tree_hash",
      ),
      c5: path.join(
        releaseRoot,
        "default/threshold/pk_aggregation/pk_aggregation.vk_hash",
      ),
      skC2Chunk: path.join(
        releaseRoot,
        "recursive/dkg/sk_share_computation_chunk/sk_share_computation_chunk.vk_hash",
      ),
      esmC2Chunk: path.join(
        releaseRoot,
        "recursive/dkg/esm_share_computation_chunk/esm_share_computation_chunk.vk_hash",
      ),
    } as const;
  }

  return {
    nodesFold: localVkTreeHashPath("recursive_aggregation", "nodes_fold"),
    c5: localRecursiveVkHashPath("threshold", "pk_aggregation"),
    skC2Chunk: localRecursiveVkHashPath(
      "dkg",
      "sk_share_computation_chunk",
      "recursive",
    ),
    esmC2Chunk: localRecursiveVkHashPath(
      "dkg",
      "esm_share_computation_chunk",
      "recursive",
    ),
  } as const;
}

/**
 * Recursive VK hashes of the l-BFV path's legacy DKG pipeline, in the order `dkg_aggregator_v2`
 * binds them (`legacy_vk_binding` in `crates/zk/prover/src/circuits/aggregation/v2.rs`).
 */
export function getBfvPkVkBindingHashPaths(config?: ActiveBfvConfig) {
  const root = releaseCircuitRoot(config);
  const recursive = "recursive";
  const defaultVariant = "default";
  const local = (
    group: string,
    circuit: string,
    variant: BfvVkVariant = "default",
  ) => localRecursiveVkHashPath(group, circuit, variant);
  return [
    root
      ? path.join(
          root,
          "default/recursive_aggregation/node_fold_chunked/node_fold_chunked.vk_hash",
        )
      : local("recursive_aggregation", "node_fold_chunked"),
    root
      ? path.join(root, `${recursive}/dkg/pk/pk.vk_hash`)
      : local("dkg", "pk", recursive),
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/c2ab_chunk_fold/c2ab_chunk_fold.vk_hash`,
        )
      : local("recursive_aggregation", "c2ab_chunk_fold"),
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/c3ab_fold_chunked/c3ab_fold_chunked.vk_hash`,
        )
      : local("recursive_aggregation", "c3ab_fold_chunked"),
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/c4ab_fold_chunked/c4ab_fold_chunked.vk_hash`,
        )
      : local("recursive_aggregation", "c4ab_fold_chunked"),
    root
      ? path.join(
          root,
          `${recursive}/recursive_aggregation/sk_c2_chunk_finalize/sk_c2_chunk_finalize.vk_hash`,
        )
      : local("recursive_aggregation", "sk_c2_chunk_finalize", recursive),
    root
      ? path.join(
          root,
          `${recursive}/recursive_aggregation/esm_c2_chunk_finalize/esm_c2_chunk_finalize.vk_hash`,
        )
      : local("recursive_aggregation", "esm_c2_chunk_finalize", recursive),
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/c2_chunk_batch/c2_chunk_batch.vk_hash`,
        )
      : local("recursive_aggregation", "c2_chunk_batch"),
    root
      ? path.join(
          root,
          `${recursive}/dkg/sk_share_computation_chunk/sk_share_computation_chunk.vk_hash`,
        )
      : local("dkg", "sk_share_computation_chunk", recursive),
    root
      ? path.join(
          root,
          `${recursive}/dkg/esm_share_computation_chunk/esm_share_computation_chunk.vk_hash`,
        )
      : local("dkg", "esm_share_computation_chunk", recursive),
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/c3_chonk_accumulate/c3_chonk_accumulate.vk_hash`,
        )
      : local("recursive_aggregation", "c3_chonk_accumulate"),
    root
      ? path.join(
          root,
          `${recursive}/dkg/share_encryption_chunked/share_encryption_chunked.vk_hash`,
        )
      : local("dkg", "share_encryption_chunked", recursive),
    root
      ? path.join(
          root,
          `${recursive}/dkg/share_decryption_chunked/share_decryption_chunked.vk_hash`,
        )
      : local("dkg", "share_decryption_chunked", recursive),
    // The C3 Chonk chain's seven keys, hashed into the anchor beside `c3ab_fold_chunked`.
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/c3ab_fold_chunked/c3ab_fold_chunked.vk_tree_hash`,
        )
      : localVkTreeHashPath("recursive_aggregation", "c3ab_fold_chunked"),
    root
      ? path.join(
          root,
          `${defaultVariant}/recursive_aggregation/nodes_fold_kernel/nodes_fold_kernel.vk_hash`,
        )
      : local("recursive_aggregation", "nodes_fold_kernel"),
  ] as const;
}

/** Recursive VK hashes used by the V2 DKG aggregation wrapper. */
export function getBfvV2SubCircuitVkHashPaths(config?: ActiveBfvConfig) {
  const root = releaseCircuitRoot(config);
  return {
    nodesFold: root
      ? path.join(
          root,
          "default/recursive_aggregation/nodes_fold_v2/nodes_fold_v2.vk_hash",
        )
      : localRecursiveVkHashPath("recursive_aggregation", "nodes_fold_v2"),
  } as const;
}

/** V2 recursive VK binding manifest in the order consumed by `dkg_aggregator_v2`. */
export function getBfvV2VkBindingHashPaths(config?: ActiveBfvConfig) {
  const root = releaseCircuitRoot(config);
  const defaultVariant = "default";
  const recursive = "recursive";
  const pathFor = (variant: BfvVkVariant, group: string, circuit: string) =>
    root
      ? path.join(root, `${variant}/${group}/${circuit}/${circuit}.vk_hash`)
      : localRecursiveVkHashPath(group, circuit, variant);

  return [
    pathFor(defaultVariant, "recursive_aggregation", "node_fold_v2"),
    pathFor(defaultVariant, "recursive_aggregation", "nodes_fold_v2"),
    pathFor(defaultVariant, "recursive_aggregation", "nodes_fold_v2_kernel"),
    pathFor(defaultVariant, "recursive_aggregation", "lbfv_generation_fold"),
    pathFor(
      defaultVariant,
      "recursive_aggregation",
      "lbfv_generation_fold_kernel",
    ),
    pathFor(recursive, "threshold", "lbfv_pk_generation"),
    pathFor(recursive, "threshold", "rlk_generation"),
    pathFor(defaultVariant, "recursive_aggregation", "lbfv_aggregation_fold"),
    pathFor(
      defaultVariant,
      "recursive_aggregation",
      "lbfv_aggregation_fold_kernel",
    ),
    pathFor(recursive, "threshold", "lbfv_pk_aggregation"),
    pathFor(recursive, "threshold", "rlk_aggregation"),
  ] as const;
}

/** Complete C6-fold VK-tree anchor and C7 recursive VK hash. */
export function getBfvDecryptionSubCircuitVkHashPaths(
  config?: ActiveBfvConfig,
) {
  // The l-BFV path proves C7 with the wide circuit; the trBFV path with the bounded one.
  const c7Circuit = isLbfvParamSet(config?.paramSet ?? ACTIVE_BFV_PARAM_SET)
    ? "decrypted_shares_aggregation_wide"
    : "decrypted_shares_aggregation";
  const releaseRoot = releaseCircuitRoot(config);
  if (releaseRoot) {
    return {
      c6Fold: path.join(
        releaseRoot,
        "default/recursive_aggregation/c6_fold/c6_fold.vk_tree_hash",
      ),
      c7: path.join(
        releaseRoot,
        `default/threshold/${c7Circuit}/${c7Circuit}.vk_hash`,
      ),
    } as const;
  }

  return {
    c6Fold: localVkTreeHashPath("recursive_aggregation", "c6_fold"),
    c7: localRecursiveVkHashPath("threshold", c7Circuit),
  } as const;
}

/**
 * Read a 32-byte recursive VK hash or complete VK-tree anchor from the circuit build.
 * Replace the corresponding BFV wrapper when any anchored descendant VK changes.
 */
export function readVkRecursiveHash(
  filePath: string,
  config?: ActiveBfvConfig,
): string {
  if (!fs.existsSync(filePath)) {
    const buildHint = config
      ? `pnpm build:circuits --preset ${config.preset} --committee ${config.committee}`
      : "pnpm build:circuits";
    throw new Error(
      `Missing circuit VK hash file: ${filePath}. From repo root run: ${buildHint}`,
    );
  }

  const raw = fs.readFileSync(filePath);
  if (raw.length !== 32) {
    throw new Error(
      `Invalid VK hash length in ${filePath}: expected 32 bytes, got ${raw.length}`,
    );
  }

  return `0x${raw.toString("hex")}`;
}

interface VkCommitmentKey {
  circuit: string;
  proofVariant: "default" | "recursive" | "evm";
  hashKind: "bb-vk-hash" | "recursive-tree-commitment";
}

interface VkCommitmentPair {
  preset: string;
  committee: string;
  commitments: Record<string, string>;
}

function readVkCommitmentValues(
  requested: VkCommitmentKey[],
  selected: ActiveBfvConfig = ACTIVE_BFV_CONFIG,
): string[] {
  const repo = findMonorepoRoot();
  const artifacts = repo
    ? path.join(repo, "dist/circuits")
    : process.env[CIRCUITS_DIR_ENV];
  if (!artifacts)
    throw new Error(`Set ${CIRCUITS_DIR_ENV} to the release circuit directory`);
  const pairDirectory = path.join(
    artifacts,
    selected.preset,
    selected.committee,
  );
  // A complete local build writes its own pair metadata; local edits must not require rebuilding
  // the release matrix. Installed packages still require their immutable catalogue to match.
  const pair = JSON.parse(
    fs.readFileSync(path.join(pairDirectory, "vk-commitments.json"), "utf8"),
  ) as VkCommitmentPair;
  if (pair.preset !== selected.preset || pair.committee !== selected.committee)
    throw new Error(
      "VK commitment pair differs from the selected configuration",
    );
  if (!repo) {
    const manifestPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../vk-commitments.json",
    );
    if (!fs.existsSync(manifestPath))
      throw new Error(
        `Missing VK commitment manifest: ${manifestPath}; use matching release assets`,
      );
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as {
      formatVersion: number;
      pairs: VkCommitmentPair[];
    };
    if (manifest.formatVersion !== 1 || !Array.isArray(manifest.pairs))
      throw new Error("Unsupported VK commitment manifest");
    const pairs = manifest.pairs.filter(
      (entry) =>
        entry.preset === selected.preset &&
        entry.committee === selected.committee,
    );
    if (pairs.length !== 1)
      throw new Error(
        `Expected one VK commitment pair for ${selected.preset}/${selected.committee}`,
      );
    if (!isDeepStrictEqual(pair, pairs[0]))
      throw new Error(
        "Circuit archive VK commitment slice differs from the package manifest",
      );
  }
  const stamp = JSON.parse(
    fs.readFileSync(path.join(pairDirectory, ".build-stamp.json"), "utf8"),
  );
  if (
    stamp.preset !== selected.preset ||
    stamp.committee !== selected.committee ||
    typeof stamp.sourceHash !== "string" ||
    !stamp.sourceHash
  )
    throw new Error(
      "VK commitment pair stamp differs from the selected configuration",
    );
  return requested.map((request) => {
    if (
      !/^(threshold|recursive_aggregation)\/[a-z][a-z0-9_]*$/.test(
        request.circuit,
      )
    )
      throw new Error("Invalid VK commitment name");
    const key = `${request.hashKind}/${request.proofVariant}/${request.circuit}`;
    const value = pair.commitments?.[key];
    if (!value) throw new Error(`Missing named VK commitment ${key}`);
    if (!/^0x[0-9a-f]{64}$/.test(value))
      throw new Error("Invalid VK commitment value");
    const name = request.circuit.split("/").pop()!;
    const extension =
      request.hashKind === "bb-vk-hash" ? "vk_hash" : "vk_tree_hash";
    const filename = path.join(
      pairDirectory,
      request.proofVariant,
      request.circuit,
      `${name}.${extension}`,
    );
    if (readVkRecursiveHash(filename, selected) !== value)
      throw new Error("Circuit VK hash differs from the named VK commitment");
    return value;
  });
}

export function readBfvVkCommitment(
  circuit: string,
  proofVariant: VkCommitmentKey["proofVariant"],
  hashKind: VkCommitmentKey["hashKind"],
  config?: ActiveBfvConfig,
): string {
  return readVkCommitmentValues(
    [{ circuit, proofVariant, hashKind }],
    config,
  )[0];
}

/**
 * The sub-circuit VK commitments a BFV verifier route is built with. The l-BFV path has no
 * nodes-fold or C5 pin.
 */
export interface BfvVkCommitments {
  nodesFold: string | undefined;
  c5: string | undefined;
  c6Fold: string;
  c7: string;
}

export function getBfvVkCommitments(
  config?: ActiveBfvConfig,
): BfvVkCommitments {
  const c6Fold: VkCommitmentKey = {
    circuit: "recursive_aggregation/c6_fold",
    proofVariant: "default",
    hashKind: "recursive-tree-commitment",
  };
  // The l-BFV path has no `BfvPkVerifier` (no nodes-fold or C5 pins) and proves C7 with the wide
  // circuit; the trBFV path with the bounded one.
  if (isLbfvParamSet(config?.paramSet ?? ACTIVE_BFV_PARAM_SET)) {
    const [c6FoldValue, c7] = readVkCommitmentValues(
      [
        c6Fold,
        {
          circuit: "threshold/decrypted_shares_aggregation_wide",
          proofVariant: "default",
          hashKind: "bb-vk-hash",
        },
      ],
      config,
    );
    return { nodesFold: undefined, c5: undefined, c6Fold: c6FoldValue, c7 };
  }
  const [nodesFold, c5, c6FoldValue, c7] = readVkCommitmentValues(
    [
      {
        circuit: "recursive_aggregation/nodes_fold",
        proofVariant: "default",
        hashKind: "recursive-tree-commitment",
      },
      {
        circuit: "threshold/pk_aggregation",
        proofVariant: "default",
        hashKind: "bb-vk-hash",
      },
      c6Fold,
      {
        circuit: "threshold/decrypted_shares_aggregation",
        proofVariant: "default",
        hashKind: "bb-vk-hash",
      },
    ],
    config,
  );
  return { nodesFold, c5, c6Fold: c6FoldValue, c7 };
}

/** On-chain `BfvPkVerifier` sub-circuit VK immutables (for deploy-time staleness checks). */
export interface BfvPkVerifierVkReader {
  expectedNodesFoldKeyHash(): Promise<string>;
  expectedC5KeyHash(): Promise<string>;
}

/** On-chain `BfvPkVerifierV2` sub-circuit VK immutables (for deploy-time staleness checks). */
export interface BfvPkVerifierV2VkReader {
  expectedNodesFoldKeyHash(): Promise<string>;
  expectedSkC2ChunkKeyHash(): Promise<string>;
  expectedESmC2ChunkKeyHash(): Promise<string>;
  expectedLegacyVkBinding(index: bigint): Promise<string>;
  expectedV2VkBinding(index: bigint): Promise<string>;
}

/** On-chain `BfvDecryptionVerifier` sub-circuit VK immutables (for deploy-time staleness checks). */
export interface BfvDecryptionVerifierVkReader {
  expectedC6FoldKeyHash(): Promise<string>;
  expectedC7KeyHash(): Promise<string>;
}

/**
 * Check the deployed DKG tree and C5 pins against the selected artifact pair.
 * Call when reusing an address from `deployed_contracts.json` after `pnpm compile:circuits`.
 */
export async function assertBfvPkVerifierSubCircuitVkHashes(
  verifier: BfvPkVerifierVkReader,
  address: string,
  config?: ActiveBfvConfig,
): Promise<void> {
  const { nodesFold: expectedNodesFold, c5: expectedC5 } =
    getBfvVkCommitments(config);
  const [onChainNodesFold, onChainC5] = await Promise.all([
    verifier.expectedNodesFoldKeyHash(),
    verifier.expectedC5KeyHash(),
  ]);

  if (onChainNodesFold === expectedNodesFold && onChainC5 === expectedC5) {
    return;
  }

  throw new Error(
    `BfvPkVerifier at ${address} has stale sub-circuit VK immutables. ` +
      `On-chain nodes_fold=${onChainNodesFold} expected=${expectedNodesFold}; ` +
      `on-chain c5=${onChainC5} expected=${expectedC5}. ` +
      `Redeploy after pnpm compile:circuits or remove the stale entry from deployed_contracts.json.`,
  );
}

/**
 * Ensures deployed `BfvPkVerifierV2` immutables match current legacy and V2 recursive VK hashes.
 */
export async function assertBfvPkVerifierV2VkHashes(
  verifier: BfvPkVerifierV2VkReader,
  address: string,
  config?: ActiveBfvConfig,
): Promise<void> {
  const expectedNodesFold = readVkRecursiveHash(
    getBfvV2SubCircuitVkHashPaths(config).nodesFold,
    config,
  );
  const pkPaths = getBfvPkSubCircuitVkHashPaths(config);
  const expectedSkC2Chunk = readVkRecursiveHash(pkPaths.skC2Chunk, config);
  const expectedESmC2Chunk = readVkRecursiveHash(pkPaths.esmC2Chunk, config);
  const expectedLegacyVkBinding = getBfvPkVkBindingHashPaths(config).map(
    (filePath) => readVkRecursiveHash(filePath, config),
  );
  const expectedV2VkBinding = getBfvV2VkBindingHashPaths(config).map(
    (filePath) => readVkRecursiveHash(filePath, config),
  );

  const [onChainNodesFold, onChainSkC2Chunk, onChainESmC2Chunk] =
    await Promise.all([
      verifier.expectedNodesFoldKeyHash(),
      verifier.expectedSkC2ChunkKeyHash(),
      verifier.expectedESmC2ChunkKeyHash(),
    ]);
  const [onChainLegacyVkBinding, onChainV2VkBinding] = await Promise.all([
    Promise.all(
      expectedLegacyVkBinding.map((_, index) =>
        verifier.expectedLegacyVkBinding(BigInt(index)),
      ),
    ),
    Promise.all(
      expectedV2VkBinding.map((_, index) =>
        verifier.expectedV2VkBinding(BigInt(index)),
      ),
    ),
  ]);

  if (
    onChainNodesFold === expectedNodesFold &&
    onChainSkC2Chunk === expectedSkC2Chunk &&
    onChainESmC2Chunk === expectedESmC2Chunk &&
    onChainLegacyVkBinding.every(
      (value, index) => value === expectedLegacyVkBinding[index],
    ) &&
    onChainV2VkBinding.every(
      (value, index) => value === expectedV2VkBinding[index],
    )
  ) {
    return;
  }

  throw new Error(
    `BfvPkVerifierV2 at ${address} has stale sub-circuit VK immutables. ` +
      `On-chain nodes_fold=${onChainNodesFold} expected=${expectedNodesFold}; ` +
      `on-chain sk_c2_chunk=${onChainSkC2Chunk} expected=${expectedSkC2Chunk}; ` +
      `on-chain esm_c2_chunk=${onChainESmC2Chunk} expected=${expectedESmC2Chunk}; ` +
      `legacy or V2 recursive VK binding mismatch at one or more indices. ` +
      `Redeploy after pnpm compile:circuits or remove the stale entry from deployed_contracts.json.`,
  );
}

/**
 * Check the deployed C6 tree and C7 pins against the selected artifact pair.
 */
export async function assertBfvDecryptionVerifierSubCircuitVkHashes(
  verifier: BfvDecryptionVerifierVkReader,
  address: string,
  config?: ActiveBfvConfig,
): Promise<void> {
  const { c6Fold: expectedC6Fold, c7: expectedC7 } =
    getBfvVkCommitments(config);
  const [onChainC6Fold, onChainC7] = await Promise.all([
    verifier.expectedC6FoldKeyHash(),
    verifier.expectedC7KeyHash(),
  ]);

  if (onChainC6Fold === expectedC6Fold && onChainC7 === expectedC7) {
    return;
  }

  throw new Error(
    `BfvDecryptionVerifier at ${address} has stale sub-circuit VK immutables. ` +
      `On-chain c6_fold=${onChainC6Fold} expected=${expectedC6Fold}; ` +
      `on-chain c7=${onChainC7} expected=${expectedC7}. ` +
      `Redeploy after pnpm compile:circuits or remove the stale entry from deployed_contracts.json.`,
  );
}

// Type for deployment arguments
export interface DeploymentArgs {
  address: string;
  bytecodeHash?: string;
  constructorArgs?: Record<string, unknown>;
  libraries?: Record<string, string>;
  proxyRecords?: Record<string, unknown>;
  blockNumber?: number | null;
  skipVerification?: boolean;
  verificationNote?: string;
}

// Type for chain-specific deployments
export interface ChainDeployments {
  [contractName: string]: DeploymentArgs;
}

// Type for the deployments object organized by chain
export interface Deployments {
  [chainName: string]: ChainDeployments;
}

/**
 * Defines the Interfold.config.yaml structure
 */
export interface InterfoldConfig {
  chains: Array<{
    name: string;
    rpc_url: string;
    contracts: {
      e3_program?: { address: string; deploy_block: number };
      interfold?: { address: string; deploy_block: number };
      ciphernode_registry?: { address: string; deploy_block: number };
      bonding_registry?: { address: string; deploy_block: number };
      slashing_manager?: { address: string; deploy_block: number };
      fee_token?: { address: string; deploy_block: number };
    };
  }>;
  // we don't care about the below fields
  program: unknown;
  nodes: unknown;
}

/**
 * Store the deployment arguments for a given contract and chain
 * @param args - The deployment arguments to store
 * @param contractName - The name of the contract to store the deployments for
 * @param chain - The chain to store the deployments for
 */
export const storeDeploymentArgs = (
  args: DeploymentArgs,
  contractName: string,
  chain: string,
): void => {
  let deployments: Deployments = {};

  // Read existing deployments if file exists
  if (fs.existsSync(deploymentsFile)) {
    try {
      deployments = JSON.parse(
        fs.readFileSync(deploymentsFile, "utf8"),
      ) as Deployments;
    } catch {
      console.warn("Failed to parse existing deployments file, starting fresh");
      deployments = {};
    }
  } else {
    // create a new file
    deployments = {};
    fs.writeFileSync(deploymentsFile, JSON.stringify(deployments, null, 2));
  }

  // Initialize chain if it doesn't exist
  if (!deployments[chain]) {
    deployments[chain] = {};
  }

  // Add or update the contract deployment for the specific chain
  deployments[chain][contractName] = args;

  fs.writeFileSync(deploymentsFile, JSON.stringify(deployments, null, 2));
};

/**
 * Read the deployment arguments for a given contract and chain
 * @param contractName - The name of the contract to read the deployments from
 * @param chain - The chain to read the deployments from
 * @returns The deployment arguments for the given contract and chain
 */
export const readDeploymentArgs = (
  contractName: string,
  chain: string,
): DeploymentArgs | undefined => {
  if (chain === "benchmark") {
    const file = process.env.E3_BENCHMARK_DEPLOYMENTS;
    if (!file) throw new Error("Missing isolated benchmark deployments");
    return (JSON.parse(fs.readFileSync(file, "utf8")) as Deployments)[chain]?.[
      contractName
    ];
  }
  if (!fs.existsSync(deploymentsFile)) {
    // create a new file
    fs.writeFileSync(deploymentsFile, JSON.stringify({}, null, 2));
    return undefined;
  }

  const deployments = JSON.parse(
    fs.readFileSync(deploymentsFile, "utf8"),
  ) as Deployments;
  return deployments[chain]?.[contractName];
};

/**
 * Remove the deployment records of the given contracts for a chain, writing only when one existed
 * @param contractNames - The names of the contracts to remove
 * @param chain - The chain to remove the records from
 */
export const removeDeploymentArgs = (
  contractNames: string[],
  chain: string,
): void => {
  const deployments = readAllDeployments();
  const records = deployments[chain];
  if (!records) return;
  const stale = contractNames.filter((name) => records[name] !== undefined);
  if (stale.length === 0) return;

  for (const name of stale) {
    delete records[name];
  }
  fs.writeFileSync(deploymentsFile, JSON.stringify(deployments, null, 2));
};

/**
 * Read all the deployments from the deployments file
 * @returns All the deployments from the deployments file
 */
export const readAllDeployments = (): Deployments => {
  if (!fs.existsSync(deploymentsFile)) {
    return {};
  }

  try {
    return JSON.parse(fs.readFileSync(deploymentsFile, "utf8")) as Deployments;
  } catch {
    console.warn("Failed to parse deployments file");
    return {};
  }
};

/**
 * Clean the deployments for a given network
 * @param network - The network for which to clean the deployments
 */
export const cleanDeployments = (network: string): void => {
  if (!fs.existsSync(deploymentsFile)) {
    return;
  }

  const deployments = readAllDeployments();
  if (deployments[network]) {
    delete deployments[network];
  }
  fs.writeFileSync(deploymentsFile, JSON.stringify(deployments, null, 2));
};

/**
 * Remove deployment records for a local Hardhat network and legacy provider-name buckets.
 */
export const cleanLocalDeployments = (network: string): void => {
  const isLocalNetwork =
    (LOCAL_DEPLOYMENT_NETWORKS as readonly string[]).includes(network) ||
    (LEGACY_LOCAL_DEPLOYMENT_ALIASES as readonly string[]).includes(network);

  const targets = new Set<string>([network]);
  if (isLocalNetwork) {
    for (const name of LOCAL_DEPLOYMENT_NETWORKS) {
      targets.add(name);
    }
    for (const alias of LEGACY_LOCAL_DEPLOYMENT_ALIASES) {
      targets.add(alias);
    }
  }

  if (!fs.existsSync(deploymentsFile)) {
    return;
  }

  const deployments = readAllDeployments();
  let changed = false;
  for (const key of targets) {
    if (deployments[key]) {
      delete deployments[key];
      changed = true;
    }
  }
  if (changed) {
    fs.writeFileSync(deploymentsFile, JSON.stringify(deployments, null, 2));
  }
};

/**
 * Check if two arrays are equal by checking the values inside
 * @param arr1 - The first array
 * @param arr2 - The second array to check
 * @returns Whether the two arrays are equal
 */
export function areArraysEqual<T>(arr1: T[], arr2: T[]): boolean {
  if (arr1.length !== arr2.length) {
    return false;
  }

  for (let i = 0; i < arr1.length; i++) {
    if (arr1[i] !== arr2[i]) {
      return false;
    }
  }

  return true;
}

/**
 * The function to update the interfold.config.yaml file with the deployed contract addresses.
 * Uses line-by-line text manipulation to preserve comments, blank lines, and quote style.
 * @param chainToConfig - The chain name to update in the config
 * @param pathToConfigFile - The path to the interfold.config.yaml file
 * @param contractMapping - A mapping of contract names to config keys
 */
export const updateE3Config = (
  chainToConfig: string,
  pathToConfigFile: string,
  contractMapping: Record<string, string>,
  rpcUrl?: string,
): void => {
  const content = fs.readFileSync(pathToConfigFile, "utf8");
  const lines = content.split("\n");

  // Collect deployment data keyed by config key
  const updates = new Map<string, { address: string; deployBlock: number }>();
  for (const [contractName, configKey] of Object.entries(contractMapping)) {
    const deployment = readDeploymentArgs(contractName, chainToConfig);
    if (deployment) {
      updates.set(configKey, {
        address: deployment.address,
        deployBlock: deployment.blockNumber ?? 1,
      });
    }
  }

  if (updates.size === 0) {
    console.log("No deployments found to update.");
    return;
  }

  console.log(`\nUpdating contracts for chain: ${chainToConfig}`);

  // State machine to walk through the YAML lines
  let inTargetChain = false;
  let foundTargetChain = false;
  let inContracts = false;
  let currentContractKey: string | null = null;
  let chainBaseIndent = -1;
  let contractsKeyIndent = -1;
  let contractEntryIndent = -1;
  const foundKeys = new Set<string>();
  let lastContractsLine = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    if (trimmed === "" || trimmed.startsWith("#")) {
      if (inContracts) lastContractsLine = i;
      continue;
    }

    const indent = line.length - line.trimStart().length;

    // Detect chain name entry: `  - name: "chainName"`
    const nameMatch = trimmed.match(/^-\s+name:\s*["']?(.+?)["']?\s*$/);
    if (nameMatch) {
      if (inTargetChain) {
        // We've passed the target chain
        break;
      }

      if (nameMatch[1] === chainToConfig) {
        inTargetChain = true;
        foundTargetChain = true;
        chainBaseIndent = indent;
      }
      continue;
    }

    // If we hit a top-level key while in the target chain, we've left it
    if (
      inTargetChain &&
      indent <= chainBaseIndent &&
      !trimmed.startsWith("-")
    ) {
      break;
    }

    if (!inTargetChain) continue;

    // Detect `contracts:` section
    if (trimmed === "contracts:") {
      inContracts = true;
      contractsKeyIndent = indent;
      lastContractsLine = i;
      continue;
    }

    if (!inContracts) continue;

    // Check if we've left the contracts section
    if (indent <= contractsKeyIndent) {
      break;
    }

    lastContractsLine = i;

    // Detect contract key line (e.g., `      interfold:`)
    const keyMatch = trimmed.match(/^(\w+):$/);
    if (
      keyMatch &&
      (contractEntryIndent === -1 || indent === contractEntryIndent)
    ) {
      currentContractKey = keyMatch[1];
      if (contractEntryIndent === -1) contractEntryIndent = indent;
      continue;
    }

    if (!currentContractKey) continue;

    // We're inside a contract entry — update address/deploy_block if this contract needs updating
    const update = updates.get(currentContractKey);
    if (!update) continue;

    if (trimmed.startsWith("address:")) {
      foundKeys.add(currentContractKey);
      const ws = line.match(/^(\s*)/)?.[1] ?? "";
      const comment = trimmed.match(
        /^address:\s*["']?[^#"']*["']?\s*(#.*)$/,
      )?.[1];
      lines[i] =
        `${ws}address: "${update.address}"${comment ? " " + comment : ""}`;
      console.log(
        `✓ Updated ${currentContractKey}: ${update.address} (block ${update.deployBlock})`,
      );
    }

    if (trimmed.startsWith("deploy_block:")) {
      const ws = line.match(/^(\s*)/)?.[1] ?? "";
      const comment = trimmed.match(/^deploy_block:\s*\S+\s*(#.*)$/)?.[1];
      lines[i] =
        `${ws}deploy_block: ${update.deployBlock}${comment ? " " + comment : ""}`;
    }
  }

  if (!foundTargetChain) {
    // Chain not found — append a new chain block at the end of the chains section
    console.log(
      `Chain "${chainToConfig}" not found in config. Creating new entry...`,
    );
    if (!rpcUrl) {
      console.warn(
        "Warning: No RPC URL provided. You'll need to update it manually in the config.",
      );
    }

    const chainsIdx = lines.findIndex((l) => l.trim() === "chains:");
    let insertIdx = lines.length;
    if (chainsIdx !== -1) {
      for (let i = chainsIdx + 1; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t === "" || t.startsWith("#")) continue;
        if (lines[i].length - lines[i].trimStart().length === 0) {
          insertIdx = i;
          break;
        }
      }
    }

    const newLines = [
      `  - name: "${chainToConfig}"`,
      `    rpc_url: "${rpcUrl || "ws://localhost:8545"}"`,
      `    contracts:`,
    ];
    for (const [configKey, update] of updates) {
      newLines.push(`      ${configKey}:`);
      newLines.push(`        address: "${update.address}"`);
      newLines.push(`        deploy_block: ${update.deployBlock}`);
      console.log(
        `✓ Added ${configKey}: ${update.address} (block ${update.deployBlock})`,
      );
    }
    lines.splice(insertIdx, 0, ...newLines);
  } else {
    // Insert any contracts that weren't found in the existing config
    const missingKeys = [...updates.keys()].filter((k) => !foundKeys.has(k));
    if (missingKeys.length > 0 && lastContractsLine !== -1) {
      const keyIndent =
        contractEntryIndent !== -1
          ? contractEntryIndent
          : contractsKeyIndent + 2;
      const valIndent = keyIndent + 2;

      const newLines: string[] = [];
      for (const configKey of missingKeys) {
        const update = updates.get(configKey)!;
        newLines.push(`${" ".repeat(keyIndent)}${configKey}:`);
        newLines.push(`${" ".repeat(valIndent)}address: "${update.address}"`);
        newLines.push(
          `${" ".repeat(valIndent)}deploy_block: ${update.deployBlock}`,
        );
        console.log(
          `✓ Added ${configKey}: ${update.address} (block ${update.deployBlock})`,
        );
      }

      lines.splice(lastContractsLine + 1, 0, ...newLines);
    }
  }

  fs.writeFileSync(pathToConfigFile, lines.join("\n"), "utf8");
  console.log("\n✓ interfold.config.yaml updated successfully!");
};

/**
 * Awaits a contract call being *mined*, not merely sent.
 *
 * `await contract.setX(...)` resolves when the transaction is dispatched — the receipt only exists
 * after `.wait()`. On an auto-mining local node the difference is invisible, which is why the bug
 * survives; against a real network a run of back-to-back writes silently loses whichever ones do
 * not land, and the script reports success regardless.
 */
export const send = async (
  call: Promise<ContractTransactionResponse>,
  label?: string,
): Promise<ContractTransactionReceipt> => {
  const what = label ?? "transaction";
  let tx: ContractTransactionResponse;
  try {
    tx = await call;
  } catch (error) {
    throw new Error(`${what} failed to send`, { cause: error });
  }
  let receipt: ContractTransactionReceipt | null;
  try {
    receipt = await tx.wait();
  } catch (error) {
    throw new Error(`${what} failed while mining: ${tx.hash}`, {
      cause: error,
    });
  }
  if (!receipt) throw new Error(`${what} ${tx.hash}: no receipt`);
  if (receipt.status !== 1) throw new Error(`${what} reverted: ${tx.hash}`);
  return receipt;
};
