// SPDX-License-Identifier: LGPL-3.0-only
import config from "./crypto-config.json";

if (config.formatVersion !== 2) {
  throw new Error(
    `Unsupported crypto configuration format: ${config.formatVersion}`,
  );
}

export const BFV_ENCRYPTION_SCHEME = config.bfv.encryptionScheme;
export const BFV_ENCRYPTION_SCHEME_ID = config.bfv
  .encryptionSchemeId as `0x${string}`;
export const INTERFOLD_BFV_VERSION = config.bfv.circuitVersion;

function parameters(value: (typeof config.bfv.presets)[number]["threshold"]) {
  // Keep the four-field ABI tuple shape and order; the metadata's name is not an ABI field.
  return {
    degree: BigInt(value.degree),
    plaintextModulus: BigInt(value.plaintextModulus),
    moduli: value.moduli.map(BigInt),
    error1Variance: value.error1Variance,
  } as const;
}

function preset(name: string) {
  const preset = config.bfv.presets.find((entry) => entry.preset === name);
  if (!preset) throw new Error(`Missing BFV preset: ${name}`);
  return {
    paramSet: preset.paramSet,
    paramSetHash: preset.parameterHash as `0x${string}`,
    threshold: parameters(preset.threshold),
    dkg: parameters(preset.dkg),
    search: preset.search,
  };
}

export const BFV_PRESETS = {
  "insecure-64": {
    ...preset("insecure-64"),
    profile: "ss-insecure-64" as const,
  },
  "insecure-lbfv": {
    ...preset("insecure-lbfv"),
    profile: "ss-insecure-lbfv" as const,
  },
  "secure-8192": {
    ...preset("secure-8192"),
    profile: "ss-secure-8192" as const,
  },
  "secure-16384": {
    ...preset("secure-16384"),
    profile: "ss-secure-16384" as const,
  },
};

function profile(name: string) {
  const profile = config.bfv.profiles.find((entry) => entry.profile === name);
  if (!profile) throw new Error(`Missing BFV profile: ${name}`);
  return profile;
}

export const BFV_PROFILES = {
  "ss-insecure-64": profile("ss-insecure-64"),
  "ss-secure-8192": profile("ss-secure-8192"),
  "sync-insecure-64": profile("sync-insecure-64"),
  "sync-secure-8192": profile("sync-secure-8192"),
  "sync-x3-secure-8192": profile("sync-x3-secure-8192"),
  "sync-x3-insecure-64": profile("sync-x3-insecure-64"),
  "ss-insecure-lbfv": profile("ss-insecure-lbfv"),
  "ss-secure-16384": profile("ss-secure-16384"),
};
export type BfvProfile = keyof typeof BFV_PROFILES;

const { decryptionAggregator, ...dimensions } = config.zk;
export const CIRCUIT_DIMENSIONS = dimensions;
export const DECRYPTION_AGGREGATOR_LAYOUT = decryptionAggregator;
function inputIndex(name: string) {
  const index = decryptionAggregator.publicInputs.findIndex(
    (field) => field.name === name,
  );
  if (index === -1) throw new Error(`Missing decryption public input: ${name}`);
  return index;
}

export const DECRYPTION_INPUT_INDICES = {
  c6_fold_key_hash: inputIndex("c6_fold_key_hash"),
  c7_key_hash: inputIndex("c7_key_hash"),
  committee_hash_hi: inputIndex("committee_hash_hi"),
  committee_hash_lo: inputIndex("committee_hash_lo"),
  domain_hi: inputIndex("domain_hi"),
  domain_lo: inputIndex("domain_lo"),
  ciphertext_commitment: inputIndex("ciphertext_commitment"),
};

export function decryptionAggregatorLayout(threshold: number) {
  const shareCount = threshold + 1;
  const partyIdOffset =
    decryptionAggregator.publicInputs.length +
    decryptionAggregator.returnPrefix.length;
  const skOffset = partyIdOffset + shareCount;
  const esmOffset = skOffset + shareCount;
  const messageOffset =
    partyIdOffset + decryptionAggregator.columns.length * shareCount;
  return {
    shareCount,
    partyIdOffset,
    skOffset,
    esmOffset,
    messageOffset,
    publicInputsLength: messageOffset + CIRCUIT_DIMENSIONS.messageCoeffsCount,
  };
}
function committee(name: string) {
  const committee = config.committees.find((entry) => entry.name === name);
  if (!committee) throw new Error(`Missing committee: ${name}`);
  return committee;
}

export const COMMITTEES = {
  minimum: committee("minimum"),
  micro: committee("micro"),
  small: committee("small"),
  medium: committee("medium"),
};
export const SUPPORTED_BFV_BUILD_PAIRS = config.buildPairs;

/** Resolve a new request. Frozen IDs and archive names are looked up in BFV_PROFILES verbatim. */
export function bfvRequestDefinition(
  selection: BfvProfile,
  committeeSize: number,
) {
  const profile =
    selection === "sync-insecure-64"
      ? "sync-x3-insecure-64"
      : selection === "sync-secure-8192"
        ? "sync-x3-secure-8192"
        : selection;
  const selected = BFV_PROFILES[profile];
  if (!selected) throw new Error(`Unsupported BFV profile: ${profile}`);
  const committee = Object.values(COMMITTEES).find(
    (entry) => entry.committeeSize === committeeSize,
  );
  const configuration = selected.configurations.find(
    (entry) => entry.committee === committee?.name,
  );
  if (!configuration)
    throw new Error(
      `Unsupported BFV profile/committee: ${profile}/${committeeSize}`,
    );
  return {
    profile,
    protocol: selected.protocol,
    paramSet: selected.paramSet,
    configId: configuration.cryptoConfigId as `0x${string}`,
    artifactsDir: configuration.artifactsDir,
    admissionEnabled: configuration.admissionEnabled,
  };
}

/** Select one admitted profile/committee, deriving both the registry slot and identity. */
export function bfvConfiguration(profile: BfvProfile, committeeSize: number) {
  const { admissionEnabled, ...definition } = bfvRequestDefinition(
    profile,
    committeeSize,
  );
  if (!admissionEnabled)
    throw new Error(
      `BFV profile ${definition.profile} is disabled in this release`,
    );
  return definition;
}

export function bfvPresetForParamSet(paramSet: number) {
  return Object.values(BFV_PRESETS).find(
    (preset) => preset.paramSet === paramSet,
  );
}
