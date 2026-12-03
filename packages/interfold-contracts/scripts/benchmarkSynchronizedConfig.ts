// SPDX-License-Identifier: LGPL-3.0-only
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { BFV_PROFILES, COMMITTEES } from "../bfv";
import { getRepoRoot } from "./utils";

type Profile = "sync-insecure-64" | "sync-secure-8192";
type Committee = "minimum" | "micro" | "small";
type Graph = {
  profile: Profile;
  committee: Committee;
  scope: string;
  cryptoConfigId: string;
  circuits: { role: string; path: string; soliditySha256?: string }[];
};

function record(profile: Profile, committee: Committee, file: string) {
  const path = join(
    getRepoRoot(),
    "circuits/qualification",
    profile,
    committee,
    file,
  );
  return JSON.parse(readFileSync(path, "utf8"));
}

export function synchronizedDkgCandidate(
  profile: Profile,
  committee: Committee = "minimum",
) {
  return record(profile, committee, "dkg-publication.json") as Graph & {
    setupTreeHash: string;
    c5KeyHash: string;
  };
}

function outer(graph: Graph, role: string) {
  const entry = graph.circuits.find((c) => c.role === role);
  if (!entry?.soliditySha256)
    throw new Error(`Missing recorded ${role} Solidity digest`);
  return { path: entry.path, sha256: entry.soliditySha256 };
}

/** Source of private deployment/CLI identities; the normal request catalogue is separate. */
export function synchronizedBenchmarkConfig(
  profile: unknown,
  committee: unknown,
) {
  if (profile !== "sync-insecure-64" && profile !== "sync-secure-8192")
    throw new Error(`Unsupported synchronized benchmark profile: ${profile}`);
  const size = (["minimum", "micro"] as const).find(
    (name) =>
      name === committee || COMMITTEES[name].committeeSize === committee,
  );
  if (!size)
    throw new Error(
      `Unsupported synchronized benchmark committee: ${committee}`,
    );
  const dkg = synchronizedDkgCandidate(profile, size);
  const dec: Graph = record(profile, size, "manifest.json");
  if (
    dkg.profile !== profile ||
    dec.profile !== profile ||
    dkg.committee !== size ||
    dec.committee !== size ||
    dkg.scope !== "dkg-publication" ||
    dec.scope !== "decryption-only" ||
    dkg.cryptoConfigId !== dec.cryptoConfigId
  )
    throw new Error("Mismatched recorded synchronized graphs");
  return {
    configId: dkg.cryptoConfigId,
    paramSet: BFV_PROFILES[profile].paramSet,
    members: COMMITTEES[size],
    setupTreeHash: dkg.setupTreeHash,
    c5KeyHash: dkg.c5KeyHash,
    publication: outer(dkg, "dkg_aggregator"),
    decryption: outer(dec, "decryption_aggregator"),
  };
}

export function readBenchmarkHonk(
  file: string,
  expectedSha256: string,
): string {
  const source = readFileSync(file);
  if (createHash("sha256").update(source).digest("hex") !== expectedSha256)
    throw new Error(
      `Generated verifier differs from its qualification record: ${file}`,
    );
  return source.toString("utf8");
}
