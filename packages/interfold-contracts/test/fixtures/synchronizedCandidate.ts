// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

type Profile = "sync-insecure-64" | "sync-secure-8192";
type Committee = "minimum" | "micro" | "small";

export function synchronizedDkgCandidate(
  profile: Profile,
  committee: Committee = "minimum",
) {
  return JSON.parse(
    readFileSync(
      resolve(
        "../../circuits/qualification",
        profile,
        committee,
        "dkg-publication.json",
      ),
      "utf8",
    ),
  ) as {
    cryptoConfigId: string;
    setupTreeHash: string;
    c5KeyHash: string;
    circuits: { role: string; soliditySha256?: string }[];
  };
}

/** Source snapshots include more than the compiled statement. A changed VK/role requires
 * a deliberate new candidate; a changed source hash is never copied into an old manifest. */
export function decryptionCandidate(
  directory: string,
  profile: Profile,
  committee: Committee = "minimum",
) {
  const read = (file: string) => JSON.parse(readFileSync(file, "utf8"));
  const manifest = read(join(directory, "manifest.json"));
  const recorded = read(
    resolve(
      "../../circuits/qualification",
      profile,
      committee,
      "manifest.json",
    ),
  );
  expect(manifest.profile).to.equal(profile);
  expect(manifest.committee).to.equal(committee);
  for (const key of [
    "scope",
    "formatVersion",
    "admissionEnabled",
    "committee",
    "cryptoConfigId",
    "bb",
    "nargo",
  ]) {
    expect(manifest[key], key).to.equal(recorded[key]);
  }
  expect(manifest.circuits).to.have.length(3);
  manifest.circuits.forEach((c: Record<string, unknown>, i: number) => {
    for (const key of [
      "role",
      "path",
      "target",
      "vkHash",
      "vkSha256",
      "soliditySha256",
    ]) {
      expect(c[key], `${profile} ${c.role} ${key}`).to.equal(
        recorded.circuits[i][key],
      );
    }
  });
  return manifest;
}
