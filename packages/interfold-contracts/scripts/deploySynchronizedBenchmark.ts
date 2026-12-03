// SPDX-License-Identifier: LGPL-3.0-only
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  BFV_PARAMS_SECURE,
  deployInterfoldSystem,
  ethers,
} from "../test/fixtures";
import { installBenchmarkRoutes } from "../test/fixtures/synchronizedBenchmarkRoutes";
import {
  compileSynchronized,
  deployCompiled,
} from "../test/fixtures/synchronizedSolidity";
import {
  readBenchmarkHonk,
  synchronizedBenchmarkConfig,
} from "./benchmarkSynchronizedConfig";

const output = process.env.E3_BENCHMARK_DEPLOYMENTS!;
const directory = process.env.E3_BENCHMARK_PAIR!;
if (
  new URL(process.env.E3_BENCHMARK_RPC!).hostname !== "127.0.0.1" ||
  (await ethers.provider.getNetwork()).chainId !== 31337n ||
  !((await ethers.provider.send("web3_clientVersion", [])) as string)
    .toLowerCase()
    .includes("anvil")
)
  throw new Error(
    "Candidate deployment requires the benchmark's private Anvil instance",
  );

// The runner has staged and checked both complete graphs before starting this chain.
const manifest = (name: string) =>
  JSON.parse(readFileSync(join(directory, name), "utf8"));
const dkg = manifest("dkg-publication.json");
const dec = manifest("manifest.json");
const pair = synchronizedBenchmarkConfig(dec.profile, dec.committee);
if (
  dkg.profile !== dec.profile ||
  dkg.committee !== dec.committee ||
  dkg.cryptoConfigId !== pair.configId ||
  dec.cryptoConfigId !== pair.configId ||
  dkg.setupTreeHash !== pair.setupTreeHash ||
  dkg.c5KeyHash !== pair.c5KeyHash
)
  throw new Error("Mismatched candidate graphs");
const { committeeSize, n, h } = pair.members;
const system = await deployInterfoldSystem({
  deploymentId: `sync-${dec.committee}`,
  committeeThresholds: [[committeeSize, [h, n]]],
  setupOperators: n,
});
const { interfold, ciphernodeRegistry, owner, mocks } = system;
const address = await interfold.getAddress();
const registry = await ciphernodeRegistry.getAddress();
const deployHonk = async (outer: typeof pair.publication, name: string) => {
  const source = "SynchronizedHonk.sol";
  const compiled = compileSynchronized({
    [source]: {
      content: readBenchmarkHonk(
        join(directory, outer.path, source),
        outer.sha256,
      ),
    },
  });
  return (await deployCompiled(compiled, owner)(source, name)).getAddress();
};
const pk = await ethers.deployContract("SynchronizedDkgPublicationVerifier", [
  await deployHonk(pair.publication, "DkgAggregatorVerifier"),
  address,
  pair.configId,
  pair.setupTreeHash,
  pair.c5KeyHash,
  n,
  h,
]);
const decryptionArgs: [string, string, string] = [
  await deployHonk(pair.decryption, "DecryptionAggregatorVerifier"),
  registry,
  pair.configId,
];
const deployDecryption = () =>
  ethers.deployContract("SynchronizedDecryptionVerifier", decryptionArgs);
const verifier = await deployDecryption();
const replacement = await deployDecryption();
if (dec.profile === "sync-secure-8192")
  await (await interfold.setParamSet(pair.paramSet, BFV_PARAMS_SECURE)).wait();
const pkAddress = await pk.getAddress();
const decryptionAddress = await verifier.getAddress();
await installBenchmarkRoutes(
  system,
  pair.configId,
  pkAddress,
  decryptionAddress,
);
await (await mocks.randomnessProvider!.setAutoFulfill(false)).wait();
writeFileSync(
  output,
  JSON.stringify({
    benchmark: {
      Interfold: { address },
      CiphernodeRegistryOwnable: { address: registry },
      MockUSDC: { address: await system.usdcToken.getAddress() },
      MockE3Program: { address: await mocks.e3Program.getAddress() },
      MockRandomnessProvider: {
        address: await mocks.randomnessProvider!.getAddress(),
      },
      MockDecryptionVerifier: {
        address: await mocks.decryptionVerifier.getAddress(),
      },
      ReplacementDecryptionVerifier: {
        address: await replacement.getAddress(),
      },
      SynchronizedDecryptionVerifier: { address: decryptionAddress },
      SynchronizedDkgPublicationVerifier: { address: pkAddress },
    },
  }),
  { flag: "wx" },
);
