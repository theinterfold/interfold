// SPDX-License-Identifier: LGPL-3.0-only
import hre from "hardhat";
import { join } from "node:path";

import { BFV_ENCRYPTION_SCHEME_ID, BFV_PRESETS } from "../bfv";
import {
  deployBfvVerifierRoutes,
  deploySynchronizedMinimumRoute,
} from "./protocol/deployContracts";
import { encodeBfvParams } from "./protocol/values";
import {
  INSECURE_MINIMUM_BFV_CONFIG,
  SECURE_MINIMUM_BFV_CONFIG,
  getRepoRoot,
  readDeploymentArgs,
  send,
} from "./utils";

// Add the two proof protocols to the normal local deployment. No request or committee is seeded.
async function main() {
  const { ethers } = await hre.network.connect();
  if (
    hre.globalOptions.network !== "localhost" ||
    (await ethers.provider.getNetwork()).chainId !== 31337n
  ) {
    throw new Error("The staged Minimum deployment requires local chain 31337");
  }
  const deployment = readDeploymentArgs("Interfold", "localhost");
  if (!deployment) throw new Error("Deploy the local Interfold system first");
  const controller = await ethers.getContractAt(
    "Interfold",
    deployment.address,
  );
  const registry = await controller.ciphernodeRegistry();
  const ss = await deployBfvVerifierRoutes(
    ethers,
    registry,
    INSECURE_MINIMUM_BFV_CONFIG,
    [INSECURE_MINIMUM_BFV_CONFIG, SECURE_MINIMUM_BFV_CONFIG],
  );
  const sync = await deploySynchronizedMinimumRoute(
    ethers,
    deployment.address,
    registry,
    join(getRepoRoot(), "dist/circuits"),
  );
  const preset = BFV_PRESETS["secure-8192"];
  if ((await controller.paramSetRegistry(preset.paramSet)) === "0x") {
    await send(
      controller.setParamSet(
        preset.paramSet,
        encodeBfvParams(preset.threshold),
      ),
      "setParamSet",
    );
  }
  for (const [id, route] of [
    [BFV_ENCRYPTION_SCHEME_ID, ss],
    [sync.configId, sync],
  ] as const) {
    await send(controller.setPkVerifier(id, route.pkVerifier), "setPkVerifier");
    await send(
      controller.setDecryptionVerifier(id, route.decryptionVerifier),
      "setDecryptionVerifier",
    );
    if (
      (await controller.pkVerifiers(id)) !== route.pkVerifier ||
      (await controller.decryptionVerifiers(id)) !== route.decryptionVerifier
    ) {
      throw new Error(`Controller did not install the verifier pair for ${id}`);
    }
  }
  console.log(
    JSON.stringify(
      { controller: deployment.address, registry, ss, sync },
      null,
      2,
    ),
  );
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
