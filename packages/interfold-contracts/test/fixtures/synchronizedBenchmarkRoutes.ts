// SPDX-License-Identifier: LGPL-3.0-only
import { getProxyAdmin } from "../../scripts/proxy";
import { ethers } from "./connection";
import type { InterfoldSystem } from "./system";

/** Install the private request guard with the same two addresses written to the CLI deployment. */
export async function installBenchmarkRoutes(
  system: InterfoldSystem,
  configId: string,
  pk: string,
  decryption: string,
) {
  const { interfold, owner } = system;
  await (await interfold.setPkVerifier(configId, pk)).wait();
  await (await interfold.setDecryptionVerifier(configId, decryption)).wait();
  const controller = await interfold.getAddress();
  const guard = await ethers.deployContract(
    "SynchronizedBenchmarkLifecycle",
    [pk, decryption],
    {
      libraries: { InterfoldLifecycle: system.interfoldLifecycle },
    },
  );
  const implementation = await ethers.deployContract("Interfold", {
    libraries: {
      InterfoldLifecycle: await guard.getAddress(),
      InterfoldPricing: system.interfoldPricing,
    },
  });
  const admin = await ethers.getContractAt(
    "ProxyAdmin",
    await getProxyAdmin(ethers.provider, controller),
    owner,
  );
  await (
    await admin.upgradeAndCall(
      controller,
      await implementation.getAddress(),
      "0x",
    )
  ).wait();
}
