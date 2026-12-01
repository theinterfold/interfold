// SPDX-License-Identifier: LGPL-3.0-only
import { BFV_ENCRYPTION_SCHEME_ID } from "../../bfv";
import { getProxyAdmin } from "../../scripts/proxy";
import { ethers } from "./connection";
import type { InterfoldSystem } from "./system";

/** Install the private request guard with the same two addresses written to the CLI deployment. */
export async function installBenchmarkRoutes(
  system: InterfoldSystem,
  pk: string,
  decryption: string,
) {
  const { interfold, owner } = system;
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
  await (await interfold.setPkVerifier(BFV_ENCRYPTION_SCHEME_ID, pk)).wait();
  await (
    await interfold.setDecryptionVerifier(BFV_ENCRYPTION_SCHEME_ID, decryption)
  ).wait();
}
