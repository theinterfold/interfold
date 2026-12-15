// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { network } from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  compileSynchronized,
  deployCompiled,
} from "./fixtures/synchronizedSolidity";

// Prepared only by the explicit Rust real-proof suite. Ordinary contract runs do not replace
// missing proofs with mocks or accept a stale committed fixture.
const fixturePath = process.env.E3_SYNC_PUBLICATION_FIXTURE;
const prepared = fixturePath ? describe : describe.skip;
const { ethers } = await network.connect();
const root = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);

prepared("SynchronizedDkgPublication real proof", function () {
  this.timeout(180_000);

  it("accepts the exact setup and rejects context, roster, anchors and proof substitutions", async () => {
    const fixture = JSON.parse(fs.readFileSync(fixturePath!, "utf8"));
    const source = fs.readFileSync(
      process.env.E3_SYNC_PUBLICATION_VERIFIER_SOURCE!,
      "utf8",
    );
    const names = [
      "contracts/verifiers/bfv/SynchronizedDkgPublicationVerifier.sol",
      "contracts/interfaces/ICircuitVerifier.sol",
      "contracts/lib/CommitteeHashLib.sol",
      "contracts/lib/BfvProtocol.sol",
      "contracts/verifiers/bfv/BfvPkVerifier.sol",
      "contracts/interfaces/IPkVerifier.sol",
    ];
    const sources = Object.fromEntries(
      names.map((name) => [
        name,
        {
          content: fs.readFileSync(
            path.join(root, "packages/interfold-contracts", name),
            "utf8",
          ),
        },
      ]),
    );
    sources["SynchronizedHonk.sol"] = { content: source };
    const contracts = compileSynchronized(sources);
    // Retain this exact temporary verifier for the Rust recovered-setup/registry campaign.
    const saveVerifier = (
      file: string,
      compiledSource: (typeof contracts)[string],
    ) =>
      fs.writeFileSync(
        path.join(path.dirname(fixturePath!), file),
        JSON.stringify(
          Object.fromEntries(
            Object.entries(compiledSource).map(([name, value]) => {
              const compiled = value as {
                abi: unknown;
                evm: {
                  bytecode: { object: string; linkReferences: unknown };
                  deployedBytecode: { object: string };
                };
              };
              return [
                name,
                {
                  contractName: name,
                  abi: compiled.abi,
                  bytecode: `0x${compiled.evm.bytecode.object}`,
                  deployedBytecode: `0x${compiled.evm.deployedBytecode.object}`,
                  linkReferences: compiled.evm.bytecode.linkReferences,
                },
              ];
            }),
          ),
        ),
      );
    saveVerifier("SynchronizedHonk.json", contracts["SynchronizedHonk.sol"]);
    if (fixture.decryption_vk) {
      const name = "DecryptionHonk.sol";
      const content = fs.readFileSync(
        path.join(path.dirname(fixturePath!), name),
        "utf8",
      );
      saveVerifier(
        "DecryptionHonk.json",
        compileSynchronized({ [name]: { content } })[name],
      );
    }
    const [signer] = await ethers.getSigners();
    const deploy = deployCompiled(contracts, signer);
    const honk = await deploy("SynchronizedHonk.sol", "DkgAggregatorVerifier");
    const wrapperFile = names[0];
    const configuration = [
      await honk.getAddress(),
      fixture.interfold,
      fixture.crypto_config_id,
      fixture.setup_tree,
      fixture.c5_key_hash,
      fixture.committee.length,
      fixture.dealers.length,
    ];
    const wrapper = await deploy(
      wrapperFile,
      "SynchronizedDkgPublicationVerifier",
      configuration,
    );
    const encode = (fields: string[], proof = fixture.proof) =>
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes", "bytes32[]"],
        [proof, fields],
      );
    const call = (
      proof = encode(fixture.public_inputs),
      e3 = fixture.e3_id,
      committee = fixture.committee,
      dealers = fixture.dealers,
      pk = fixture.pk_commitment,
      batch = fixture.dealer_batch,
    ) =>
      wrapper
        .getFunction("verify")
        .staticCall(e3, committee, dealers, pk, batch, proof);
    const accepted = await call();
    expect([...accepted[0]]).to.deep.equal(fixture.sk_commitments);
    expect([...accepted[1]]).to.deep.equal(fixture.key_bundles);
    expect([...accepted[2]]).to.deep.equal(
      fixture.public_inputs.slice(
        5 + fixture.dealers.length,
        5 + 2 * fixture.dealers.length,
      ),
    );
    const control = process.env.E3_SYNC_OTHER_PROFILE_EXPORT;
    if (control) {
      const other = JSON.parse(
        fs.readFileSync(path.join(control, "publication.json"), "utf8"),
      );
      expect(other.crypto_config_id).not.to.equal(fixture.crypto_config_id);
      // Keep all authenticated public inputs. Only the foreign proof reaches Honk.
      await expect(
        call(encode(fixture.public_inputs, other.proof)),
      ).to.be.revert(ethers);
    }
    const ss = await deploy(
      "contracts/verifiers/bfv/BfvPkVerifier.sol",
      "BfvPkVerifier",
      [
        await honk.getAddress(),
        fixture.setup_tree,
        fixture.c5_key_hash,
        fixture.dealers.length,
      ],
    );
    await expect(
      ss
        .getFunction("verify")
        .staticCall(
          fixture.e3_id,
          0,
          fixture.committee,
          fixture.pk_commitment,
          ethers.keccak256(ethers.concat(fixture.committee)),
          encode(fixture.public_inputs),
        ),
    ).to.be.revertedWithCustomError(ss, "InvalidPublicInputsLength");
    await expect(
      call(undefined, (BigInt(fixture.e3_id) + 1n).toString()),
    ).to.be.revert(ethers);
    await expect(
      call(undefined, (BigInt(fixture.e3_id) + (1n << 200n)).toString()),
    ).to.be.revert(ethers);
    await expect(call(encode(fixture.public_inputs.slice(0, -1)))).to.be.revert(
      ethers,
    );
    await expect(
      call(undefined, undefined, [...fixture.committee].reverse()),
    ).to.be.revert(ethers);
    const otherCommittee = [...fixture.committee];
    otherCommittee[0] = "0x0000000000000000000000000000000000000001";
    await expect(call(undefined, undefined, otherCommittee)).to.be.revert(
      ethers,
    );
    // Preserve H so a length mismatch cannot explain rejection on larger committees.
    const h = fixture.dealers.length;
    const prefix = fixture.dealers.slice(0, -1);
    const alternate = Array.from({ length: h }, (_, i) =>
      fixture.dealers[h - 1] === h - 1 ? i + 1 : i,
    );
    for (const dealers of [
      alternate,
      [...prefix, prefix[h - 2]],
      [...prefix, fixture.committee.length],
    ]) {
      await expect(call(undefined, undefined, undefined, dealers)).to.be.revert(
        ethers,
      );
    }
    await expect(
      call(undefined, undefined, undefined, undefined, ethers.ZeroHash),
    ).to.be.revert(ethers);
    await expect(
      call(
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        ethers.ZeroHash,
      ),
    ).to.be.revert(ethers);
    const alias = [...fixture.public_inputs];
    alias[2] = ethers.toBeHex(
      BigInt(alias[2]) +
        21888242871839275222246405745257275088548364400416034343698204186575808495617n,
      32,
    );
    await expect(call(encode(alias))).to.be.revert(ethers);
    for (const slot of [0, 1, 4 + h, 5 + 2 * h, 5 + 3 * h, 5 + 4 * h]) {
      const altered = [...fixture.public_inputs];
      altered[slot] = ethers.toBeHex(BigInt(altered[slot]) ^ 1n, 32);
      await expect(call(encode(altered))).to.be.revert(ethers);
    }
    const corrupted = ethers.getBytes(fixture.proof);
    corrupted[corrupted.length - 1] ^= 1;
    await expect(
      call(encode(fixture.public_inputs, ethers.hexlify(corrupted))),
    ).to.be.revert(ethers);
    const wrongConfig = [...configuration];
    wrongConfig[2] = ethers.toBeHex(123, 32);
    await expect(
      deploy(wrapperFile, "SynchronizedDkgPublicationVerifier", wrongConfig),
    ).to.be.revert(ethers);
    const other = [...configuration];
    other[1] = "0x1212121212121212121212121212121212121212";
    const changed = await deploy(
      wrapperFile,
      "SynchronizedDkgPublicationVerifier",
      other,
    );
    await expect(
      changed
        .getFunction("verify")
        .staticCall(
          fixture.e3_id,
          fixture.committee,
          fixture.dealers,
          fixture.pk_commitment,
          fixture.dealer_batch,
          encode(fixture.public_inputs),
        ),
    ).to.be.revert(ethers);
  });
});
