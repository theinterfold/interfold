// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { BFV_PROFILES, COMMITTEES } from "../bfv";
import { ethers } from "./fixtures/connection";
import {
  synchronizedDkgAttestationDomain,
  synchronizedDkgAttestationTypes,
} from "./fixtures/synchronizedDkgAttestation";
import {
  compileSynchronized,
  deployCompiled,
} from "./fixtures/synchronizedSolidity";

const fixture = process.env.E3_SYNC_CANDIDATE_DKG_EXPORT;
const rebuild = process.env.E3_X3_DKG_REBUILD;
const hex = (bytes: number[]) => ethers.hexlify(Uint8Array.from(bytes));

async function loadPublication() {
  if (!fixture || !rebuild)
    throw new Error(
      "Specify the proof export and an independent request-dkg build",
    );
  const profile = "sync-x3-secure-8192";
  const config = BFV_PROFILES[profile].configurations.find(
    (entry) => entry.committee === "small",
  )!;
  const manifest = JSON.parse(
    readFileSync(join(rebuild, "source-build.json"), "utf8"),
  );
  expect(manifest).to.deep.equal(
    JSON.parse(readFileSync(join(fixture, "source-build.json"), "utf8")),
  );
  expect(manifest).to.include({
    scope: "candidate-dkg-keys",
    profile,
    committee: "small",
    cryptoConfigId: config.cryptoConfigId,
  });
  const publication = JSON.parse(
    readFileSync(join(fixture, "publication.json"), "utf8"),
  );
  const outer = manifest.circuits.find(
    (entry: { role: string }) => entry.role === "dkg_aggregator",
  );
  const source = readFileSync(
    join(rebuild, config.artifactsDir, outer.path, "SynchronizedHonk.sol"),
    "utf8",
  );
  expect(createHash("sha256").update(source).digest("hex")).to.equal(
    outer.soliditySha256,
  );
  expect(source).to.equal(readFileSync(join(fixture, "DkgHonk.sol"), "utf8"));
  const verifier = await deployCompiled(
    compileSynchronized({ "DkgHonk.sol": { content: source } }),
    (await ethers.getSigners())[0]!,
  )("DkgHonk.sol", "DkgAggregatorVerifier");
  return { config, manifest, publication, verifier };
}

(fixture || rebuild ? describe : describe.skip)(
  "Secure Small x3 signed DKG",
  function () {
    this.timeout(180_000);
    let replay: Awaited<ReturnType<typeof loadPublication>>;

    before(async () => {
      replay = await loadPublication();
    });

    it("verifies the publication and its fourteen consents with the rebuilt verifier", async () => {
      const { config, manifest, publication, verifier } = replay;
      const { n, h } = COMMITTEES.small;
      const { committee, dealers, consents, proof } = publication;
      const fields: string[] = publication.public_inputs;
      expect(publication.scope).to.equal("off-chain-signed-dkg");
      expect(publication.crypto_config_id).to.equal(config.cryptoConfigId);
      expect(committee).to.have.length(n);
      const addresses: bigint[] = committee.map(BigInt);
      expect(
        addresses.every((address, i) => address > (i ? addresses[i - 1]! : 0n)),
      ).to.equal(true);
      expect(dealers).to.have.length(h);
      expect(
        dealers.every(
          (id: number, i: number) =>
            Number.isInteger(id) && id < n && id > (i ? dealers[i - 1] : -1),
        ),
      ).to.equal(true);
      expect(consents).to.have.length(h);
      expect(fields).to.have.length(6 + 4 * h);
      expect(fields.slice(0, 2)).to.deep.equal([
        manifest.setupTreeHash,
        manifest.c5KeyHash,
      ]);
      expect(fields.slice(4, 4 + h).map(BigInt)).to.deep.equal(
        dealers.map(BigInt),
      );

      const { e3_id: request, context } = consents[0].payload;
      const { chainId } = await ethers.provider.getNetwork();
      expect(BigInt(request.chain_id)).to.equal(chainId);
      // The fixture supplies these authorities; there is no mined request in this replay.
      expect(request.id).to.equal("2597");
      expect(publication.interfold).to.equal(`0x${"11".repeat(20)}`);
      expect(context.registry).to.equal(`0x${"22".repeat(20)}`);
      expect(context.verifying_contract).to.equal(`0x${"33".repeat(20)}`);
      const coder = ethers.AbiCoder.defaultAbiCoder();
      const binding = ethers.keccak256(
        coder.encode(
          ["bytes32", "uint256", "address", "uint256", "bytes32", "bytes32"],
          [
            ethers.id("interfold:sync-dkg-setup:v1"),
            chainId,
            publication.interfold,
            request.id,
            ethers.keccak256(ethers.concat(committee)),
            config.cryptoConfigId,
          ],
        ),
      );
      expect((BigInt(fields[2]!) << 128n) + BigInt(fields[3]!)).to.equal(
        BigInt(binding),
      );
      const rosterHash = ethers.keccak256(
        coder.encode(["uint256[]"], [dealers]),
      );
      const domain = synchronizedDkgAttestationDomain(
        chainId,
        context.verifying_contract,
      );
      for (let row = 0; row < h; ++row) {
        const { payload, signature } = consents[row];
        expect(payload.e3_id).to.deep.equal(request);
        expect(payload.context).to.deep.equal(context);
        const signed = {
          registry: payload.context.registry,
          e3Id: payload.e3_id.id,
          cryptoConfigId: hex(payload.context.crypto_config_id),
          setupBinding: hex(payload.setup_binding),
          rosterHash: hex(payload.roster_hash),
          dealerBatch: hex(payload.dealer_batch),
          pkCommitment: hex(payload.pk_commitment),
          partyId: payload.party_id,
          skAggCommit: hex(payload.sk_agg_commit),
          keyBundleCommit: hex(payload.key_bundle_commit),
        };
        expect(signed).to.deep.equal({
          registry: context.registry,
          e3Id: request.id,
          cryptoConfigId: config.cryptoConfigId,
          setupBinding: binding,
          rosterHash,
          dealerBatch: fields[4 + h],
          pkCommitment: fields.at(-1),
          partyId: dealers[row],
          skAggCommit: fields[5 + 2 * h + row],
          keyBundleCommit: fields[5 + 3 * h + row],
        });
        expect(
          ethers.verifyTypedData(
            domain,
            synchronizedDkgAttestationTypes,
            signed,
            signature,
          ),
        ).to.equal(ethers.getAddress(committee[dealers[row]]));
      }

      const verify = (inputs: string[]) =>
        verifier.getFunction("verify").staticCall(proof, inputs);
      expect(await verify(fields)).to.equal(true);
      const { dkg } = JSON.parse(
        readFileSync(
          new URL(
            "../../../circuits/experiments/sync-prf-x3/request-pins/micro.json",
            import.meta.url,
          ),
          "utf8",
        ),
      );
      await expect(verify(fields.with(0, dkg.tree))).to.be.revert(ethers);
      await expect(verify(fields.with(1, dkg.c5))).to.be.revert(ethers);
      await expect(
        verify(
          fields.with(4 + h, ethers.toBeHex(BigInt(fields[4 + h]!) ^ 1n, 32)),
        ),
      ).to.be.revert(ethers);
    });

    it("verifies the same signed publication through the request-pinned production wrapper", async () => {
      const { config, manifest, publication, verifier } = replay;
      const { n, h } = COMMITTEES.small;
      const wrapper = await ethers.deployContract(
        "SynchronizedDkgPublicationVerifier",
        [
          await verifier.getAddress(),
          publication.interfold,
          config.cryptoConfigId,
          manifest.setupTreeHash,
          manifest.c5KeyHash,
          n,
          h,
        ],
      );
      const {
        committee,
        dealers,
        consents,
        public_inputs: fields,
      } = publication;
      const authority = consents[0].payload;
      const requestId = BigInt(authority.e3_id.id);
      expect(await wrapper.setupBinding(requestId, committee)).to.equal(
        hex(authority.setup_binding),
      );
      const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes", "bytes32[]"],
        [publication.proof, fields],
      );
      const verify = (id: bigint) =>
        wrapper.verify(
          id,
          committee,
          dealers,
          hex(authority.pk_commitment),
          hex(authority.dealer_batch),
          encoded,
        );
      const [sk, bundles, thresholdKeys] = await verify(requestId);
      for (const [i, { payload }] of consents.entries()) {
        expect(sk[i]).to.equal(hex(payload.sk_agg_commit));
        expect(bundles[i]).to.equal(hex(payload.key_bundle_commit));
      }
      expect([...thresholdKeys]).to.deep.equal(fields.slice(5 + h, 5 + 2 * h));
      await expect(verify(requestId + 1n)).to.be.revertedWithCustomError(
        wrapper,
        "InvalidPublication",
      );
    });
  },
);
