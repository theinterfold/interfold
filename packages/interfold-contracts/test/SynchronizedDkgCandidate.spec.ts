// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { COMMITTEES } from "../bfv";
import { ethers } from "./fixtures/connection";
import { synchronizedDkgCandidate } from "./fixtures/synchronizedCandidate";
import {
  synchronizedDkgAttestationDomain,
  synchronizedDkgAttestationTypes,
} from "./fixtures/synchronizedDkgAttestation";
import {
  compileSynchronized,
  deployCompiled,
} from "./fixtures/synchronizedSolidity";

const fixture = process.env.E3_SYNC_CANDIDATE_DKG_FIXTURE;

(fixture ? describe : describe.skip)("Signed DKG candidate", function () {
  it("verifies the publication and every selected owner's consent to its exact fields", async () => {
    const profile = process.env.E3_SYNC_CANDIDATE_PROFILE;
    const size = process.env.E3_SYNC_CANDIDATE_COMMITTEE;
    if (profile !== "sync-insecure-64" && profile !== "sync-secure-8192")
      throw new Error("Select the expected DKG candidate profile");
    if (size !== "minimum" && size !== "micro" && size !== "small")
      throw new Error("Select the expected DKG candidate committee");
    const { n, h } = COMMITTEES[size];
    const pins = synchronizedDkgCandidate(profile, size);
    const publication = JSON.parse(
      readFileSync(join(fixture!, "publication.json"), "utf8"),
    );
    const { committee, dealers, consents, proof } = publication;
    const fields: string[] = publication.public_inputs;
    expect(publication.crypto_config_id).to.equal(pins.cryptoConfigId);
    expect(committee).to.have.length(n);
    const addresses: bigint[] = committee.map(BigInt);
    expect(
      addresses.every((v, i) => v > (i ? addresses[i - 1]! : 0n)),
    ).to.equal(true);
    expect(consents).to.have.length(h);
    expect(fields).to.have.length(6 + 4 * h);
    expect(fields.slice(0, 2)).to.deep.equal([
      pins.setupTreeHash,
      pins.c5KeyHash,
    ]);
    expect(fields.slice(4, 4 + h).map(BigInt)).to.deep.equal(
      dealers.map(BigInt),
    );

    const { e3_id: request, context } = consents[0].payload;
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const binding = ethers.keccak256(
      coder.encode(
        ["bytes32", "uint256", "address", "uint256", "bytes32", "bytes32"],
        [
          ethers.id("interfold:sync-dkg-setup:v1"),
          request.chain_id,
          publication.interfold,
          request.id,
          ethers.keccak256(ethers.concat(committee)),
          pins.cryptoConfigId,
        ],
      ),
    );
    expect((BigInt(fields[2]!) << 128n) + BigInt(fields[3]!)).to.equal(
      BigInt(binding),
    );
    const rosterHash = ethers.keccak256(coder.encode(["uint256[]"], [dealers]));
    const domain = synchronizedDkgAttestationDomain(
      BigInt(request.chain_id),
      context.verifying_contract,
    );
    const hex = (bytes: number[]) => ethers.hexlify(Uint8Array.from(bytes));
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
        cryptoConfigId: pins.cryptoConfigId,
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

    const source = "DkgHonk.sol";
    const solidity = readFileSync(join(fixture!, source), "utf8");
    const outer = pins.circuits.find((c) => c.role === "dkg_aggregator");
    expect(createHash("sha256").update(solidity).digest("hex")).to.equal(
      outer?.soliditySha256,
    );
    const verifier = await deployCompiled(
      compileSynchronized({ [source]: { content: solidity } }),
      (await ethers.getSigners())[0]!,
    )(source, "DkgAggregatorVerifier");
    const verify = verifier.getFunction("verify");
    expect(await verify.staticCall(proof, fields)).to.equal(true);
    const changed = [...fields];
    changed[4 + h] = ethers.toBeHex(BigInt(fields[4 + h]!) ^ 1n, 32);
    await expect(verify.staticCall(proof, changed)).to.be.revert(ethers);
  });
});
