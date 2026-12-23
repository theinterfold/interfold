// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
import { expect } from "chai";
import type { Log, LogDescription } from "ethers";
import fs from "node:fs";

import { ethers, networkHelpers } from "../fixtures";

type Pair = [string, string];

interface Step {
  op: "queue" | "claim" | "slash";
  now: number;
  delay?: string;
  all?: boolean;
  amount: Pair;
  revert?: "Panic" | "TimestampOverflow" | "TooManyTranches";
  paid?: Pair;
  head?: Pair;
  pending?: Pair;
  preview?: Pair;
  live?: number;
  length?: number;
  items?: [string, string, string][];
}

// Written by the Lean model in `formal/`; see its README before regenerating.
const sequences: Step[][] = JSON.parse(
  fs.readFileSync(
    new URL("../fixtures/exit_queue_model.json", import.meta.url),
    "utf8",
  ),
);

describe("ExitQueueLib against the Lean model", function () {
  this.timeout(120_000);

  it("matches the model after every call", async function () {
    const harness = await ethers.deployContract("ExitQueueHarness");

    for (const [index, steps] of sequences.entries()) {
      const operator = ethers.toBeHex(index + 1, 20);
      for (const [i, step] of steps.entries()) {
        const at = `sequence ${index}, call ${i}`;
        const [ticket, bond] = step.amount;
        await networkHelpers.time.setNextBlockTimestamp(step.now);
        const send = () =>
          step.op === "queue"
            ? harness.queue(operator, step.delay!, ticket, bond)
            : step.op === "claim"
              ? harness.claim(operator, ticket, bond)
              : harness.slashWith(operator, ticket, bond, step.all!);

        if (step.revert === "Panic") {
          await expect(send(), at).to.be.revertedWithPanic(0x11);
          continue;
        }
        if (step.revert) {
          await expect(send(), at).to.be.revertedWithCustomError(
            harness,
            step.revert,
          );
          continue;
        }

        const receipt = await (await send()).wait();
        if (step.op !== "queue") {
          const event = receipt!.logs
            .map((log: Log) => harness.interface.parseLog(log))
            .find((log: LogDescription | null) => log !== null);
          const paid = event
            ? [event.args.ticketAmount, event.args.ciphernodeBondAmount]
            : [0n, 0n];
          expect(paid.map(String), `${at}: paid`).to.deep.equal(step.paid);
        }

        const block = receipt!.blockNumber;
        const [items, heads, pending, live] = await harness.snapshot(operator);
        const [timestamp, ...preview] = await harness.preview(operator, {
          blockTag: block,
        });
        expect(timestamp, `${at}: timestamp`).to.equal(step.now);
        expect(preview.map(String), `${at}: preview`).to.deep.equal(
          step.preview,
        );
        expect(heads.map(String), `${at}: heads`).to.deep.equal(step.head);
        expect(pending.map(String), `${at}: pending`).to.deep.equal(
          step.pending,
        );
        expect(live, `${at}: live`).to.equal(step.live);
        expect(items.length, `${at}: length`).to.equal(step.length);
        if (step.items) {
          expect(
            items.map((item: bigint[]) => item.map(String)),
            `${at}: items`,
          ).to.deep.equal(step.items);
        }
      }
    }
  });
});
