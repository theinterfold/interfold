# ExitQueueLib Lean model

A Lean 4 model of [`ExitQueueLib`](../contracts/lib/ExitQueueLib.sol) for one
operator, with machine-checked proofs. It uses Lean's standard library only.

## What is proved

From an empty queue, after any sequence of queue, claim and slash calls:

| Theorem         | Statement                                                                                                                                |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `conservation`  | Every unit queued was claimed once, slashed once, or is still pending. Totals match the stored tranches.                                 |
| `takeBoth_spec` | Claims and slashes never revert, pay `min(requested, reachable)`, and leave locked amounts alone unless told otherwise                   |
| `slash_exact`   | A slash that includes locked assets takes `min(requested, pending)`                                                                      |
| `enqueue_spec`  | Queueing credits exactly the request, or reverts for timestamp overflow, a full queue, or `uint256` overflow                             |
| `preview_exact` | The preview equals what an unbounded claim pays                                                                                          |
| `scan_bounded`  | For each asset, a claim, slash or preview visits at most 64 tranches                                                                     |
| `prune_bounded` | One pruning pass removes at most 64 drained tranches, however many are stored. A claim or slash makes one pass per asset, so at most 128 |

"Never revert" excludes running out of gas, which the model does not cover. The
two bounds limit the loops that could cause it.

## What is not proved

The proofs are about the model. No proof links it to the Solidity or its
bytecode. [`ExitQueueModel.spec.ts`](../test/Registry/ExitQueueModel.spec.ts)
tests that link: it replays 635 generated calls against the compiled library and
compares the results. `BondingRegistry`, token transfers and reentrancy are out
of scope.

## Use

Install [elan](https://github.com/leanprover/elan), then from this directory:

```sh
lake build
```

After changing `ExitQueueLib.sol`, change `ExitQueue/Model.lean` to match,
repair the proofs, and regenerate the replay fixture:

```sh
lake exe exit-queue-vectors > ../test/fixtures/exit_queue_model.json
pnpm prettier --write ../test/fixtures/exit_queue_model.json
pnpm --dir .. test test/Registry/ExitQueueModel.spec.ts
```
