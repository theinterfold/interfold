// SPDX-License-Identifier: LGPL-3.0-only
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  compileSynchronized,
  saveVerifier,
} from "../test/fixtures/synchronizedSolidity";

// The request needs a real verifier before the first roster, before a proof exists.
const directory = process.argv[2]!;
const name = "SynchronizedHonk.sol";
const content = readFileSync(join(directory, name), "utf8");
saveVerifier(
  join(directory, "SynchronizedHonk.json"),
  compileSynchronized({ [name]: { content } })[name],
);
