import { existsSync, readFileSync } from "node:fs";
import type { FileEdit } from "../../core/src/index.ts";
import { PROOF_DIR } from "./paths.ts";

/**
 * Probe sources committed into the the repo under test under .pqshift/probe/. They live as real files in
 * proof/probe/ so they can be built, vetted and tested directly.
 */
const PROBE_FILES = [
  "pqprobe/main.go",
  "pqprobe/go.mod",
  "harness/python_harness.py",
  "harness/node_harness.mjs",
  "harness/PqshiftHarness.java",
] as const;

export const PROBE_SRC_DIR = [new URL("../probe/", import.meta.url), new URL("../proof/probe/", import.meta.url)]
  .find((u) => existsSync(new URL("pqprobe/main.go", u))) ?? new URL("../probe/", import.meta.url);

let cache: FileEdit[] | undefined;

/** Every probe file as a FileEdit at its path inside the the repo under test. */
export function probeFiles(): FileEdit[] {
  cache ??= PROBE_FILES.map((f) => ({
    path: `${PROOF_DIR}/probe/${f}`,
    content: readFileSync(new URL(f, PROBE_SRC_DIR), "utf8"),
  }));
  return cache.map((f) => ({ ...f }));
}
