/** Where proof files live inside the repo under test. Stable paths: tools can find and update them. */
export const PROOF_DIR = ".pqshift";
export const PROOF_WORKFLOW_PATH = ".github/workflows/pqshift-proof.yml";
export const PROOF_SPEC_PATH = `${PROOF_DIR}/spec.json`;
export const PROOF_WORKFLOW_NAME = "pqshift proof";
/** Where the workflow (and the sandbox) puts the built pqprobe binary. Never committed. */
export const PROBE_BIN_DIR = `${PROOF_DIR}/bin`;
/**
 * Branches pqshift pushes to run the proof workflow on a candidate patch before any PR exists
 * (pre-PR verification in the repo's own CI). The workflow triggers on pushes to them.
 */
export const CANDIDATE_BRANCH_PREFIX = "pqshift-candidate/";
