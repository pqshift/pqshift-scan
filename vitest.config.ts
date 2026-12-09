import { defineConfig } from "vitest/config";

// Corpus fixtures are scanner input, never test files (even if named *.test.js).
export default defineConfig({
  test: { include: ["scanner/test/*.test.ts", "proof/test/*.test.ts", "cli/*.test.ts"], testTimeout: 60_000 },
});
