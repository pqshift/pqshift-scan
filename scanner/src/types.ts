import type { EcosystemFact, Finding, Language } from "../../core/src/index.ts";
import type { RuleMeta } from "./engine/rule.ts";

export interface SourceFile {
  path: string;      // repo-relative, forward slashes
  content: string;
  language: Language;
}

export interface DetectContext {
  /** True for test/example/vendor paths; detectors should downgrade severity to "low". */
  isNonProduction: boolean;
}

/**
 * A detector owns one language (or "config"). `detect` must be pure and synchronous so it can run in
 * tests, the CLI and the worker. Async setup (loading tree-sitter grammars) goes in `init`, which
 * scanRepo awaits once before calling `detect`.
 * Return findings built with makeFinding()/FindingSink; keep snippets short.
 */
export interface Detector {
  id: string;
  language: Language;
  /** Globs (fast-glob syntax) of files this detector wants to see. */
  include: string[];
  /** Every rule this detector can emit (used for SARIF rule metadata and the recipe-id check). */
  rules: RuleMeta[];
  init?(): Promise<void>;
  detect(file: SourceFile, ctx: DetectContext): Finding[];
}

/** Reads toolchain facts (go.mod, package.json, pom.xml, requirements.txt, Dockerfile, ...). Also pure. */
export interface EcosystemReader {
  language: Language;
  include: string[];
  read(file: SourceFile): EcosystemFact[];
}

export type { RuleMeta };
