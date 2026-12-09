import { findingId, type Finding, type Fixability, type Language, type Primitive, type Severity, type Usage } from "../../../core/src/index.ts";
import type { DetectContext, SourceFile } from "../types.ts";

/** Static description of a rule. Every finding a detector emits must reference one of its rules. */
export interface RuleMeta {
  id: string;
  primitive: Primitive;
  usage: Usage;
  severity: Severity;
  fixability: Fixability;
  message: string;
  /** Required when fixability is "recipe": an id from RECIPE_IDS. */
  recipeHint?: string;
}

export interface Hit {
  startLine: number;
  endLine?: number;
  /** Source text to show; trimmed and capped at 20 lines. Also feeds the stable finding id. */
  snippet: string;
  /** Override the rule's usage/message for this hit (e.g. tls-server vs tls-client). */
  usage?: Usage;
  message?: string;
  metadata?: Record<string, unknown>;
}

const MAX_SNIPPET_LINES = 20;

export function makeFinding(rule: RuleMeta, language: Language, file: SourceFile, ctx: DetectContext, hit: Hit): Finding {
  const snippet = hit.snippet.split("\n").slice(0, MAX_SNIPPET_LINES).join("\n").trim();
  return {
    id: findingId(rule.id, file.path, snippet),
    ruleId: rule.id,
    language,
    primitive: rule.primitive,
    usage: hit.usage ?? rule.usage,
    severity: ctx.isNonProduction ? "low" : rule.severity,
    fixability: rule.fixability,
    location: { path: file.path, startLine: hit.startLine, endLine: Math.max(hit.endLine ?? hit.startLine, hit.startLine) },
    snippet,
    message: hit.message ?? rule.message,
    ...(rule.recipeHint ? { recipeHint: rule.recipeHint } : {}),
    metadata: hit.metadata ?? {},
  };
}

/** Helper for detectors: collect hits per rule id and turn them into findings. */
export class FindingSink {
  readonly findings: Finding[] = [];
  private readonly byId: Map<string, RuleMeta>;
  constructor(rules: RuleMeta[], private language: Language, private file: SourceFile, private ctx: DetectContext) {
    this.byId = new Map(rules.map((r) => [r.id, r]));
  }
  add(ruleId: string, hit: Hit): void {
    const rule = this.byId.get(ruleId);
    if (!rule) throw new Error(`unknown rule ${ruleId}`);
    this.findings.push(makeFinding(rule, this.language, this.file, this.ctx, hit));
  }
}

/** Lines of `content` between 1-based start and end, for snippets. */
export function sliceLines(content: string, start: number, end: number): string {
  return content.split("\n").slice(start - 1, end).join("\n");
}
