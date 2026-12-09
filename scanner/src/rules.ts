import type { Language } from "../../core/src/index.ts";
import { FindingSink, type RuleMeta } from "./engine/rule.ts";
import type { DetectContext, Detector, SourceFile } from "./types.ts";

/**
 * Line-oriented regex rules. Use for one-liners in config files (properties, sshd_config, nginx,
 * Dockerfiles). Anything that is a call with arguments or an options object should use the AST.
 */
export interface PatternRule extends RuleMeta {
  pattern: RegExp;
  /** Optional veto: return true to drop a matching line (e.g. already contains a hybrid group). */
  unless?: (line: string, lines: string[], index: number) => boolean;
}

/** Strip a trailing comment for line-based matching. `markers` like ["#"] or ["//"]. */
export function stripLineComment(line: string, markers: string[]): string {
  let cut = line.length;
  for (const m of markers) { const i = line.indexOf(m); if (i >= 0 && i < cut) cut = i; }
  return line.slice(0, cut);
}

export function patternDetector(id: string, language: Language, include: string[], rules: PatternRule[], commentMarkers: string[] = []): Detector {
  return {
    id,
    language,
    include,
    rules,
    detect(file: SourceFile, ctx: DetectContext) {
      const sink = new FindingSink(rules, language, file, ctx);
      const lines = file.content.split("\n");
      lines.forEach((raw, i) => {
        const line = commentMarkers.length ? stripLineComment(raw, commentMarkers) : raw;
        if (!line.trim()) return;
        for (const r of rules) {
          if (!r.pattern.test(line)) continue;
          if (r.unless?.(line, lines, i)) continue;
          sink.add(r.id, { startLine: i + 1, snippet: raw.trim() });
        }
      });
      return sink.findings;
    },
  };
}
