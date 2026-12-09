/**
 * A tiny YAML subset parser with line numbers, enough for GitHub Actions workflows:
 * block maps, block sequences (incl. "- key: v" items), flow sequences ([a, b], may span lines),
 * simple flow maps ({ image: x }), quoted/plain scalars, block scalars (| / >), comments.
 * Anchors/aliases/tags are kept as plain text. Never throws on odd input; unknown shapes become scalars.
 */
export type YNode = YScalar | YSeq | YMap;
export interface YScalar { kind: "scalar"; value: string; line: number; endLine: number }
export interface YSeq { kind: "seq"; items: YNode[]; line: number; endLine: number }
export interface YMap { kind: "map"; entries: YEntry[]; line: number; endLine: number }
export interface YEntry { key: string; line: number; value: YNode | null }

interface L { indent: number; text: string; raw: string; line: number }

/** Strip a trailing comment ('#' at start or after whitespace, outside quotes that open a token). */
function stripComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) { if (c === q) q = null; continue; }
    if ((c === '"' || c === "'") && (i === 0 || /[\s:\-[{,]/.test(s[i - 1]!))) { q = c; continue; }
    if (c === "#" && (i === 0 || /\s/.test(s[i - 1]!))) return s.slice(0, i);
  }
  return s;
}

export function unquote(s: string): string {
  const t = s.trim();
  if (t.length >= 2 && ((t[0] === '"' && t.endsWith('"')) || (t[0] === "'" && t.endsWith("'")))) return t.slice(1, -1);
  return t;
}

const KEY = /^("[^"]*"|'[^']*'|[^\s"'{[\-?][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*))?$/;

export function parseYaml(content: string): YNode | null {
  const rawLines = content.split("\n");
  const ls: L[] = [];
  rawLines.forEach((raw, i) => {
    const text = stripComment(raw).trimEnd();
    if (!text.trim() || /^(---|\.\.\.)\s*$/.test(text.trim())) return;
    ls.push({ indent: text.length - text.trimStart().length, text: text.trim(), raw, line: i + 1 });
  });
  let i = 0;

  const isSeqItem = (l: L) => l.text === "-" || l.text.startsWith("- ");

  function parseNode(indent: number): YNode | null {
    if (i >= ls.length || ls[i]!.indent < indent) return null;
    return isSeqItem(ls[i]!) ? parseSeq(ls[i]!.indent) : parseMap(ls[i]!.indent);
  }

  function parseValue(rest: string, line: number, ownIndent: number): YNode | null {
    const r = rest.trim();
    if (r === "") {
      // Value on following lines: more-indented node, or a sequence at the same indent as the key.
      if (i < ls.length && (ls[i]!.indent > ownIndent || (ls[i]!.indent === ownIndent && isSeqItem(ls[i]!)))) return parseNode(ls[i]!.indent);
      return null;
    }
    if (/^[|>][-+0-9]*$/.test(r)) {
      // Block scalar: take raw following lines that are more indented than the key (blank lines included).
      const parts: string[] = [];
      let first = 0, last = line;
      while (i < ls.length && ls[i]!.indent > ownIndent) {
        parts.push(ls[i]!.raw.trim());
        if (!first) first = ls[i]!.line;
        last = ls[i]!.line;
        i++;
      }
      return { kind: "scalar", value: parts.join("\n"), line: first || line, endLine: last };
    }
    if (r.startsWith("[")) {
      let text = r, end = line;
      while (depth(text) > 0 && i < ls.length) { text += " " + ls[i]!.text; end = ls[i]!.line; i++; }
      return { kind: "seq", items: splitFlow(text.slice(1, text.lastIndexOf("]"))).map((v) => ({ kind: "scalar", value: unquote(v), line, endLine: end })), line, endLine: end };
    }
    if (r.startsWith("{")) {
      let text = r, end = line;
      while (depth(text) > 0 && i < ls.length) { text += " " + ls[i]!.text; end = ls[i]!.line; i++; }
      const entries: YEntry[] = [];
      for (const part of splitFlow(text.slice(1, text.lastIndexOf("}")))) {
        const m = part.match(/^([^:]+?)\s*:\s*(.*)$/);
        if (m) entries.push({ key: unquote(m[1]!), line, value: { kind: "scalar", value: unquote(m[2]!), line, endLine: end } });
      }
      return { kind: "map", entries, line, endLine: end };
    }
    return { kind: "scalar", value: unquote(r), line, endLine: line };
  }

  function parseMap(indent: number): YMap {
    const start = ls[i]!.line;
    const entries: YEntry[] = [];
    let end = start;
    while (i < ls.length && ls[i]!.indent === indent && !isSeqItem(ls[i]!)) {
      const l = ls[i]!;
      const m = l.text.match(KEY);
      i++;
      if (!m) { end = l.line; continue; }
      const value = parseValue(m[2] ?? "", l.line, indent);
      entries.push({ key: unquote(m[1]!), line: l.line, value });
      end = value ? Math.max(value.endLine, l.line) : l.line;
    }
    // Skip stray more-indented lines we couldn't attach.
    while (i < ls.length && ls[i]!.indent > indent) i++;
    return { kind: "map", entries, line: start, endLine: end };
  }

  function parseSeq(indent: number): YSeq {
    const start = ls[i]!.line;
    const items: YNode[] = [];
    let end = start;
    while (i < ls.length && ls[i]!.indent === indent && isSeqItem(ls[i]!)) {
      const l = ls[i]!;
      const content = l.text === "-" ? "" : l.text.slice(2);
      if (!content.trim()) {
        i++;
        const child = parseNode(indent + 1);
        if (child) { items.push(child); end = child.endLine; }
        continue;
      }
      const lead = l.text.length - l.text.slice(1).trimStart().length; // column of content within text
      const childIndent = indent + lead;
      if (KEY.test(content.trim()) || content.trim().startsWith("- ")) {
        // Re-read this line as the first line of a nested block at the content's column.
        ls[i] = { ...l, indent: childIndent, text: content.trim() };
        const child = parseNode(childIndent)!;
        items.push(child);
        end = child.endLine;
      } else {
        i++;
        const v = parseValue(content, l.line, indent);
        if (v) { items.push(v); end = v.endLine; }
      }
    }
    return { kind: "seq", items, line: start, endLine: end };
  }

  try {
    return ls.length ? parseNode(ls[0]!.indent) : null;
  } catch {
    return null;
  }
}

function depth(s: string): number {
  let d = 0, q: string | null = null;
  for (const c of s) {
    if (q) { if (c === q) q = null; continue; }
    if (c === '"' || c === "'") q = c;
    else if (c === "[" || c === "{") d++;
    else if (c === "]" || c === "}") d--;
  }
  return d;
}

function splitFlow(s: string): string[] {
  const out: string[] = [];
  let d = 0, q: string | null = null, cur = "";
  for (const c of s) {
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === "[" || c === "{") d++;
    if (c === "]" || c === "}") d--;
    if (c === "," && d === 0) { if (cur.trim()) out.push(cur.trim()); cur = ""; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

export function get(node: YNode | null | undefined, key: string): YNode | null {
  if (!node || node.kind !== "map") return null;
  return node.entries.find((e) => e.key === key)?.value ?? null;
}

export function getEntry(node: YNode | null | undefined, key: string): YEntry | undefined {
  if (!node || node.kind !== "map") return undefined;
  return node.entries.find((e) => e.key === key);
}
