import { createRequire } from "node:module";
import { Language as TsLanguage, Parser, type Node, type Tree } from "web-tree-sitter";

/**
 * Tree-sitter grammars (WASM, no native build). Load once with `initParsers()` (scanRepo does this
 * through Detector.init); after that `parse()` is synchronous so detectors stay pure and sync.
 */
export type Grammar = "go" | "python" | "java" | "kotlin" | "javascript" | "typescript" | "tsx";

const require = createRequire(import.meta.url);
const loaded = new Map<Grammar, TsLanguage>();
let initDone: Promise<void> | null = null;

export async function initParsers(grammars: Grammar[]): Promise<void> {
  initDone ??= Parser.init();
  await initDone;
  for (const g of grammars) {
    if (loaded.has(g)) continue;
    const wasm = require.resolve(`tree-sitter-wasms/out/tree-sitter-${g}.wasm`);
    loaded.set(g, await TsLanguage.load(wasm));
  }
}

const parsers = new Map<Grammar, Parser>();

/** Parse `content` and run `fn` on the root. The tree is freed afterwards (WASM memory). */
export function withTree<T>(grammar: Grammar, content: string, fn: (root: Node) => T): T {
  const lang = loaded.get(grammar);
  if (!lang) throw new Error(`grammar ${grammar} not loaded; call initParsers(["${grammar}"]) first`);
  let p = parsers.get(grammar);
  if (!p) { p = new Parser(); p.setLanguage(lang); parsers.set(grammar, p); }
  const tree: Tree | null = p.parse(content);
  if (!tree) return fn(null as never);
  try { return fn(tree.rootNode); } finally { tree.delete(); }
}

/** Depth-first walk over named nodes. Return false from `visit` to skip a subtree. */
export function walk(node: Node, visit: (n: Node) => boolean | void): void {
  const stack: Node[] = [node];
  while (stack.length) {
    const n = stack.pop()!;
    if (visit(n) === false) continue;
    const kids = n.namedChildren;
    for (let i = kids.length - 1; i >= 0; i--) { const k = kids[i]; if (k) stack.push(k); }
  }
}

/** All named descendants (including `node`) whose type is in `types`. */
export function findAll(node: Node, types: string | string[]): Node[] {
  const set = new Set(Array.isArray(types) ? types : [types]);
  const out: Node[] = [];
  walk(node, (n) => { if (set.has(n.type)) out.push(n); });
  return out;
}

export function line(n: Node): number { return n.startPosition.row + 1; }
export function endLine(n: Node): number { return n.endPosition.row + 1; }

export type { Node };
