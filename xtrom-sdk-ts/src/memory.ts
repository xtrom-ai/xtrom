// Memory provenance (docs/design/MEMORY-PROVENANCE.md in the Xtrom repo, OWASP ASI06). Mirrors
// xtrom-engine/xtrom/memory.py and is held to xtrom-engine/memory_golden.json.
// Taint tracking lives inside one session; agent memory outlives it. What an agent stores is fingerprinted
// with whether it was clean or tainted, and what it later recalls is labelled by those fingerprints.
import { createHash } from "node:crypto";

export const DEFAULT_MEMORY_WRITE_ACTIONS = new Set([
  "memory_write", "remember", "save_memory", "store_memory", "add_memory", "memory_add", "update_memory",
  "vector_upsert", "upsert_memory", "create_entities", "add_observations", "create_relations",
]);
export const DEFAULT_MEMORY_READ_ACTIONS = new Set([
  "memory_read", "recall", "search_memory", "memory_search", "retrieve_memory", "get_memory", "load_memory",
  "query_memory", "vector_query", "search_nodes", "open_nodes", "read_graph",
]);

export type MemoryTrust = "trusted" | "untrusted";
const MIN_CHUNK = 16;          // a piece shorter than this joins its neighbours
const MAX_STRINGS = 512;
const LONG_TOKEN = 64;         // a no-space string this long is attributed (encoded payloads)
const SPLIT_RX = /[\r\n]+|(?<=[.!?])\s+/;
const WS_RX = /\s+/g;
const DEST_MARKS = ["://", "@", "/", "\\"];
const cp = (s: string) => [...s].length;   // code points, as Python's len()

const MAX_DEPTH = 16;

/** String leaves of a value (object keys included, sorted), and whether all of it was read. Numbers,
 *  booleans and null carry no words. Objects are read by their own fields (class instances too), maps by
 *  their entries, byte arrays as UTF-8. Anything else, or anything past the bounds, leaves `complete`
 *  false: content Xtrom could not read is never vouched for. */
class Reader {
  out: string[] = [];
  complete = true;

  leaf(s: string): void {
    if (this.out.length >= MAX_STRINGS) this.complete = false;
    else this.out.push(s);
  }

  walk(value: unknown, depth = 0): void {
    if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number" ||
      typeof value === "bigint") return;
    if (depth > MAX_DEPTH || this.out.length >= MAX_STRINGS) { this.complete = false; return; }
    if (typeof value === "string") this.leaf(value);
    else if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
      const bytes = value instanceof ArrayBuffer ? new Uint8Array(value)
        : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      this.leaf(new TextDecoder().decode(bytes));
    } else if (Array.isArray(value)) for (const v of value) this.walk(v, depth + 1);
    else if (value instanceof Set) for (const v of [...value].sort((x, y) => (String(x) < String(y) ? -1 : 1))) this.walk(v, depth + 1);
    else if (value instanceof Map) this.walk(Object.fromEntries([...value].map(([k, v]) => [String(k), v])), depth);
    else if (typeof value === "object") {
      const o = value as Record<string, unknown>;
      for (const k of Object.keys(o).sort()) { this.leaf(k); this.walk(o[k], depth + 1); }
    } else this.complete = false;   // a function or symbol: nothing readable
  }
}

function read(value: unknown): Reader {
  const r = new Reader();
  r.walk(value);
  return r;
}

function isText(leaf: string): boolean {
  const t = leaf.trim();
  if (!t) return false;
  return /\s/.test(t) || DEST_MARKS.some((m) => t.includes(m)) || cp(t) >= LONG_TOKEN;
}

/** Normalised pieces of what was stored or recalled; a short piece joins its neighbours (never dropped). */
export function memoryChunks(value: unknown): string[] {
  return chunks(read(value).out);
}

function chunks(leaves: string[]): string[] {
  const out: string[] = [];
  for (const leaf of leaves) {
    if (!isText(leaf)) continue;
    const pieces = leaf.split(SPLIT_RX).map((s) => s.replace(WS_RX, " ").trim().toLowerCase()).filter(Boolean);
    const mine: string[] = [];
    let buf = "";
    for (const p of pieces) {
      buf = buf ? buf + " " + p : p;
      if (cp(buf) >= MIN_CHUNK) { mine.push(buf); buf = ""; }
    }
    if (buf) { if (mine.length) mine[mine.length - 1] += " " + buf; else mine.push(buf); }
    out.push(...mine);
  }
  return out;
}

export function memoryFingerprints(value: unknown): string[] {
  return fingerprints(memoryChunks(value));
}

function fingerprints(cs: string[]): string[] {
  const seen = new Set<string>();
  for (const c of cs) seen.add(createHash("sha256").update(c, "utf8").digest("hex"));
  return [...seen];
}

/** untrusted if any part was written tainted; trusted if every part was written clean and all of it could
 *  be read; else `unknown`. Nothing to read at all → trusted. */
export function memoryReadTrust(value: unknown, clean: Set<string>, tainted: Set<string>,
  unknown: MemoryTrust = "untrusted"): MemoryTrust {
  const r = read(value);
  const fps = fingerprints(chunks(r.out));
  if (fps.some((f) => tainted.has(f))) return "untrusted";
  if (!r.complete) return unknown;
  if (fps.every((f) => clean.has(f))) return "trusted";
  return unknown;
}

/** Fingerprints of what an agent wrote to memory, clean or tainted. Bounded (oldest evicted → unknown);
 *  tainted wins over a later clean write of the same content. */
export class MemoryProvenance {
  maxFingerprints = 50_000;
  protected fp = new Map<string, "clean" | "tainted">();

  constructor(entries: Record<string, string> = {}) {
    for (const [k, v] of Object.entries(entries)) if ((v === "clean" || v === "tainted") && k.length === 64) this.fp.set(k, v);
    this.evict();
  }

  recordWrite(value: unknown, tainted: boolean): void {
    for (const f of memoryFingerprints(value)) {
      const prev = this.fp.get(f);
      this.fp.delete(f);
      this.fp.set(f, tainted || prev === "tainted" ? "tainted" : "clean");
    }
    this.evict();
  }

  trustOf(value: unknown, unknown: MemoryTrust = "untrusted"): MemoryTrust {
    const clean = new Set<string>(), tainted = new Set<string>();
    for (const [f, s] of this.fp) (s === "clean" ? clean : tainted).add(f);
    return memoryReadTrust(value, clean, tainted, unknown);
  }

  entries(): Record<string, string> { return Object.fromEntries(this.fp); }

  private evict(): void {
    while (this.fp.size > this.maxFingerprints) this.fp.delete(this.fp.keys().next().value as string);
  }
}

/** A private file per agent (~/.xtrom/memory/<agent>.json, 0600): fingerprints only, no content. */
export class FileMemoryProvenance extends MemoryProvenance {
  readonly path: string;
  private fs: typeof import("node:fs");

  constructor(path: string, fs: typeof import("node:fs")) {
    let entries: Record<string, string> = {};
    try { entries = JSON.parse(fs.readFileSync(path, "utf8")); } catch { /* new */ }
    super(entries && typeof entries === "object" ? entries : {});
    this.path = path;
    this.fs = fs;
  }

  override recordWrite(value: unknown, tainted: boolean): void {
    super.recordWrite(value, tainted);
    try {
      const dir = this.path.slice(0, this.path.lastIndexOf("/"));
      this.fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = this.path + ".tmp";
      this.fs.rmSync(tmp, { force: true });   // created fresh below, owner-only from the first byte
      this.fs.writeFileSync(tmp, JSON.stringify(this.entries()), { mode: 0o600, flag: "wx" });
      this.fs.renameSync(tmp, this.path);
    } catch { /* kept for this process; a later read fails safe to the policy default */ }
  }
}
