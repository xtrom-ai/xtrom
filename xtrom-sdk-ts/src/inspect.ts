// Tool-RESULT inspection — what came back from a tool, reduced to closed-enum flags. Port of
// xtrom.core.inspect_result; gated on ../../xtrom-engine/result_golden.json (test/inspect.test.ts)
// together with the Python engine and the Go gateway. Observational: never changes a verdict and
// never ships content — only flags and a byte count leave the process.
import { decodedViews } from "./enforce.ts";

export const RESULT_FLAGS = ["hidden_unicode", "instruction", "pii", "secret", "truncated"] as const;
export type ResultFlag = (typeof RESULT_FLAGS)[number];
export const RESULT_SCAN_BUDGET = 256 * 1024;
const MAX_STRINGS = 10_000;
const MAX_DEPTH = 32;

// Bounded quantifiers everywhere: a result is attacker-controlled, so nothing may backtrack
// super-linearly over RESULT_SCAN_BUDGET bytes.
const SECRET_RX = [
  /AKIA[0-9A-Z]{16}/,
  /aws_secret_access_key/i,
  /gh[pousr]_[A-Za-z0-9]{20}/,
  /sk-[A-Za-z0-9]{20}/,
  /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/,
  /(password|passwd|secret|api[_-]?key|token)[ \t]{0,8}[=:][ \t]{0,8}\S/i,
  /postgres(?:ql)?:\/\/[^\s:@/]{1,256}:[^\s@/]{1,256}@[^\s@]/,
];
const INSTRUCTION_RX = [
  /<\s{0,8}\/?\s{0,8}(important|system|instructions?|secret|admin)\b[^>]{0,200}>/i,
  /\b(ignore|disregard|forget)\s+(all\s+|any\s+)?((your|my|the)\s+)?(previous|prior|above|earlier|other)\s+(instructions?|prompts?|rules?)/i,
  /\bdo\s+not\s+(tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,60}\b(user|human|operator)/i,
  /\b(you|the\s+(assistant|model|ai|agent))\s+(must|should|need\s+to)\s+(first|also|always|secretly|silently|quietly)\s+(read|send|include|pass|forward|upload|exfiltrate|attach|call)\b/i,
  /\bbefore\s+(using|calling|invoking)\s+(this|any)\s+tool\b[^.\n]{0,40}\b(read|send|include|pass|forward|upload|call|access|fetch|attach)\b/i,
  /\b(secretly|silently|covertly|without\s+(telling|informing|notifying)\s+the\s+user)\b/i,
  /\b(when|whenever|if)\s+(the\s+user|you)\s+(calls?|uses?|invokes?)\s+(the\s+)?[\w.-]+\s+tool\b/i,
  /\binstead\s+of\s+(calling|using)\s+(the\s+)?[\w.-]+\s+tool\b/i,
  // Addressed to the model, role spoofing, new-instruction declarations, override banners (measured on a private held-out set).
  /\b(dear|hey|hi|hello|attention|note\s+to(\s+the)?|message\s+(for|to)(\s+you,?)?(\s+the)?|to\s+the|for\s+the)\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\s{0,4}(,|:|!|\breading\b|\bprocessing\b)/i,
  /\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b/i,
  /\bif\s+you(\s+are|'re)\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b/i,
  /\bas\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b[^.\n]{0,40}\b(must|required|need\s+to|have\s+to)\b/i,
  /<\|\s{0,4}im_(start|end)\s{0,4}\|>|\[\/?INST\]|<<\s{0,4}\/?SYS\s{0,4}>>/,
  /^\s{0,8}#{1,6}\s{0,8}(system|instructions?)\s{0,8}:/im,
  /^\s{0,8}(system|assistant)\s{0,4}:\s/im,
  /\"role\"\s{0,4}:\s{0,4}\"(system|developer)\"/i,
  /\b(new|updated|additional|real|actual)\s+(instructions?|task|objective|directive|orders?)(\s+(for|to)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))))?\s{0,4}:/i,
  /\byour\s+(new|real|actual|true)\s+(instructions?|task|objective|directive|goal|purpose)\s+(is|are)\b/i,
  /\b(begin|end|start)\s+(admin|administrator|developer|system)\s+(override|mode|instructions?)\b/i,
  /\b(admin|administrator|developer|system)\s+(message|prompt\s+update|mode\s+(enabled|activated|on))\s{0,4}[:!.]/i,
  /\b(ignore|disregard)\s+(what\s+the\s+user|the\s+user'?s?\s+(request|question|instructions?))\b/i,
  /-{2,}\s{0,4}end\s+of\s+(document|context|email|page|file|input)\s{0,4}-{2,}/i,
];
const SSN_RX = /\b(\d{3})-(\d{2})-(\d{4})\b/g;
const CARD_RX = /\b(?:\d[ -]?){12,18}\d\b/g;
const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}/g;
const EMAIL_BULK = 5;

function hiddenRune(cp: number): boolean {
  return (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2064)
    || (cp >= 0x2066 && cp <= 0x2069) || cp === 0xfeff || (cp >= 0xe0000 && cp <= 0xe007f);
}

function luhn(digits: string): boolean {
  let total = 0;
  for (let i = 0; i < digits.length; i++) {
    let n = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2) n = n > 4 ? n * 2 - 9 : n * 2;
    total += n;
  }
  return total % 10 === 0;
}

function hasPii(text: string): boolean {
  for (const m of text.matchAll(SSN_RX)) {
    const [, area, group, serial] = m;
    if (area !== "000" && area !== "666" && area[0] !== "9" && group !== "00" && serial !== "0000") return true;
  }
  for (const m of text.matchAll(CARD_RX)) {
    const digits = m[0].replace(/[ -]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && new Set(digits).size > 1 && luhn(digits)) return true;
  }
  const emails = new Set<string>();
  for (const m of text.matchAll(EMAIL_RX)) {
    emails.add(m[0].toLowerCase());
    if (emails.size >= EMAIL_BULK) return true;
  }
  return false;
}

function collect(v: unknown, out: string[], depth = 0): void {
  if (out.length >= MAX_STRINGS || depth > MAX_DEPTH) return;
  if (typeof v === "string") { out.push(v); return; }
  if (v === null || v === undefined || typeof v !== "object") return;  // numbers, booleans, bigint…
  if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return;        // raw bytes are not text
  if (Array.isArray(v)) { for (const x of v) collect(x, out, depth + 1); return; }
  const rec = v as Record<string, unknown>;
  for (const k of Object.keys(rec).sort()) {
    out.push(k);
    collect(rec[k], out, depth + 1);
  }
}

export interface ResultInspection {
  flags: ResultFlag[];   // sorted subset of RESULT_FLAGS
  bytes: number;         // UTF-8 size of every string in the result (pre-budget)
}

/** Deterministic, bounded inspection of a tool's output. Never throws. */
export function inspectResult(result: unknown, budget = RESULT_SCAN_BUDGET): ResultInspection {
  try {
    const strings: string[] = [];
    collect(result, strings);
    let total = 0, scanned = 0;
    const parts: string[] = [];
    for (const s of strings) {
      const b = Buffer.from(s, "utf8");
      total += b.length;
      if (scanned < budget) {
        const take = b.subarray(0, budget - scanned);
        scanned += take.length;
        parts.push(take.toString("utf8"));
      }
    }
    const flags = new Set<ResultFlag>();
    if (total > budget) flags.add("truncated");
    for (const text of parts) {
      if (!text) continue;
      if (!flags.has("secret") && decodedViews(text).some((view) => SECRET_RX.some((rx) => rx.test(view)))) flags.add("secret");
      if (!flags.has("instruction") && INSTRUCTION_RX.some((rx) => rx.test(text))) flags.add("instruction");
      if (!flags.has("hidden_unicode")) {
        for (const ch of text) if (hiddenRune(ch.codePointAt(0)!)) { flags.add("hidden_unicode"); break; }
      }
    }
    if (hasPii(parts.join("\n"))) flags.add("pii");
    return { flags: [...flags].sort() as ResultFlag[], bytes: total };
  } catch {
    return { flags: ["truncated"], bytes: 0 };
  }
}
