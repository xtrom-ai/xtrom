// Random-looking keys inside commands and code: each unbroken run of key characters is judged by itself, by how often it
// switches between lower case, upper case and digits. Mirrors xtrom/key_like.py;
// shared vectors in xtrom-engine/command_golden.json.

const RUN_RE = /[A-Za-z0-9+/_=.~-]{16,}/g;
const PIECE_RE = /[A-Za-z0-9+/]{16,}/g;
/** A value introduced as a credential, whatever it is made of. */
const LABELLED_RE = /(?:bearer|basic|authorization|api[_-]?key|access[_-]?key|auth[_-]?key|x-[a-z-]{0,20}key)["'\\:=, \t]{1,8}(?=[A-Za-z_.~+/=-]{0,64}[0-9])[A-Za-z0-9_.~+/=-]{16,}/i;
const HEX_RE = /^(?:[0-9a-f-]+|[0-9A-F-]+)$/;

const kind = (c: string) => (c >= "a" && c <= "z" ? 0 : c >= "A" && c <= "Z" ? 1 : c >= "0" && c <= "9" ? 2 : 3);

function random(piece: string): boolean {
  const kinds = [...piece].map(kind).filter((k) => k < 3), n = kinds.length;
  if (n < 16 || HEX_RE.test(piece)) return false; // commit ids and UUIDs are everywhere in a developer's commands
  const present = new Set(kinds);
  if (!present.has(2) && present.size < 2) return false;
  let switches = 0;
  for (let i = 1; i < n; i++) if (kinds[i] !== kinds[i - 1]) switches++;
  const counts = new Map<string, number>();
  for (const c of piece) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const k of counts.values()) bits -= (k / piece.length) * Math.log2(k / piece.length);
  const least = present.size === 3 ? 0.3 : !present.has(2) ? 0.42 : n >= 20 ? 0.25 : 0.36;
  return switches / (n - 1) >= least && bits > 3.4;
}

/** Whether any run of characters in the text looks like a randomly generated key. */
export function keyLike(text: string): boolean {
  if (LABELLED_RE.test(text)) return true;
  for (const run of text.match(RUN_RE) ?? []) {
    if ((run.match(PIECE_RE) ?? []).some(random) || random(run.replace(/[_.~=-]/g, ""))) return true;
  }
  return false;
}
