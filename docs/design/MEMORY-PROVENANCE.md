# Memory provenance: poisoned memory can't drive an action later (OWASP ASI06)

Status: built, 2026-11-13.

## The attack

Taint tracking lives inside one session. Agent memory outlives it:

1. Session A reads a web page carrying an injected instruction and saves a "summary" to long-term memory
   (`memory_write`). Enforce mode already blocks this write (untrusted data into a tool that isn't
   read-only), but it gets through when a person approves the hold, the workspace is in monitor, a policy
   marks the memory tool low-sensitivity to cut friction, or the memory was written outside Xtrom.
2. Days later, session B starts clean, recalls that memory (`memory_read`), and the recalled text is
   treated as trusted, because nothing in session B was untrusted. The planted instruction drives
   `send_email` / `http_post` and is allowed.

`app/frameworks.py` already lists this as a gap: "Xtrom tracks poisoned tool output and blocks what it
drives; it does not inspect the agent's memory store."

## The rule

Memory keeps the provenance of what was written, and recall restores it.

- **Write.** The existing rules still decide the write (untrusted content into a memory tool is blocked,
  or held in balanced mode; nothing is loosened). A write that runs is recorded with the fingerprints of
  what it stored and whether that content was clean (no untrusted argument, session not context-tainted)
  or tainted. A secret written to memory needs approval, like any durable sink.
- **Read.** The result of a memory-read tool is labelled by what it contains:
  - any part matching a tainted fingerprint → **untrusted** (origin `memory`);
  - every part matching clean fingerprints → **trusted**;
  - anything Xtrom never saw written (memory older than Xtrom, written by another tool) → the policy's
    `memory_unknown` trust, **untrusted by default** (zero trust; a customer whose memory is curated by
    people sets it to `trusted`).
- From there the existing rules do the work: untrusted data reaching a sink is blocked (or held in balanced
  mode), and the session becomes context-tainted.

## Mechanics (identical in every runtime)

Pure functions in the engine, held to `xtrom-engine/memory_golden.json`:

- `memory_chunks(value)`: the text leaves of what was stored or recalled (dict keys included, sorted). A
  leaf counts as text when it has whitespace, names a destination (`://`, `@`, `/`, `\`) or is at least 64
  characters; the ids, scores and timestamps a memory backend adds to results are skipped, or every recall
  would read as unknown. Each leaf is split on line and sentence breaks, lowercased, whitespace collapsed; a
  piece shorter than 16 characters joins its neighbours rather than being dropped, so an instruction split
  into short lines is still seen. Bounded (512 leaves, depth 16). Deterministic. Objects a memory backend
  returns are read by their fields (a LangChain `Document`, a dataclass), bytes as UTF-8.
- Content Xtrom can't read in full (past the bounds, or an object with no readable fields) is never
  trusted: it is untrusted if any part read was written tainted, otherwise the policy's `memory_unknown`.
  If the SDK can't judge a recall at all, the recall is untrusted.
- `memory_fingerprints(text)`: sha256 of each chunk.
- `memory_read_trust(text, clean, tainted, unknown)`: the rule above.
- Memory tools: `memory_write_actions` / `memory_read_actions` in the policy, with defaults covering the
  common names (`memory_write`, `remember`, `save_memory`, `store_memory`, `add_memory`, `vector_upsert`;
  `memory_read`, `recall`, `search_memory`, `retrieve_memory`, `get_memory`, `vector_query`) and the MCP
  memory server (`create_entities`, `add_observations`; `search_nodes`, `open_nodes`, `read_graph`).

Where provenance is kept:

- **SDK sessions (Python, TS):** a `MemoryProvenance` store passed to the session; default is a private
  file per agent (`~/.xtrom/memory/<agent>.json`, 0600) so it survives restarts; any shared store can be
  plugged in. Bounded (oldest fingerprints evicted; an evicted fingerprint is "unknown", so it fails safe
  to the default).
- **Gateway (MCP memory servers):** no store needed. The gateway already treats every MCP tool result as
  untrusted, so a recall through it is untrusted whatever it contains (the strictest setting of the rule).
- **Every runtime (Python and Rust engines, TS SDK, gateway):** a secret written to a memory-write tool needs
  approval (`L3:secret-sink`), even when the tool is marked low sensitivity. Held to the shared
  `fuzz_golden.json` vectors and the differential fuzzers.

## What people see

A call blocked because its input came from poisoned or unknown memory names memory as the origin
(`untrusted data reached sensitive arg(s) [body<-memory]`), so the analyst sees it was not the current
session's own reading. Framework coverage (ASI06) says what is covered and what is not. Labelling the memory
calls themselves in Decisions (written tainted, recalled untrusted) is a follow-up.

## Not in scope

Inspecting a memory store directly (we only see what passes through Xtrom); semantic matching (paraphrased
memories count as unknown, which is untrusted by default). Several processes running one agent on one host
share its file and the last writer wins: a lost entry reads as unknown, which is safe under the default but
reads as trusted if `memory_unknown` is set to trusted. Such deployments pass a shared store instead.

## Done when

- The two-session attack above is blocked in Python and TS, with an adversarial test each; the gateway
  blocks it by treating every MCP result as untrusted.
- Clean memories recall as trusted; unknown ones follow `memory_unknown`.
- Both SDKs reproduce `memory_golden.json`; all four runtimes agree on the secret-to-memory rule.
