import { test } from "node:test";
import assert from "node:assert/strict";
import { resolveInstallToken } from "../src/cli.ts";

const EXPLICIT = "xtrom_dp_" + "A".repeat(43), ENV_TOK = "xtrom_dp_" + "b".repeat(43);

// The security-critical precedence: an explicit --token wins (callers accept argv exposure), and
// without it --token-stdin must never fall back to argv. The stdin/TTY I/O paths are covered
// manually; here we pin the deterministic branches that decide where the secret is allowed to come
// from. XTROM_INSTALL_TOKEN is read and trimmed; a bare install stays anonymous.
test("resolveInstallToken: --token wins; no token-stdin stays anonymous", async () => {
  assert.equal(await resolveInstallToken(EXPLICIT, false), EXPLICIT);
  assert.equal(await resolveInstallToken(EXPLICIT, true), EXPLICIT, "explicit --token beats stdin");
  assert.equal(await resolveInstallToken(undefined, false), undefined, "no reporting token ⇒ anonymous install");
});

test("resolveInstallToken: --token-stdin reads XTROM_INSTALL_TOKEN (trimmed), never argv", async () => {
  const prev = process.env.XTROM_INSTALL_TOKEN;
  try {
    process.env.XTROM_INSTALL_TOKEN = `  ${ENV_TOK}  `;
    assert.equal(await resolveInstallToken(undefined, true), ENV_TOK);
  } finally {
    if (prev === undefined) delete process.env.XTROM_INSTALL_TOKEN;
    else process.env.XTROM_INSTALL_TOKEN = prev;
  }
});

test("resolveInstallToken refuses anything not shaped like an enrollment token, without echoing it", async () => {
  for (const bad of ['cd /tmp && pbpaste | npx xtrom install --token-stdin', "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "xtrom_dp_short"]) {
    await assert.rejects(() => resolveInstallToken(bad, false), (e: unknown) =>
      e instanceof Error && e.message.includes("xtrom_dp_") && !e.message.includes(bad));
  }
});
