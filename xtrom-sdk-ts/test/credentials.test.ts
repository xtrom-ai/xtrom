import { test } from "node:test";
import assert from "node:assert/strict";
import { credentials, CredentialsError } from "../src/index.ts";

test("credentials come from the gateway with the agent's own token", async () => {
  let seen: { url: string; auth: string; body: unknown } | null = null;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    seen = { url, auth: (init.headers as Record<string, string>).authorization, body: JSON.parse(String(init.body)) };
    return new Response(JSON.stringify({ grant: "grant_1", credentials: { AccessKeyId: "ASIA1", SecretAccessKey: "s",
      SessionToken: "t", Expiration: "2026-11-19T10:00:00Z" } }), { status: 200 });
  }) as unknown as typeof fetch;
  const c = await credentials("reader", { ttl: 900, gatewayUrl: "https://gw.internal", token: "tok", fetchImpl });
  assert.equal(c.AccessKeyId, "ASIA1");
  assert.equal(c.grant, "grant_1");
  assert.deepEqual(seen, { url: "https://gw.internal/v1/credentials", auth: "Bearer tok", body: { role: "reader", ttl: 900 } });
});

test("refusals say why; plaintext and no token are refused", async () => {
  const refuse = (async () => new Response(JSON.stringify({ error: "jit.agent_held", message: "the agent is quarantined" }),
    { status: 403 })) as unknown as typeof fetch;
  await assert.rejects(() => credentials("reader", { gatewayUrl: "https://gw.internal", token: "tok", fetchImpl: refuse }),
    (e: unknown) => e instanceof CredentialsError && /quarantined/.test((e as Error).message));
  await assert.rejects(() => credentials("reader", { gatewayUrl: "http://gw.internal", token: "tok" }));
  await assert.rejects(() => credentials("reader", { gatewayUrl: "https://gw.internal", token: "" }), CredentialsError);
});
