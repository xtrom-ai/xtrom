// Just-in-time AWS credentials from the Xtrom gateway (docs/design/JIT-BROKER.md in the Xtrom repo).
// Mirrors xtrom_sdk/credentials.py. The agent asks its gateway for a role its operator configured; the gateway
// checks it is a signed-in agent allowed that role and returns short-lived credentials for this grant only.
import { trimEnd } from "./enforce.ts";
import { requireSecureUrl } from "./reporter.ts";

export type AwsCredentials = {
  AccessKeyId: string; SecretAccessKey: string; SessionToken: string; Expiration: string; grant: string;
};

export class CredentialsError extends Error {}

export async function credentials(role: string, opts: {
  ttl?: number; gatewayUrl?: string; token?: string; timeoutMs?: number; fetchImpl?: typeof fetch;
} = {}): Promise<AwsCredentials> {
  const base = trimEnd((opts.gatewayUrl ?? process.env.XTROM_GATEWAY_URL ?? ""), "/");
  const url = requireSecureUrl(base) + "/v1/credentials";
  const token = opts.token ?? process.env.XTROM_GATEWAY_TOKEN ?? "";
  if (!token) throw new CredentialsError("no caller token: set XTROM_GATEWAY_TOKEN (credentials go only to a signed-in agent)");
  let res: Response;
  try {
    res = await (opts.fetchImpl ?? fetch)(url, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000),
      headers: { "content-type": "application/json", authorization: "Bearer " + token },
      body: JSON.stringify(opts.ttl ? { role, ttl: Math.trunc(opts.ttl) } : { role }),
    });
  } catch (e) {
    throw new CredentialsError(`the gateway could not be reached: ${(e as Error).message}`);
  }
  const body = await res.json().catch(() => ({})) as Record<string, unknown>;
  if (res.status !== 200) {
    throw new CredentialsError(`the gateway refused (${res.status}): ${String(body.message ?? body.error ?? res.statusText)}`);
  }
  const c = (body.credentials ?? {}) as Record<string, string>;
  if (!c.AccessKeyId) throw new CredentialsError("the gateway returned no credentials");
  return { AccessKeyId: c.AccessKeyId, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken,
    Expiration: c.Expiration, grant: String(body.grant ?? "") };
}
