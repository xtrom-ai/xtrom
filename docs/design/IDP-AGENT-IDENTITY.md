# Agents sign in with the company's identity provider

Status: built 2026-11-17. Gateway sign-in, MCP sessions and attribution; issuers configured either on the
gateway (Helm `inboundAuth.idp`, Terraform `inbound_idp`, env) or in the console (Settings → Agent sign-in, with
Helm `inboundAuth.idp.managed` / Terraform `inbound_idp_managed`), keys fetched by the control plane and
delivered in the signed directive. Not yet: listing refused client IDs for one-click linking (the console
suggests discovered agents instead), and a live check against real Entra and Okta tenants. Extends [GATEWAY-INBOUND-AUTH.md](GATEWAY-INBOUND-AUTH.md),
the console's agent discovery and its token-to-agent binding.

## The problem

Since v0.11 a gateway refuses to start without caller authentication, and the only credential it accepts is a
token Xtrom mints: an operator generates a random string per agent, hashes it into a Secret, and hands the
plaintext to the agent. That is a second credential system next to the one the customer already runs. It has
no expiry, no rotation story beyond redeploying, and nobody in the security team sees it in Okta or Entra.

The market moved the other way in 2026:

- MCP's **Enterprise-Managed Authorization** (Okta Cross App Access, IETF ID-JAG) is a stable MCP extension;
  the official SDKs ship it. The company's IdP decides which agent may reach which MCP server.
- Entra Agent ID and Okta for AI Agents give each agent a first-class identity with OAuth client credentials.
- Palo Alto ships system-issued agent IDs with OAuth 2.1 client credentials.

A buyer will ask: "our agents already have Entra identities; why do we need your tokens?"

Two weaknesses in today's code make it worse:

1. **MCP decisions are attributed to the session, not the agent.** `mcpDecision` sets `Identity = sess` (the
   `Mcp-Session-Id`), so every MCP decision is recorded under an opaque session string. Approvals, risk and
   evidence can't be tied to an agent for MCP traffic.
2. **MCP sessions are keyed by `Mcp-Session-Id` alone**, and a call without the header joins a shared
   `default` session. With several agents behind one gateway, one agent can address another's session (its
   taint state and its session-scoped allowances). GATEWAY-INBOUND-AUTH.md lists this as an open follow-up.

## Goal

A gateway accepts an access token issued by the customer's IdP as the caller's credential, maps it to an Xtrom
agent, and every decision on `/v1/authorize` and `/mcp` is recorded as that agent. Setting it up takes the
issuer URL and a mapping the console pre-fills from agent discovery. Hashed Xtrom tokens keep working.

## Design

### 1. Accepted credentials

`Authorization: Bearer <token>`. The gateway tries, in order:

1. **IdP access token (JWT)**: when the token parses as a JWS and an issuer is configured.
2. **Xtrom inbound token** (hashed list, today's behaviour).

A token that parses as a JWT but fails verification is refused; it never falls through to the hashed list.

### 2. Verification (all must pass; any failure → 401, counted, audited)

| Check | Rule |
|---|---|
| Algorithm | `RS256`, `PS256`, `ES256` only. `none` and every `HS*` are refused (no symmetric-key confusion). |
| Key | `kid` must match a key in the issuer's key set (see §4). Unknown `kid` → refuse, then refresh the set once (rotation). |
| Issuer | `iss` equals a configured issuer exactly (string compare, no prefix match). The configured issuer is kept exactly as written, trailing `/` included (Auth0). |
| Audience | `aud` contains this gateway's configured audience (its resource identifier, e.g. `https://gw.payments.corp.example`). A token minted for another API is refused (confused deputy). |
| Lifetime | `exp` in the future and `nbf`/`iat` not in the future, 60 s skew. `exp − iat` at most 24 h (a configurable cap; long-lived tokens are refused). |
| Token type | When present, `typ` is `at+jwt` or `JWT`; ID tokens (`typ` absent but `nonce` present) are refused: an agent presents an access token, never a user's ID token. |
| Application, not a person | Agents use client credentials. A token issued to a person through the agent's application is refused: one carrying Okta's `uid`, or delegated scopes (`scp`) whose `sub` isn't the client itself (an Okta client-credentials token has `scp` with `sub` = `cid`; an Entra app-only token has `roles`, no `scp`). Otherwise anyone who can sign in to the app would act as the agent. (Security review, 2026-11-18.) |
| Amazon Cognito | Cognito access tokens carry no `aud`. For a Cognito user-pool issuer, the audience holds when a `scope` entry is `<audience>/…` (the gateway's resource server) or `client_id` equals the configured audience; `token_use` must be `access` and `sub` must equal `client_id` (client credentials; a person's token has their user ID). Found in the live AgentCore test, 2026-11-18. |
| Client | The mapped claim (§3) is present and maps to an agent. |

Verification is the transport shell (`inbound.go`), not the decision engine. The verdict stays a pure function
of the signed bundle, the event and prior taint, as the product invariants require; the clock and the key set
decide only whether the caller is admitted, exactly as the hashed-token check does today.

### 3. Mapping a token to an agent

Agents are mapped by **client**, not by user: the claim that names the calling application.

| IdP | Claim (default) | Example |
|---|---|---|
| Entra ID (v2 tokens) | `azp` (falls back to `appid` on v1) | the app registration's application ID |
| Okta | `cid` | the OAuth client ID |
| Other OIDC | configurable (`client_id`, `sub`) | |

The mapping is a list `{issuer, claim value → agent identity}` delivered to the gateway inside the **signed
settings directive** (`app/directive.py`), so it can't be edited in transit and changes reach every gateway
within the settings TTL.

The console builds it from what Xtrom already knows: Entra discovery stores each service
principal's `appId`. In **Settings → Agent sign-in** a discovered AI agent shows "Signs in as `<appId>`" and one
click links it to the Xtrom agent of the same name, or to a chosen one. Unmapped clients are listed from refused
sign-ins (last 7 days) so the admin can map them.

An optional **group or role condition** per issuer (`roles` contains `xtrom.agent`, or a group ID) lets the
customer restrict which apps may call the gateway at all, managed in their IdP.

### 4. Where the keys come from

The control plane fetches each configured issuer's OIDC discovery document and JWKS (`https` only, no
redirects, bounded size), and ships the **key set inside the signed settings directive**. Why:

- **No new egress from the gateway.** The data plane still talks only to the control plane and the
  customer-declared allowlist (product invariant).
- **Rotation is signed and auditable.** Which keys a gateway trusted at any moment is in the directive history.
- **Works offline.** The gateway keeps the last verified key set (see OUTAGE-RESILIENCE.md for how long).

IdPs publish a new signing key before using it, and the control plane refreshes every 15 minutes, so rotation
needs no action. A standalone gateway (no control plane) can instead set `XTROM_INBOUND_JWKS_URL`; that host is
then a customer-declared destination and the gateway fetches it itself.

### 5. MCP: identity and sessions

- An MCP decision's `Identity` becomes the **authenticated agent**; the session moves to `SessionID`, which the
  decision already carries. Without inbound auth (opt-out) the session stays the identity, as today.
- Sessions are keyed by **(agent, Mcp-Session-Id)**. Agent B presenting agent A's session ID gets a fresh, empty
  session of its own (it inherits neither A's taint nor A's session-scoped allowances). The shared `default`
  session becomes per agent.
- The proxy publishes **Protected Resource Metadata** (RFC 9728) at `/.well-known/oauth-protected-resource`,
  naming the configured issuers as authorization servers, and answers 401 with
  `WWW-Authenticate: Bearer resource_metadata="…"`. MCP clients that implement the MCP authorization spec
  (Claude, Cursor, VS Code via Okta Cross App Access) then discover how to sign in without configuration.
- The caller's token is **never forwarded** upstream (no token passthrough; already true in `forward()`).

### 6. Allowances and attribution

Allowances (scoped approvals) belong to the agent the gateway serves. With per-agent identity on one gateway,
`applyAllowance` checks the decision's agent against the allowance's agent, for MCP as well as `/v1/authorize`
(today MCP uses the gateway's agent for every session).

Decisions carry `auth: "idp" | "token" | "none"` and the issuer, so the console and evidence show how each
caller was identified.

### 7. Configuration

Helm: `inboundAuth.issuers: [{issuer, audience, claim}]` (keys and mapping come from the control plane).
Terraform module: `inbound_issuers`. Env (standalone): `XTROM_INBOUND_ISSUER`, `XTROM_INBOUND_AUDIENCE`,
`XTROM_INBOUND_CLAIM`, `XTROM_INBOUND_JWKS_URL`, `XTROM_INBOUND_MAP` (`client=agent,…`).

The chart's "callers must authenticate" check accepts either `existingSecret` or at least one issuer.

## Console journey

**Settings → Agent sign-in** (new section on the existing Settings screen):

1. *Add identity provider*: issuer URL (validated: the control plane fetches its discovery document and shows
   the key count), the audience this workspace's gateways use, the client claim (pre-filled per IdP).
2. *Link agents*: a table of discovered agents with their client IDs and a Link action; an "Unrecognised
   sign-ins" list of refused client IDs with Link.
3. Status per issuer: keys last refreshed, next refresh, sign-ins in the last 24 h, refusals by reason.

**Enforcement → Data plane fleet**: the "callers not authenticated" warning's fix steps gain "or let agents sign
in with Okta or Entra" linking to Settings → Agent sign-in. A gateway reports `inbound_auth: "idp"` when an
issuer is configured.

**Decisions**: the detail panel shows "Signed in with Entra ID (app …)" or "Xtrom token".

## Security notes

- Algorithm allowlist and refusal to fall back from a bad JWT to the hashed list close the classic JWT
  confusions (alg none, RS/HS swap, kid injection).
- The audience check is what stops a token issued for another service being replayed here.
- Bearer tokens can be stolen; the short lifetime cap bounds that. Proof-of-possession (DPoP, RFC 9449) is the
  follow-up once MCP clients send it.
- Key sets travel signed; a tampered directive is rejected and the last good set stays in force.
- A gateway restarting during an outage restores sign-in from its kept directive only if that directive was
  *signed* within 7 days. The file's fetch time isn't signed, and Xtrom re-signs directives hourly, so an old
  directive that still linked a since-removed client can't be written back and replayed.

## Done when

- Gateway tests: valid Entra and Okta tokens (recorded) admit and map to the right agent; wrong issuer,
  audience, algorithm (`none`, `HS256` with the public key), expired, future, over-long, ID token, unknown
  `kid`, unmapped client, and a tampered signature are refused; a malformed JWT never reaches the hashed list.
- MCP: decisions record the agent; agent B can't read or extend agent A's session.
- Live check against an Entra test tenant and an Okta developer org (pending).
- Console: an admin links a discovered Entra agent in under a minute.

## Not in this change

Proof-of-possession tokens, token exchange to call upstream MCP servers as the agent, and acting as an
authorization server ourselves.
