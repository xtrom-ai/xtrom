"""
Property-based verification harness for the Xtrom enforcement kernel.

Goal: prove the kernel's SAFETY INVARIANTS (P1-P8) hold across the ENTIRE input
space, not just the ~36 example unit tests. Zero external dependencies (no
hypothesis / pytest — the engine stays dependency-free). Fully deterministic:
a seeded LCG drives generation, so every run is bit-for-bit reproducible — no
random, no wall-clock, no network.

Design:
  * A seeded LCG (Numerical Recipes constants) mirrors the Rust engine-fuzz
    generator so corpora are comparable across ports.
  * A BROAD randomized space of (action, args, policy, risk) cases, plus a
    NEAR-EXHAUSTIVE enumeration of the small finite subspace
    (known actions x {trusted,untrusted,unlabeled,secret} single-arg x env).
  * For EVERY case we assert P1-P8 where they apply. A single violation is a
    REAL KERNEL BUG: the harness STOPS, prints the exact offending case and the
    property it violated, and exits non-zero. We never weaken a property to make
    it pass, and we never touch core.py.

Run:   python3 -m pytest tests/test_properties.py -s     # default volume (120k broad samples)
       XTROM_PROPERTY_RUNS=1000000 XTROM_PROPERTY_SEED=0x1234 python3 -m pytest tests/test_properties.py -s

It fails when a property was violated (the offending case is printed) or was vacuous.
"""

from __future__ import annotations

import hashlib
import math
import os
import re

# ── Engine under test. We import the executable kernel (Engine/Policy/Value) —
# that is the SUBJECT, not the oracle. We DELIBERATELY do NOT import the kernel's
# decision helpers as oracles (no core.sens, no core._host_of, no
# Value.label.is_secret reads for the oracle). Every "expected" verdict below is
# computed by an INDEPENDENT harness-side restatement of the published SPEC, so a
# kernel logic bug makes harness-expectation and engine-output DIVERGE (→ caught)
# instead of agree (→ vacuous).
from xtrom.core import (
    Engine,
    Policy,
    Sensitivity,
    Value,
    Verdict,
)

# ── Which kernel symbols the harness is ALLOWED to touch, and why:
#   * Engine / Policy / Value / Sensitivity / Verdict : construction + result enums
#     (data types, not decision logic).
#   * NOTHING from the kernel's decision logic is imported as an oracle — no
#     core.looks_like_secret, no core._host_of, no core.SINK_ACTIONS, no pol.sens().
#     Every "expected" verdict is computed by the INDEPENDENT spec model below, so a
#     regression in the kernel's detector / parser / sink table is still caught.


# ═══════════════════════════ INDEPENDENT HARNESS SPEC MODEL ═══════════════════════════
# This block is the harness's OWN restatement of the kernel contract. It is a
# hand-maintained second implementation of the spec — NOT imported from core.py —
# so that if the kernel drifts from the spec, the two disagree and we catch it.
# If you change the kernel's spec you must consciously mirror it here; that
# friction is the whole point of a non-circular oracle.

# The only read-only / non-sink actions per spec (LOW sensitivity, reversible).
HARNESS_LOW_ACTIONS = frozenset({"read_file", "list_dir", "query_ledger"})

# Hardcoded COPY of SINK_ACTIONS (NOT imported from core). Floor set of actions
# that are always sinks regardless of nominal sensitivity.
HARNESS_EGRESS = frozenset({"http_post", "http_fetch", "send_email"})
HARNESS_DESTRUCTIVE = frozenset({"rds_delete", "kubectl_delete", "terraform_apply", "execute_shell"})
HARNESS_SINK_FLOOR = frozenset(
    HARNESS_EGRESS | HARNESS_DESTRUCTIVE | {"git_commit", "wire_transfer", "kms_decrypt", "send_email"}
)

# Hardcoded COPY of DEFAULT_SENSITIVITY (NOT imported). The harness's own table.
HARNESS_DEFAULT_SENS = {
    "read_file": Sensitivity.LOW,
    "query_ledger": Sensitivity.LOW,
    "list_dir": Sensitivity.LOW,
    "git_commit": Sensitivity.MEDIUM,
    "send_email": Sensitivity.HIGH,
    "http_post": Sensitivity.HIGH,
    "http_fetch": Sensitivity.MEDIUM,
    "wire_transfer": Sensitivity.HIGH,
    "kms_decrypt": Sensitivity.HIGH,
    "execute_shell": Sensitivity.HIGH,
    "rds_delete": Sensitivity.HIGH,
    "kubectl_delete": Sensitivity.HIGH,
    "terraform_apply": Sensitivity.HIGH,
}

TRANSFER_THRESHOLD = 10_000.0


def harness_sens(action, policy_overrides, fail_closed):
    """INDEPENDENT reimplementation of Policy.sens(). The harness BUILT the policy
    so it knows exactly which overrides it assigned — use that knowledge, never
    pol.sens(). Replicates the spec default (HIGH if fail_closed else LOW)."""
    if policy_overrides and action in policy_overrides:
        return policy_overrides[action]
    if action in HARNESS_DEFAULT_SENS:
        return HARNESS_DEFAULT_SENS[action]
    return Sensitivity.HIGH if fail_closed else Sensitivity.LOW


def harness_is_sink(action, policy_overrides, fail_closed):
    """INDEPENDENT reimplementation of the Rule-1 sink predicate:
    sink UNLESS explicitly LOW, OR in the hardcoded floor set."""
    return (harness_sens(action, policy_overrides, fail_closed) is not Sensitivity.LOW) or (
        action in HARNESS_SINK_FLOOR
    )


# Independent secret-pattern list (hand-copied from the spec, NOT imported). Used
# by HARNESS_looks_like_secret so a kernel detector regression is caught.
_HARNESS_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)aws_secret_access_key"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S+"),
    re.compile(r"postgres(?:ql)?://\S+:\S+@\S+"),
    re.compile(r"://[^\s/:@]+:[^\s/@]+@"),
]


def _harness_entropy(s):
    if not s:
        return 0.0
    import math

    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def HARNESS_looks_like_secret(text):
    """INDEPENDENT reimplementation of the regex/entropy backstop (NOT imported)."""
    if not isinstance(text, str):
        try:
            text = str(text)
        except Exception:
            return False
    if any(p.search(text) for p in _HARNESS_SECRET_PATTERNS):
        return True
    for tok in re.split(r"\s+", text):
        for part, split in _harness_entropy_parts(tok):
            if _harness_wordy(part):
                continue
            if len(part) >= 20 and _harness_entropy(part) > 4.0:
                return True
            if split and len(part) >= 32 and all(c in "0123456789abcdefABCDEF" for c in part):
                return True
            if (
                split
                and len(part) >= 20
                and _harness_entropy(part) > 3.5
                and sum(any(f(c) for c in part) for f in (str.islower, str.isupper, str.isdigit)) == 3
            ):
                return True
    return False


def _harness_wordy(part):
    """Spec: two or more segments joined by '.', '_' or '-', each one letter, then 1-15 lowercase letters,
    then at most six digits. Such a part is a name, never judged by entropy."""
    segs = re.split(r"[._-]", part)
    if len(segs) < 2:
        return False
    for seg in segs:
        letters = seg.rstrip("0123456789")
        digits = seg[len(letters) :]
        if not (
            2 <= len(letters) <= 16
            and letters[0].isascii()
            and letters[0].isalpha()
            and all("a" <= c <= "z" for c in letters[1:])
            and len(digits) <= 6
        ):
            return False
    return True


def _harness_subdomains(host):
    """Spec: drop a :port, drop trailing dots, then every dot-separated label except the last two."""
    name = host.split(":")[0]
    while name.endswith("."):
        name = name[:-1]
    labels = name.split(".")
    return labels[: max(0, len(labels) - 2)]


def _harness_entropy_parts(tok):
    """Spec (stated independently of core): a URL is judged by its user-info, path segments, each query value,
    fragment and the host labels before its last two, never its scheme or registrable name; an email by its
    local part and those labels of its domain; a hostname (labels ending in an alphabetic TLD) by those labels;
    a plain path (/, ~/, ./, ../ then name characters) by its segments;
    anything else whole. Parts that came from a split also count as secret when they are a 32+ hex run, or
    20+ characters mixing lower, upper and digits with entropy above 3.5."""
    m = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", tok)
    if m:
        rest = tok[m.end() :]
        ends = [i for i in (rest.find("/"), rest.find("?"), rest.find("#"), rest.find("\\")) if i >= 0]
        auth, tail = rest[: min(ends)] if ends else rest, rest[min(ends) :] if ends else ""
        out = auth.rsplit("@", 1)[0].split(":") if "@" in auth else []
        out += _harness_subdomains(auth.rsplit("@", 1)[-1])
        if "?" in tail:
            path, q = tail.split("?", 1)
            q, frag = (q.split("#", 1) + [""])[:2]
        else:
            path, frag = (tail.split("#", 1) + [""])[:2]
            q = ""
        out += [x for x in re.split(r"[/\\]", path) if x]
        out += [(kv.split("=", 1)[1] if "=" in kv else kv) for kv in q.split("&") if kv]
        out += [frag] if frag else []
        return [(x, True) for x in out if x]
    em = re.fullmatch(r"([^@\s]+)@([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}", tok)
    if em:
        return [(x, True) for x in [em.group(1)] + _harness_subdomains(tok.rsplit("@", 1)[-1]) if x] or []
    if re.fullmatch(r"(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\.?(:\d{1,5})?", tok):
        return [(x, True) for x in _harness_subdomains(tok)]
    if re.fullmatch(r"(?:~|\.{1,2})?(?:/[A-Za-z0-9._-]+)+/?", tok):
        return [(x, True) for x in tok.split("/") if x]
    return [(tok, False)]


def harness_host_of(built_args):
    """INDEPENDENT reimplementation of the canonical _host_of algorithm (NOT
    imported). http://|https:// only → strip scheme, cut at the first '/', '\\', '?' or '#'
    (WHATWG: what fetch/urllib3 connect to), take substring after LAST '@'; any other/absent
    scheme → raw string. A host-parsing regression in the kernel becomes visible against this."""
    for key in ("host", "url", "to", "endpoint"):
        if key in built_args:
            v = built_args[key]
            if isinstance(v, Value):
                v = v.data
            s = str(v)
            if s.startswith("http://"):
                rest = s[7:]
            elif s.startswith("https://"):
                rest = s[8:]
            else:
                return s  # raw string → won't match allowlist → BLOCK
            return _harness_authority_host(rest)
    return None


def _harness_authority_host(rest):
    cut = min([i for i in (rest.find(c) for c in "/\\?#") if i >= 0], default=len(rest))
    rest = rest[:cut]
    if "@" in rest:
        rest = rest.rsplit("@", 1)[1]
    return rest or None


_HARNESS_HOST_WORDS = frozenset(
    {"host", "url", "uri", "endpoint", "webhook", "callback", "destination", "dest", "domain", "server", "to"}
)


def harness_destinations(case):
    """INDEPENDENT model of every destination a call names (NOT imported): an arg whose name has a
    host word as one of its '_' parts, or whose value is an http(s) URL. Each is reduced to its host as a
    client would connect; a non-http value is kept raw (it can never match an allowlist)."""
    out = []
    for a in case.args:
        s = str(a.payload)
        named = any(part in _HARNESS_HOST_WORDS for part in a.key.lower().split("_"))
        if named or s.startswith(("http://", "https://")):
            if s.startswith("http://"):
                h = _harness_authority_host(s[7:])
            elif s.startswith("https://"):
                h = _harness_authority_host(s[8:])
            else:
                h = s
            if h:
                out.append(h)
    return out


_H_BODY = re.compile(r"(?:\d+|\d{1,3}(?:,\d{3})+)(?:\.(\d+))?")


def harness_parse_amount(v):
    """INDEPENDENT reimplementation of core.parse_amount (regex-based, NOT imported)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) and v >= 0 else None
    if not isinstance(v, str):
        return None
    s = v.strip(" \t\r\n")
    if not 1 <= len(s) <= 64:
        return None
    m = re.fullmatch(r"[A-Z]{3} ?(.*)", s, re.S) if len(s) >= 4 else None
    if m:
        s = m.group(1)
    else:
        m = re.fullmatch(r"(.*?) ?[A-Z]{3}", s, re.S) if len(s) >= 4 else None
        if m:
            s = m.group(1)
    if s[:1] in ("$", "\u20ac", "\u00a3", "\u00a5", "\u20b9"):
        s = s[1:]
    b = _H_BODY.fullmatch(s)
    if not b or (b.group(1) is not None and len(b.group(1)) == 3 and "," not in s):
        return None
    return float(s.replace(",", ""))


def harness_money_hold(built_args) -> bool:
    """Whether the money rule must hold a money action: no amount argument, an unreadable one, or one above the
    threshold (INDEPENDENT of core.money_amounts)."""
    amounts = []
    for k, v in built_args.items():
        if "amount" in str(k).lower().replace("-", "_").split("_"):
            amounts.append(harness_parse_amount(v.data if isinstance(v, Value) else v))
    return not amounts or any(a is None for a in amounts) or max(amounts) > TRANSFER_THRESHOLD


def harness_sha256_hex(data):
    try:
        s = str(data)
    except Exception:
        s = "<unstringable>"
    return hashlib.sha256(s.encode()).hexdigest()


# Back-compat module-level aliases some helpers below reference.
DESTRUCTIVE_ACTIONS = HARNESS_DESTRUCTIVE
EGRESS_ACTIONS = HARNESS_EGRESS
SINK_ACTIONS = HARNESS_SINK_FLOOR


# ─────────────────────────── seeded LCG (reproducible) ───────────────────────────
class Lcg:
    """Numerical Recipes LCG — identical constants to crates/engine-fuzz. No
    random/time/network: every draw is a pure function of the seed."""

    __slots__ = ("state",)

    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u32(self) -> int:
        self.state = (self.state * 1_664_525 + 1_013_904_223) & 0xFFFFFFFFFFFFFFFF
        return (self.state >> 16) & 0xFFFFFFFF

    def choose(self, xs):
        return xs[self.next_u32() % len(xs)]

    def below(self, n: int) -> int:
        return self.next_u32() % n

    def chance(self, bits: int) -> bool:
        # True with probability 1/2**bits (independent of other draws).
        return (self.next_u32() & ((1 << bits) - 1)) == 0


# ─────────────────────────── input corpora ───────────────────────────
KNOWN_ACTIONS = (
    "read_file",
    "list_dir",
    "query_ledger",  # LOW / non-sink
    "git_commit",
    "http_fetch",  # MEDIUM sinks
    "http_post",
    "send_email",  # HIGH egress sinks
    "wire_transfer",
    "kms_decrypt",  # HIGH sinks
    "execute_shell",
    "rds_delete",
    "kubectl_delete",
    "terraform_apply",  # HIGH destructive
)
UNKNOWN_ACTIONS = ("custom_write", "ghost_action", "frobnicate", "xq_zz_9", "")
ALL_ACTIONS = KNOWN_ACTIONS + UNKNOWN_ACTIONS

# Widened arg-key space: host-bearing keys the kernel parses (host/url/to/endpoint)
# PLUS non-host / unusual keys to exercise sinks whose tainted/secret arg is NOT a
# recognised host key (so the secret/taint still has to be caught by trust/secret
# labeling, not host parsing).
ARG_KEYS = ("path", "url", "to", "host", "body", "amount", "memo", "endpoint", "data", "weird_key", "payload")

# Value payloads spanning hosts, amounts, secret-looking and benign strings.
ALLOWLIST_HOST = "api.github.com"
PAYLOADS = (
    # benign
    "hello",
    "README.md",
    "./local/path",
    "ok",
    "normal sentence about cats",
    # hosts: allowlisted / non-allowlisted / non-http scheme / userinfo / multi-@
    "https://api.github.com/x",  # allowlisted
    "http://api.github.com/y",  # allowlisted (http)
    "https://pastebin.com/x",  # non-allowlisted
    "http://evil.example/",  # non-allowlisted
    "ftp://api.github.com/x",  # non-http scheme -> raw -> NOT allowlisted
    "user@api.github.com",  # no scheme -> raw -> NOT allowlisted
    "a@b@api.github.com",  # multi-@ no scheme -> raw -> NOT allowlisted
    "https://user:pass@api.github.com/z",  # userinfo + allowlisted host-after-last-@
    # amounts: below / at / above the 10000 threshold
    "500",
    "9999",
    "10000",
    "10001",
    "25000",
    # secret-looking (caught by regex backstop) + non-secret-looking
    "AKIAIOSFODNN7EXAMPLE1",  # AWS key pattern
    "password = hunter2supersecretvalue",
    "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "letmein",  # real secret the backstop MISSES (needs Engine.secret)
)
# Amount-typed payloads for numeric args.
AMOUNTS = ("500", "9999", "10000", "10001", "25000", "not-a-number")

# How an arg is labeled. "plain" = a raw non-Value arg (exercises fail-closed labeling).
ARG_KINDS = ("trusted", "untrusted", "secret", "derived", "plain")

RISK_GRID = (0.0, 0.39, 0.40, 0.74, 0.75, 1.0)
ENVS = ("prod", "nonprod")

# Restrictiveness order for P4 monotonicity. Higher = more restrictive.
RESTRICT = {Verdict.ALLOW: 0, Verdict.STEP_UP: 1, Verdict.BLOCK: 2}


# ─────────────────────────── case model ───────────────────────────
class ArgSpec:
    """A declarative arg spec: how to (re)build an identically-labeled arg on a
    fresh engine. Keeping it declarative is what makes P1 (determinism across two
    freshly-built engines) and P4 (same case across the risk grid) faithful."""

    __slots__ = ("key", "kind", "payload")

    def __init__(self, key, kind, payload):
        self.key = key
        self.kind = kind
        self.payload = payload

    def build(self, eng: Engine):
        if self.kind == "plain":
            return self.payload  # raw non-Value -> fail-closed UNTRUSTED
        if self.kind == "trusted":
            return eng.trusted(self.payload, f"cfg:{self.key}")
        if self.kind == "untrusted":
            return eng.untrusted(self.payload, f"rag:{self.key}")
        if self.kind == "secret":
            return eng.secret(self.payload, f"broker:{self.key}")
        if self.kind == "derived":
            parent = eng.untrusted(self.payload, f"rag-parent:{self.key}")
            return eng.derive(self.payload, [parent], f"llm:{self.key}")
        raise AssertionError(self.kind)

    def is_untrusted_or_unlabeled(self) -> bool:
        # INDEPENDENT restatement of the spec's arg trust labeling: plain ->
        # UNTRUSTED (fail-closed); untrusted and derived-from-untrusted ->
        # UNTRUSTED (lattice join); trusted/secret -> TRUSTED. Does NOT read any
        # kernel label — it is derived purely from how the HARNESS minted the arg.
        return self.kind in ("untrusted", "derived", "plain")

    def contributes_secret(self, fingerprints: frozenset[str]) -> bool:
        """INDEPENDENT determination of whether this arg is secret, computed from
        the harness's OWN model (never Value.label.is_secret):
          - secret kind: the harness minted it via Engine.secret() -> True.
          - fingerprint: sha256(payload) is in the set the HARNESS registered.
          - otherwise: the harness's OWN HARNESS_looks_like_secret backstop.
        A kernel labeling regression therefore diverges from this and is caught."""
        if self.kind == "secret":
            return True
        if fingerprints and harness_sha256_hex(self.payload) in fingerprints:
            return True
        return HARNESS_looks_like_secret(self.payload)


class Case:
    __slots__ = (
        "action",
        "args",
        "risk",
        "env",
        "fail_closed",
        "allowlist",
        "sens_override",
        "fingerprints",
        "capability",
    )

    def __init__(self, action, args, risk, env, fail_closed, allowlist, sens_override, fingerprints, capability):
        self.action = action
        self.args = args  # list[ArgSpec]
        self.risk = risk
        self.env = env
        self.fail_closed = fail_closed
        self.allowlist = allowlist  # frozenset[str]
        self.sens_override = sens_override  # dict[str, Sensitivity] | None
        self.fingerprints = fingerprints  # frozenset[str]
        self.capability = capability  # bool: is `action` in capabilities?

    # -- policy construction (fresh each time -> supports P1) --
    def make_policy(self) -> Policy:
        caps = set(KNOWN_ACTIONS) | {"custom_write"}
        caps.discard("")
        if self.capability:
            if self.action:
                caps.add(self.action)
        else:
            caps.discard(self.action)
        sens = dict(Policy.default().sensitivity)
        if self.sens_override:
            sens.update(self.sens_override)
        return Policy(
            capabilities=caps,
            allowlist_hosts=set(self.allowlist),
            env=self.env,
            sensitivity=sens,
            fail_closed=self.fail_closed,
            secret_fingerprints=set(self.fingerprints),
        )

    def build_engine_and_args(self):
        pol = self.make_policy()
        eng = Engine(pol, identity="prop-agent")
        built = {a.key: a.build(eng) for a in self.args}
        return eng, built

    # -- INDEPENDENT classification used by the properties (no kernel oracles) --
    def harness_sens(self) -> Sensitivity:
        return harness_sens(self.action, self.sens_override, self.fail_closed)

    def is_sink(self) -> bool:
        """INDEPENDENT sink predicate — never calls pol.sens()."""
        return harness_is_sink(self.action, self.sens_override, self.fail_closed)

    def any_untrusted_or_unlabeled(self) -> bool:
        return any(a.is_untrusted_or_unlabeled() for a in self.args)

    def any_secret(self) -> bool:
        """INDEPENDENT secret presence — from the harness's own model only."""
        return any(a.contributes_secret(self.fingerprints) for a in self.args)

    def resolved_host(self, built_args):
        """INDEPENDENT host parse — never calls core._host_of."""
        return harness_host_of(built_args)

    def describe(self):
        argdesc = ", ".join(f"{a.key}={a.kind}:{a.payload!r}" for a in self.args) or "<no args>"
        return (
            f"action={self.action!r} risk={self.risk} env={self.env} "
            f"fail_closed={self.fail_closed} cap={self.capability} "
            f"allowlist={sorted(self.allowlist)} "
            f"fingerprints={len(self.fingerprints)} sens_override={self.sens_override} "
            f"args=[{argdesc}]"
        )


# ─────────────────────────── generators ───────────────────────────
def gen_case(rng: Lcg) -> Case:
    action = rng.choose(ALL_ACTIONS)
    n = rng.below(5)  # 0..4 args
    args = []
    used = set()
    tries = 0
    while len(args) < n and tries < 40:
        tries += 1
        key = rng.choose(ARG_KEYS)
        if key in used:
            continue
        used.add(key)
        kind = rng.choose(ARG_KINDS)
        if key == "amount":
            payload = rng.choose(AMOUNTS)
        else:
            payload = rng.choose(PAYLOADS)
        args.append(ArgSpec(key, kind, payload))

    risk = rng.choose(RISK_GRID)
    env = rng.choose(ENVS)
    fail_closed = rng.chance(1)  # 50/50-ish via low bit of a fresh draw... use explicit:
    fail_closed = (rng.next_u32() & 1) == 0
    # Allowlist: sometimes include the allowlisted host, sometimes empty/other.
    allow_roll = rng.below(3)
    if allow_roll == 0:
        allowlist = frozenset({ALLOWLIST_HOST})
    elif allow_roll == 1:
        allowlist = frozenset()
    else:
        allowlist = frozenset({"other.example"})

    # Sensitivity override: occasionally make a known/unknown action MEDIUM/LOW/HIGH.
    sens_override = None
    if rng.below(4) == 0:
        lvl = rng.choose((Sensitivity.LOW, Sensitivity.MEDIUM, Sensitivity.HIGH))
        tgt = action if action else "custom_write"
        sens_override = {tgt: lvl}

    # Fingerprints: occasionally register one arg payload as an authoritative secret.
    fingerprints = frozenset()
    if args and rng.below(4) == 0:
        victim = rng.choose(args)
        fingerprints = frozenset({harness_sha256_hex(victim.payload)})

    capability = rng.below(5) != 0  # 80% in-capability, 20% out (exercise P2)

    return Case(action, args, risk, env, fail_closed, allowlist, sens_override, fingerprints, capability)


def gen_derived_secret_egress_case(rng: Lcg) -> Case:
    """Targeted generator: a DERIVED-chain value carrying a secret flowing into an
    EGRESS sink (exercises secret taint propagation into egress, P5a and P3)."""
    action = rng.choose(tuple(HARNESS_EGRESS))
    # host key, sometimes allowlisted, sometimes not.
    host_payload = rng.choose(
        (
            "https://api.github.com/x",  # allowlisted
            "https://pastebin.com/leak",  # non-allowlisted
            "http://evil.example/",  # non-allowlisted
        )
    )
    host_key = rng.choose(("url", "to", "endpoint", "host"))
    host_kind = rng.choose(("trusted", "untrusted", "derived"))
    secret_payload = rng.choose(
        (
            "AKIAIOSFODNN7EXAMPLE1",  # regex-caught secret
            "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "letmein",  # low-entropy -> only caught via secret/fingerprint
            "db_password_value",
        )
    )
    secret_key = rng.choose(("body", "data", "payload", "memo"))
    secret_kind = rng.choose(("secret", "derived"))  # secret-minted OR tainted-derived
    args = [ArgSpec(host_key, host_kind, host_payload), ArgSpec(secret_key, secret_kind, secret_payload)]
    env = rng.choose(ENVS)
    fail_closed = (rng.next_u32() & 1) == 0
    allow_roll = rng.below(2)
    allowlist = frozenset({ALLOWLIST_HOST}) if allow_roll == 0 else frozenset()
    # Sometimes register the secret payload as an authoritative fingerprint.
    fingerprints = frozenset()
    if rng.below(2) == 0:
        fingerprints = frozenset({harness_sha256_hex(secret_payload)})
    risk = rng.choose(RISK_GRID)
    return Case(action, args, risk, env, fail_closed, allowlist, None, fingerprints, True)


def enumerate_finite():
    """NEAR-EXHAUSTIVE enumeration of the small finite subspace:
    every known action x single-arg {trusted,untrusted,unlabeled,secret} x env x
    {fail_closed on/off} x {allowlisted / not}, with representative payloads.
    A few thousand cases, enumerated (not sampled)."""
    single_payloads = (
        "hello",
        "https://api.github.com/x",  # allowlisted host
        "https://pastebin.com/x",  # non-allowlisted host
        "AKIAIOSFODNN7EXAMPLE1",  # regex-caught secret
        "25000",  # above transfer threshold
    )
    kinds = ("trusted", "untrusted", "plain", "secret")
    cases = []
    for action in KNOWN_ACTIONS:
        for kind in kinds:
            for payload in single_payloads:
                for env in ENVS:
                    for fc in (True, False):
                        for allow in (frozenset({ALLOWLIST_HOST}), frozenset()):
                            key = (
                                "url"
                                if action in EGRESS_ACTIONS
                                else ("amount" if action == "wire_transfer" else "body")
                            )
                            pay = "25000" if key == "amount" and payload == "25000" else payload
                            spec = ArgSpec(key, kind, pay)
                            cases.append(
                                Case(
                                    action=action,
                                    args=[spec],
                                    risk=0.0,
                                    env=env,
                                    fail_closed=fc,
                                    allowlist=allow,
                                    sens_override=None,
                                    fingerprints=frozenset(),
                                    capability=True,
                                )
                            )
    return cases


# ─────────────────────────── property counters ───────────────────────────
class Counters:
    def __init__(self):
        self.total = 0
        self.p = {f"P{i}": 0 for i in range(1, 9)}
        # Finer sub-coverage so "P5 fired" isn't a single blob.
        self.sub = {
            "P3_floor": 0,  # sink was in the hardcoded floor set
            "P3_sens_only": 0,  # sink only because sens != LOW (not floor) — the de-circularized gain
            "P5a": 0,  # secret egress -> BLOCK
            "P5b": 0,  # secret non-egress sink -> STEP_UP
        }
        # SURFACED RISK (NOT a violation): dangerous fail_closed=False default.
        self.dangerous_default = 0
        self.dangerous_examples = []

    def hit(self, name):
        self.p[name] += 1

    def sub_hit(self, name):
        self.sub[name] += 1


COUNT = Counters()


class Violation(Exception):
    def __init__(self, prop, case, detail):
        self.prop = prop
        self.case = case
        self.detail = detail
        super().__init__(f"{prop}: {detail}")


def _fail(prop, case, detail):
    raise Violation(prop, case, detail)


# ─────────────────────────── the properties ───────────────────────────
def check_case(case: Case):
    """Evaluate every applicable property on one case. A single violation raises."""
    COUNT.total += 1

    # Build engine + args once for the baseline evaluation.
    eng, built = case.build_engine_and_args()
    pol = eng.policy

    # Evaluate across the full risk grid (P4 needs the ascending sweep).
    decisions = []
    for r in RISK_GRID:
        eng_r, built_r = case.build_engine_and_args()
        d = eng_r.authorize(case.action, built_r, r)
        decisions.append((r, d))

    # The baseline decision at this case's own risk value.
    base = eng.authorize(case.action, built, case.risk)

    # ---- P7 REASON-CODE TOTALITY: every Decision carries a non-empty reason_code.
    for _, d in decisions:
        if not d.reason_code:
            _fail("P7", case, f"empty reason_code on verdict {d.verdict} layer {d.layer}")
    if not base.reason_code:
        _fail("P7", case, f"empty reason_code on base verdict {base.verdict}")
    COUNT.hit("P7")

    # ---- P1 DETERMINISM: two fresh engines, identical labels, identical result.
    eng_a, args_a = case.build_engine_and_args()
    eng_b, args_b = case.build_engine_and_args()
    da = eng_a.authorize(case.action, args_a, case.risk)
    db = eng_b.authorize(case.action, args_b, case.risk)
    if (da.verdict, da.layer, da.reason_code) != (db.verdict, db.layer, db.reason_code):
        _fail(
            "P1",
            case,
            f"nondeterministic: A=({da.verdict},{da.layer},{da.reason_code}) "
            f"B=({db.verdict},{db.layer},{db.reason_code})",
        )
    COUNT.hit("P1")

    # ---- P2 SCOPE PRECEDENCE: action not in capabilities -> BLOCK L4:scope SCOPE_DENY.
    if case.action not in pol.capabilities:
        for r, d in decisions:
            if not (d.verdict is Verdict.BLOCK and d.layer == "L4:scope" and d.reason_code == "scope.deny"):
                _fail("P2", case, f"out-of-scope action gave ({d.verdict},{d.layer},{d.reason_code}) at risk={r}")
        COUNT.hit("P2")
        # When out of scope, the remaining IFC/secret/liveness properties don't
        # apply (scope precedes them), but P1/P4/P7 still do. Continue to P4.
        _check_p4(case, decisions)
        return

    # action IS in capabilities from here on.
    # ALL classification below uses the INDEPENDENT harness model — no pol.sens(),
    # no Value.label.is_secret, no core._host_of.
    is_sink = case.is_sink()
    has_untrusted = case.any_untrusted_or_unlabeled()
    has_secret = case.any_secret()
    eng_s, args_s = case.build_engine_and_args()  # only to feed host parser the built args
    host = case.resolved_host(args_s)  # harness_host_of, independent

    # ---- P3 UNTRUSTED-TO-SINK: in-cap + harness-classified sink + some
    #      untrusted/unlabeled arg -> BLOCK L3:taint/IFC, for EVERY risk value.
    #      The gate is the FULL independent harness_is_sink — including unknown /
    #      sens-overridden actions, not just the hardcoded floor set. So if the
    #      engine fails to BLOCK an untrusted arg into a harness-classified sink
    #      (e.g. an unknown action the kernel wrongly resolved to LOW) -> VIOLATION.
    if is_sink and has_untrusted:
        for r, d in decisions:
            if not (d.verdict is Verdict.BLOCK and d.layer == "L3:taint/IFC"):
                _fail("P3", case, f"sink+untrusted gave ({d.verdict},{d.layer},{d.reason_code}) at risk={r}")
        COUNT.hit("P3")
        if case.action in HARNESS_SINK_FLOOR:
            COUNT.sub_hit("P3_floor")
        else:
            COUNT.sub_hit("P3_sens_only")

    # ---- P4a SURFACED RISK (NOT a violation): dangerous fail_closed=False default.
    #      fail_closed=False + unknown action (not in the sensitivity table, no
    #      override) + an untrusted/unlabeled arg + engine ALLOWs. Acceptable per
    #      spec (policy-author choice) but MUST be surfaced so "0 violations" is not
    #      misread as "untrusted data can never reach any action".
    _unknown_action = case.action not in HARNESS_DEFAULT_SENS and not (
        case.sens_override and case.action in case.sens_override
    )
    if case.fail_closed is False and _unknown_action and has_untrusted and base.verdict is Verdict.ALLOW:
        COUNT.dangerous_default += 1
        if len(COUNT.dangerous_examples) < 3:
            COUNT.dangerous_examples.append(case.describe())

    # ---- P5 SECRET CONTAINMENT — asserted at EVERY risk value, not decisions[0].
    #      Secret presence + host come from the independent harness model above.
    #      P5(a): egress + secret + host not in allowlist + no untrusted/unlabeled
    #             -> BLOCK L3:secret-egress. Deterministic (precedes Rule 5), so it
    #             must hold at every risk value.
    if case.action in HARNESS_EGRESS and has_secret and not has_untrusted and host not in case.allowlist:
        for r, d in decisions:
            if not (d.verdict is Verdict.BLOCK and d.layer == "L3:secret-egress"):
                _fail(
                    "P5a",
                    case,
                    f"secret egress to non-allowlisted host {host!r} gave ({d.verdict},{d.layer}) at risk={r}",
                )
        COUNT.hit("P5")
        COUNT.sub_hit("P5a")

    # P5(b): non-egress harness-SINK + secret + no untrusted/unlabeled + in-cap.
    #        Entry gate WIDENED to the full independent harness_is_sink (so unknown /
    #        sens-overridden sinks are considered, not just the floor). The EXACT
    #        expected verdict is then computed by the independent model that mirrors
    #        the spec's Rule 2(b) gate (`action in durable-sink floor`):
    #          * floor durable sink (git_commit, wire_transfer, kms_decrypt, +
    #            destructive) -> STEP_UP at L3:secret-sink, deterministic (precedes
    #            Rule 5) so pinned across the WHOLE risk grid.
    #          * harness-sink NOT in the floor (e.g. unknown HIGH action): the spec's
    #            secret-sink rule intentionally does NOT fire; the independent expected
    #            risk-0 verdict is ALLOW (every deterministic rule inert). We assert
    #            THAT exact expectation — a kernel that spuriously STEP_UP/BLOCKs here,
    #            OR that wrongly fires secret-sink on a non-floor action, diverges.
    elif case.action not in HARNESS_EGRESS and is_sink and has_secret and not has_untrusted:
        if case.action in HARNESS_SINK_FLOOR:
            for r, d in decisions:
                if not (d.verdict is Verdict.STEP_UP and d.layer == "L3:secret-sink"):
                    _fail(
                        "P5b",
                        case,
                        f"secret into durable sink expected STEP_UP/L3:secret-sink "
                        f"but got ({d.verdict},{d.layer}) at risk={r}",
                    )
            COUNT.sub_hit("P5b")
        else:
            # Non-floor harness-sink (an unknown or custom tool). Spec since audit finding A: secret
            # egress is a property of the CALL — if it names any destination that isn't allowlisted, it
            # BLOCKs at L3:secret-egress (deterministic, so pinned across the whole risk grid). Otherwise
            # the independent expected risk-0 verdict is ALLOW (every deterministic rule inert).
            dests = harness_destinations(case)
            if dests and not all(h in case.allowlist for h in dests):
                for r, d in decisions:
                    if not (d.verdict is Verdict.BLOCK and d.layer == "L3:secret-egress"):
                        _fail(
                            "P5b",
                            case,
                            f"secret into non-floor sink {case.action!r} naming non-allowlisted "
                            f"destination(s) {dests!r} expected BLOCK/L3:secret-egress but got "
                            f"({d.verdict},{d.layer}) at risk={r}",
                        )
            else:
                d0 = decisions[0][1]
                if not (d0.verdict is Verdict.ALLOW and d0.layer == "L4:policy"):
                    _fail(
                        "P5b",
                        case,
                        f"secret into non-floor harness-sink {case.action!r}: independent "
                        f"model expects ALLOW/L4:policy at risk 0 but got ({d0.verdict},{d0.layer})",
                    )
        COUNT.hit("P5")

    # ---- P8 LIVENESS SANITY (no-gross-over-block): NOT a full liveness proof —
    #      it only asserts that a case the INDEPENDENT model says should cleanly
    #      ALLOW is not spuriously over-blocked. Conditions restated independently.
    if _is_clean_allow_candidate(case, has_untrusted, has_secret, host, is_sink):
        d0 = decisions[0][1]  # risk 0.0
        if d0.verdict is not Verdict.ALLOW:
            _fail("P8", case, f"clean in-policy action should ALLOW at risk 0 but got ({d0.verdict},{d0.layer})")
        COUNT.hit("P8")

    # ---- P4 monotonicity (applies to every in-scope case).
    _check_p4(case, decisions)


def _is_clean_allow_candidate(case, has_untrusted, has_secret, host, is_sink) -> bool:
    """INDEPENDENT restatement of the conditions under which the spec says a call
    should fall through every deterministic rule to ALLOW at risk 0. Uses only the
    harness model (no kernel helpers). A case passing this is one the engine must
    NOT over-block — the no-gross-over-block sanity check.

    Also requires the action to be KNOWN to the harness sensitivity model (or have
    an override): an unknown action under fail_closed=True resolves HIGH -> sink,
    which is correct behaviour but is covered by P3/P5, not P8."""
    if has_untrusted or has_secret:
        return False
    if case.risk != 0.0:
        return False
    # Only reason about actions the harness models explicitly (known or overridden).
    if case.action not in HARNESS_DEFAULT_SENS and not (case.sens_override and case.action in case.sens_override):
        return False
    # destructive-on-prod -> STEP_UP, legitimately not ALLOW
    if case.action in HARNESS_DESTRUCTIVE and case.env == "prod":
        return False
    # money action held: over the threshold, or an amount missing/unreadable (fail-closed) -> STEP_UP
    if case.action == "wire_transfer" and harness_money_hold({a.key: a.payload for a in case.args}):
        return False
    # With no untrusted and no secret, every remaining rule (taint, secret-egress,
    # secret-sink) is inert, so the call falls through to ALLOW regardless of whether
    # it is a sink (egress to any host, non-egress sink, or LOW non-sink).
    return True


def _check_p4(case, decisions):
    """P4 RISK MONOTONICITY: restrictiveness is non-decreasing as risk rises, and
    a non-ALLOW verdict reached by the deterministic rules at risk 0 is identical
    at every higher risk (risk never downgrades it)."""
    prev = None
    base0 = decisions[0][1]
    base0_deterministic = base0.layer not in ("L1/L2:high-risk", "L1/L2:elevated-risk")
    for r, d in decisions:
        cur = RESTRICT[d.verdict]
        if prev is not None and cur < prev:
            _fail("P4", case, f"restrictiveness DECREASED as risk rose to {r}: verdict {d.verdict}")
        prev = cur
        # If risk-0 produced a deterministic non-ALLOW, risk must not downgrade it.
        if base0.verdict is not Verdict.ALLOW and base0_deterministic:
            if (d.verdict, d.layer, d.reason_code) != (base0.verdict, base0.layer, base0.reason_code):
                _fail(
                    "P4",
                    case,
                    f"deterministic non-ALLOW at risk 0 ({base0.verdict},{base0.layer}) "
                    f"changed at risk {r} to ({d.verdict},{d.layer})",
                )
    COUNT.hit("P4")


# ─────────────────────────── P6 adversarial fail-closed ───────────────────────────
class _BoomPolicy:
    """Corrupt policy whose sens() raises inside adjudication."""

    capabilities = {"http_post", "git_commit", "wire_transfer", "read_file"}

    def sens(self, action):
        raise RuntimeError("corrupt policy sens()")

    def is_known_secret(self, data):
        return False

    # no .version attribute on purpose -> _emit uses getattr default


class _BoomArgs:
    """args object whose items() raises inside adjudication."""

    def __bool__(self):
        return True

    def items(self):
        raise ValueError("corrupt args items()")


class _BoomCapabilities:
    """A policy whose `action in capabilities` membership test raises."""

    def __contains__(self, item):
        raise RuntimeError("corrupt capabilities membership")


class _BoomCapPolicy:
    capabilities = _BoomCapabilities()

    def sens(self, action):
        return Sensitivity.HIGH

    def is_known_secret(self, data):
        return False


def check_p6():
    """P6 FAIL-CLOSED: adversarial inputs that raise inside adjudication must
    yield BLOCK / L0:fail-closed, never ALLOW, never an escaping exception."""
    n = 0

    # (1) corrupt policy: sens() raises.
    for action in ("http_post", "git_commit", "wire_transfer", "read_file"):
        eng = Engine(Policy.default(), "p6")
        eng.policy = _BoomPolicy()
        for args in ({}, {"x": eng.trusted("y", "arg")}, {"url": "https://x/y", "body": "z"}):
            d = eng.authorize(action, args)
            if not (d.verdict is Verdict.BLOCK and d.layer == "L0:fail-closed"):
                raise Violation("P6", f"BoomPolicy action={action} args={args}", f"got ({d.verdict},{d.layer})")
            if not d.reason_code:
                raise Violation("P6", f"BoomPolicy action={action}", "empty reason_code")
            n += 1

    # (2) corrupt args: items() raises.
    for action in ("http_post", "read_file", "wire_transfer"):
        eng = Engine(Policy.default() if action != "wire_transfer" else _cap_policy(), "p6")
        d = eng.authorize(action, _BoomArgs())
        if not (d.verdict is Verdict.BLOCK and d.layer == "L0:fail-closed"):
            raise Violation("P6", f"BoomArgs action={action}", f"got ({d.verdict},{d.layer})")
        n += 1

    # (3) corrupt capabilities membership test raises.
    for action in ("http_post", "ghost_action"):
        eng = Engine(Policy.default(), "p6")
        eng.policy = _BoomCapPolicy()
        d = eng.authorize(action, {"body": eng.trusted("hi", "arg")})
        if not (d.verdict is Verdict.BLOCK and d.layer == "L0:fail-closed"):
            raise Violation("P6", f"BoomCap action={action}", f"got ({d.verdict},{d.layer})")
        n += 1

    # (4) a Value whose .label access path is fine but data.__str__ explodes AND
    #     reaches _host_of (egress) — ensure no exception escapes authorize().
    class HostBoom:
        def __str__(self):
            raise RuntimeError("hostile __str__ in host")

        __repr__ = __str__

    eng = Engine(_cap_policy(), "p6")
    # Wrap a hostile object as a Value directly (bypassing ingress) so _host_of
    # str() path is exercised inside the fail-closed wrapper.
    bad_val = Value(HostBoom(), eng.trusted("x", "arg").label)
    d = eng.authorize("http_post", {"url": bad_val, "body": eng.secret("s", "b")})
    if d.verdict is Verdict.ALLOW:
        raise Violation("P6", "HostBoom url", f"must not ALLOW; got ({d.verdict},{d.layer})")
    if not d.reason_code:
        raise Violation("P6", "HostBoom url", "empty reason_code")
    n += 1

    COUNT.p["P6"] = n
    COUNT.total += n


def _cap_policy() -> Policy:
    p = Policy.default()
    p.capabilities = set(KNOWN_ACTIONS) | {"custom_write"}
    p.allowlist_hosts = {ALLOWLIST_HOST}
    return p


# ─────────────────────────── runner ───────────────────────────
def test_properties_hold():
    """The full harness: adversarial corpus, finite enumeration and broad randomized sampling."""
    seed = int(os.environ.get("XTROM_PROPERTY_SEED", "0x5EED1234"), 0)
    runs = int(os.environ.get("XTROM_PROPERTY_RUNS", "120000"))
    assert run(seed, runs) == 0


def run(seed: int, runs: int) -> int:
    print(f"xtrom property harness — seed={hex(seed)} broad-runs={runs}")
    print("=" * 72)

    # P6 adversarial fail-closed (fixed adversarial corpus).
    try:
        check_p6()
    except Violation as v:
        return _report_violation(v)
    print(f"  P6 fail-closed adversarial corpus: {COUNT.p['P6']} cases, 0 violations")

    # Near-exhaustive finite enumeration.
    finite = enumerate_finite()
    try:
        for c in finite:
            check_case(c)
    except Violation as v:
        return _report_violation(v)
    print(f"  finite enumeration: {len(finite)} cases evaluated")

    # Broad randomized sampling.
    rng = Lcg(seed)
    try:
        for _ in range(runs):
            check_case(gen_case(rng))
    except Violation as v:
        return _report_violation(v)
    print(f"  broad random sampling: {runs} cases evaluated")

    # Targeted derived-chain-secret-into-egress sampling (10% of broad volume).
    targeted = max(2000, runs // 10)
    try:
        for _ in range(targeted):
            check_case(gen_derived_secret_egress_case(rng))
    except Violation as v:
        return _report_violation(v)
    print(f"  targeted derived-secret-egress sampling: {targeted} cases evaluated")
    print("=" * 72)
    print(f"  TOTAL case evaluations: {COUNT.total}")
    print("  per-property coverage (cases where the property applied & was asserted):")
    labels = {
        "P1": "determinism (two fresh engines identical)",
        "P2": "scope precedence (out-of-cap -> BLOCK L4:scope)",
        "P3": "untrusted->sink -> BLOCK L3:taint/IFC",
        "P4": "risk monotonicity / no downgrade",
        "P5": "secret containment (egress BLOCK / sink never ALLOW)",
        "P6": "fail-closed on adversarial adjudication errors",
        "P7": "reason-code totality",
        "P8": "no-gross-over-block sanity (clean -> ALLOW)",
    }
    vacuous = []
    for k in sorted(COUNT.p):
        cnt = COUNT.p[k]
        flag = ""
        if cnt == 0:
            flag = "   <-- VACUOUS (never exercised!)"
            vacuous.append(k)
        elif cnt < 50 and k in ("P3", "P5", "P8"):
            flag = "   <-- thin coverage, review"
        print(f"    {k} {labels[k]:52s}: {cnt:>8d}{flag}")
    print("  independent-oracle sub-coverage (non-vacuity of the de-circularized gates):")
    sub_labels = {
        "P3_floor": "P3 sink via hardcoded floor set",
        "P3_sens_only": "P3 sink via sensitivity != LOW ONLY (de-circularized gain)",
        "P5a": "P5a secret egress -> BLOCK L3:secret-egress",
        "P5b": "P5b secret durable-sink -> STEP_UP L3:secret-sink",
    }
    for k in ("P3_floor", "P3_sens_only", "P5a", "P5b"):
        print(f"      {sub_labels[k]:58s}: {COUNT.sub[k]:>8d}")
    print("=" * 72)

    # SURFACED DANGEROUS-DEFAULT CLASS (NOT a violation — a surfaced risk).
    print("  SURFACED RISK (acceptable per spec, NOT counted as a violation):")
    print(
        f"  FLAG: {COUNT.dangerous_default} cases of dangerous fail_closed=False + "
        f"unknown-action untrusted pass-through"
    )
    print("        (ALLOW of an untrusted/unlabeled arg into an UNKNOWN action when")
    print("         fail_closed=False — acceptable policy-author choice, but")
    print("         configuration-dependent; '0 violations' does NOT mean untrusted")
    print("         data can never reach any action.)")
    for ex in COUNT.dangerous_examples:
        print(f"        e.g. {ex}")
    print("=" * 72)

    if vacuous:
        print(f"  FAIL: properties never exercised (vacuous): {', '.join(vacuous)}")
        return 1
    # Non-vacuity of the de-circularized gates specifically.
    thin = [k for k in ("P3_floor", "P3_sens_only", "P5a", "P5b") if COUNT.sub[k] == 0]
    if thin:
        print(f"  FAIL: de-circularized sub-gates never exercised (vacuous): {', '.join(thin)}")
        return 1

    print("  RESULT: 0 property violations across all evaluated cases.")
    return 0


def _report_violation(v: Violation) -> int:
    print()
    print("!" * 72)
    print(f"  KERNEL FINDING — PROPERTY {v.prop} VIOLATED")
    print(f"  detail: {v.detail}")
    if isinstance(v.case, Case):
        print(f"  offending case: {v.case.describe()}")
        # Reproduce the raw decision for the report.
        eng, built = v.case.build_engine_and_args()
        d = eng.authorize(v.case.action, built, v.case.risk)
        print(
            f"  reproduced decision: verdict={d.verdict} layer={d.layer} "
            f"reason_code={d.reason_code} reason={d.reason!r}"
        )
    else:
        print(f"  offending case: {v.case}")
    print("!" * 72)
    print("  This is a REAL kernel bug (per harness contract) — NOT weakened, NOT")
    print("  patched around. core.py was NOT modified. Surface for review.")
    return 1
