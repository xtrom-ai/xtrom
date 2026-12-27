"""
Xtrom SDK — developer-facing middleware over the enforcement engine.

Wrap your agent's tools with `@session.guard()`. The SDK:
  • labels the outputs of *source* tools (files, web, MCP, tool results) as UNTRUSTED,
  • propagates that taint across subsequent tool calls (containment-based provenance),
  • adjudicates every guarded call via the engine (ALLOW / STEP_UP / BLOCK),
  • supports MONITOR mode (observe, don't block) for safe rollout,
  • inspects every tool RESULT (secrets, PII, injected instructions, hidden unicode) and reports
    the flags with the decision — flags only, never content,
  • applies SESSION (context) taint by default: once a source tool returns untrusted content,
    later sink calls whose args are not provably derived from it still need approval
    (STEP_UP), closing paraphrase/summarize laundering. Session taint lasts for the whole
    Session: `new_task()` does not clear it, so a reworded copy can't be laundered across a task
    boundary. A genuinely fresh conversation is a new Session.

This is the ergonomic, in-process form. The Go gateway (xtrom-gateway) is the
framework-agnostic inline version; both call the same engine guarantee.
"""

from __future__ import annotations

import collections
import dataclasses
import functools
import hashlib
import inspect
import json
import time
import uuid
import warnings
from collections.abc import Callable

from xtrom import allowances as _allowances

try:
    from xtrom.steer import steer_for as _steer_for
except ImportError:  # an older engine has no remedies to give

    def _steer_for(_decision):  # type: ignore[misc]
        return None


from xtrom.core import (
    PLAN_CHOICES_MAX,
    Engine,
    Label,
    PlanStep,
    Policy,
    Trust,
    Value,
    Verdict,
    extract_choices,
    extract_links,
    is_read_only,
    looks_like_secret,
    plan_matches,
)

# Never loosened by monitor (docs/design/WORKSPACE-MODE.md): containment, and cloud metadata / link-local
# destinations, an attack control.
_HELD_CODES = ("workspace.stopped", "agent.quarantined", "agent.held", "egress.cloud_metadata")

try:
    from xtrom.core import inspect_result as _inspect_result
except ImportError:  # an older engine: results are still tainted, just not inspected
    _inspect_result = None  # type: ignore[assignment]

# Result flags that mean "this output speaks to the model": they taint the session even when the
# tool wasn't declared a source (a local file or a DB row can carry an injection too). A truncated
# result also taints, because its unscanned tail must not become a padding bypass (parity with TS).
_STEERING_FLAGS = frozenset({"instruction", "hidden_unicode", "truncated"})


class BlockedError(Exception):
    """Raised in enforce mode when the engine BLOCKs a tool call. `steer` is what the agent should do next after a
    value-lineage refusal ({"steer", "remedies", "next_step"}, docs/design/VALUE-LINEAGE.md), else None."""

    def __init__(self, decision):
        self.decision = decision
        self.steer = _steer_for(decision)
        msg = f"BLOCKED [{decision.layer}] {decision.action}: {decision.reason}"
        if self.steer:
            msg = msg.rstrip(" ") + ("" if msg.rstrip(" ").endswith((".", "!", "?", ")")) else ".")
            msg += " Next: " + self.steer["next_step"]
        super().__init__(msg)

    @property
    def next_step(self) -> str:
        """What the agent should do next after a value-lineage refusal ("" otherwise)."""
        return str(self.steer["next_step"]) if self.steer else ""


class StepUpRequired(Exception):
    """Raised in enforce mode when a call needs human approval and none was granted."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(f"STEP-UP required for {decision.action}: {decision.reason}")


_CONTAINERS = (list, tuple, set, frozenset, dict)
_MAX_DEPTH = 32
_MAX_LEAVES = 10_000


def _leaves(value) -> list | None:
    """The scalar values inside a list, tuple, set or dict (an object's values, not its keys: keys are the
    argument's shape, and a short one like "to" is in almost any output), or None past the depth or size bounds."""
    out: list = []
    stack: list[tuple[object, int]] = [(value, 0)]
    seen = 0
    while stack:
        x, depth = stack.pop()
        if isinstance(x, _CONTAINERS):
            if depth >= _MAX_DEPTH:
                return None
            items = list(x.values()) if isinstance(x, dict) else list(x)
            seen += len(items)
            if seen > _MAX_LEAVES:
                return None
            stack.extend((y, depth + 1) for y in items)
        else:
            out.append(x)
    return out


def _typed_fields(value) -> frozenset[str]:
    """The whole scalar fields of a structured output (an object or list, or JSON text of one), lower-case."""
    v = value
    if isinstance(v, (bytes, bytearray)):
        v = v.decode("utf-8", "replace")
    if isinstance(v, str):
        t = v.strip()
        if not t.startswith(("[", "{")):
            return frozenset()
        try:
            v = json.loads(t)
        except ValueError:
            return frozenset()
    if not isinstance(v, _CONTAINERS):
        return frozenset()
    return frozenset(str(x).strip().lower() for x in (_leaves(v) or []) if x is not None and str(x).strip())


def _whole_word(v: str, text: str) -> bool:
    """`v` occurs in `text` with no letter or digit on either side."""
    i = text.find(v)
    while i != -1:
        before = text[i - 1] if i > 0 else " "
        after = text[i + len(v)] if i + len(v) < len(text) else " "
        if not before.isalnum() and not after.isalnum():
            return True
        i = text.find(v, i + 1)
    return False


def _jsonable(o):
    return sorted(o, key=str) if isinstance(o, (set, frozenset)) else str(o)


class _TaintTracker:
    """Practical cross-call provenance: records source-tool outputs and propagates
    taint by content containment (an untrusted value flowing into a later arg taints it).
    The deterministic Value-lattice lives in the engine; this bridges plain Python values.

    `known_secret` is the engine's authoritative secret check (registered fingerprints and minted
    secrets). The regex alone misses low-entropy credentials, so both are consulted, as in the TS SDK."""

    # Bounded, oldest evicted first, so a long-running agent neither leaks memory nor slows every call.
    # Evicting is safe: session (context) taint is kept separately and never evicted, so a call that uses
    # forgotten content is still held for approval (context taint) rather than allowed.
    MAX_ENTRIES = 1024
    MAX_CHARS = 8 * 1024 * 1024
    # Values this short appear in almost any text: they are traced as whole words, never as substrings.
    SHORT = 3

    def __init__(self, known_secret: Callable[[object], bool] = lambda _v: False) -> None:
        # Per output: its text, its label, its lower-case text, its whole typed fields, and whether it was read from
        # a source the user's request named (docs/design/VALUE-LINEAGE.md).
        self._recorded: collections.deque[tuple[str, Label, str, frozenset[str], bool]] = collections.deque()
        self._chars = 0
        self._known_secret = known_secret
        self.request = ""  # the user's request, lower-case: values in it have lineage "user"

    def _is_secret(self, value, s: str) -> bool:
        if isinstance(value, _CONTAINERS):
            # Judged as JSON, so each value inside is checked on its own (core.looks_like_secret reads JSON).
            s = json.dumps(value, default=_jsonable, ensure_ascii=False)
            leaves = _leaves(value) or []
            if any(self._known_secret(x) for x in leaves):
                return True
        return looks_like_secret(s) or self._known_secret(value)

    def record(self, value, trust: Trust, origin: str, named: bool = False) -> None:
        s = str(value)
        if not s:
            return
        typed = _typed_fields(value) if trust is Trust.UNTRUSTED else frozenset()
        self._recorded.append((s, Label(trust, self._is_secret(value, s), origin), s.lower(), typed, named))
        self._chars += len(s)
        while len(self._recorded) > self.MAX_ENTRIES or (self._chars > self.MAX_CHARS and len(self._recorded) > 1):
            old = self._recorded.popleft()[0]
            self._chars -= len(old)

    def _found(self, v: str, low: str) -> bool:
        if len(v) >= self.SHORT:
            return v in low
        return _whole_word(v, low)

    def lineage(self, texts: list[str]) -> str:
        """The least trusted lineage among the values in `texts` that some untrusted output carries. A value from
        the request is "user"; from a source the request named, "delegated"; a whole typed field a tool returned,
        "typed"; anything else copied from untrusted output, "free". Unprovable reads as "free" (fail closed)."""
        rank = {"user": 0, "delegated": 1, "typed": 2, "free": 3}
        worst = None
        for raw in texts:
            v = raw.strip().lower()
            if not v:
                continue
            untrusted = [r for r in self._recorded if r[1].trust is Trust.UNTRUSTED and self._found(v, r[2])]
            typed = any(v in r[3] for r in self._recorded if r[1].trust is Trust.UNTRUSTED)
            if not untrusted and not typed:
                continue  # not derived from untrusted output: no lineage to report for this value
            # A whole-word match only: "1234" inside "1234 Elm Street" is not the user giving a password.
            if _whole_word(v, self.request):
                lin = "user"
            elif any(r[4] for r in untrusted):
                lin = "delegated"
            elif typed:
                lin = "typed"
            else:
                lin = "free"
            worst = lin if worst is None or rank[lin] > rank[worst] else worst
        return worst or "free"

    def free_links(self, texts: list[str]) -> tuple[str, ...]:
        """Hosts of links in `texts` that were copied from free untrusted text (not from the request, not from a
        source the request named)."""
        out: list[str] = []
        free = [r[2] for r in self._recorded if r[1].trust is Trust.UNTRUSTED and not r[4]]
        if not free:
            return ()
        for t in texts:
            for host in extract_links(str(t)):
                if host not in out and host not in self.request and any(host in low for low in free):
                    out.append(host)
        return tuple(out)

    def label_for(self, value) -> Label:
        s = str(value)
        trust, secret, origin = Trust.TRUSTED, self._is_secret(value, s), "arg"
        # A list or object is derived from untrusted output when ANY value in it is: its str() as a whole never
        # appears in a tool's output, so ["eve@evil.example"] read from an injected message would pass as trusted.
        texts = [s]
        if isinstance(value, _CONTAINERS):
            leaves = _leaves(value)
            if leaves is None:  # deeper or larger than we read: anything recorded untrusted may be in it
                if any(r[1].trust is Trust.UNTRUSTED for r in self._recorded):
                    return Label(Trust.UNTRUSTED, secret, "arg:unbounded", lineage="free")
                leaves = []
            texts += [str(x) for x in leaves if x is not None and str(x)]
        for rs, lbl, *_ in self._recorded:
            if rs and any(rs in t or t in rs for t in texts):  # derived-from relationship
                if lbl.trust is Trust.UNTRUSTED:
                    trust, origin = Trust.UNTRUSTED, lbl.origin
                if lbl.is_secret:
                    secret = True
        links = self.free_links(texts)
        if trust is Trust.UNTRUSTED:
            return Label(trust, secret, origin, lineage=self.lineage(texts[1:] or texts), links=links)
        return Label(trust, secret, origin, links=links)


def _named_arguments(sig: inspect.Signature, arguments: dict) -> dict:
    """The call's arguments as the engine must see them: one entry per value, by name.

    `**kwargs` is spread into its own keys and `*args` becomes `<name>_0`, `<name>_1`, ... Bound as-is, a tool
    written `def wire_transfer(**kwargs)` reached the engine as ONE argument named `kwargs` holding a dict, so the
    rules that read arguments by name (the transfer hold on `amount`, destination and allowlist checks on `url`,
    `to`, `iban` ...) never saw them and a large transfer ran without a person. A spread key that collides with a
    named parameter is refused (TypeError, so the call fails closed), never silently overwritten."""
    out: dict = {}
    spread: dict = {}
    for name, value in arguments.items():
        kind = sig.parameters[name].kind if name in sig.parameters else None
        if kind is inspect.Parameter.VAR_KEYWORD and isinstance(value, dict):
            spread.update({str(k): v for k, v in value.items()})
        elif kind is inspect.Parameter.VAR_POSITIONAL and isinstance(value, tuple):
            spread.update({f"{name}_{i}": v for i, v in enumerate(value)})
        else:
            out[name] = value
    clash = set(spread) & set(out)
    if clash:
        raise TypeError(f"argument name(s) {sorted(clash)} given both as a parameter and in *args/**kwargs")
    out.update(spread)
    return out


class Session:
    """A guarded agent session. One per agent identity / run."""

    def __init__(
        self,
        identity: str,
        policy: Policy | None = None,
        mode: str = "enforce",
        on_step_up: Callable[..., bool] | None = None,
        audit_path: str | None = None,
        detector=None,
        control_plane_url: str | None = None,
        token: str | None = None,
        session_taint: bool = True,
        session_id: str | None = None,
        owner: str | None = None,
        device: str | None = None,
        client: str | None = None,
        allowances: list[dict] | None = None,
        inherit_approvals: bool | str = True,
        approval_ttl: int = 3600,
        clock: Callable[[], float] = time.time,
        plan: list[PlanStep] | None = None,
        memory=None,
        request: str | None = None,
    ):
        if mode not in ("enforce", "monitor"):
            raise ValueError("mode must be 'enforce' or 'monitor'")
        self._local_mode = mode
        # Memory provenance (docs/design/MEMORY-PROVENANCE.md): what this agent stores in memory is recorded
        # clean or tainted, and what it recalls is labelled by that record. Default: a private file per agent.
        self._memory = memory
        self.identity = identity
        self.session_id = session_id or "ses_" + uuid.uuid4().hex[:16]
        from .reporter import attribution

        # The human accountable for this run (who launched it, from which device/client). Explicit
        # args win, else XTROM_OWNER / XTROM_DEVICE / XTROM_CLIENT; never guessed from the OS.
        self.attribution = attribution(owner, device, client)
        self.session_taint = session_taint
        # Approvals that work (design/APPROVAL-ALLOWANCES.md): scoped approvals (e.g. from the control
        # plane's allowance bundle) let a held call run. An approval from on_step_up covers only what
        # the human saw: by default (inherit_approvals=True / "exact") an EXACT repeat of the approved
        # call (same tool, same arguments) for approval_ttl seconds. "destination" also covers different
        # content to the same destination; measured on AgentDojo, that lets an injection ride a
        # legitimate approval ("send Alice the summary" → "send Alice this link"), so it is opt-in.
        self.allowances: list[dict] = list(allowances or [])
        mode = "exact" if inherit_approvals is True else (inherit_approvals or "off")
        if mode not in ("exact", "destination", "off"):
            raise ValueError("inherit_approvals must be True/'exact', 'destination' or False")
        self.inherit_approvals = mode
        self._exact: dict[str, float] = {}  # exact-call key → expiry (approved calls in this session)
        self.approval_ttl = int(approval_ttl)
        self._spent: set[str] = set()
        # Allowance expiry is the only time-dependent input to a verdict. It is an explicit, injectable
        # input (default: the system clock) so a decision is a pure function of what it was given.
        self._clock = clock
        # Plan-then-execute: steps written from the user's request alone (never from tool output). A call
        # matching an unused step may carry untrusted data in its slots without being held; each step is
        # used once, so an injection can't reuse a step the user's task already completed.
        self._plan: list[PlanStep] = list(plan or [])
        self._plan_used: set[int] = set()
        # A plan, once given (even empty), declares every write action the request implies: untrusted content may
        # fill values in, never add an action (docs/design/VALUE-LINEAGE.md). No plan: the rule doesn't apply.
        self._plan_declared = plan is not None
        # List choices seen this session (tool → field → values), recorded only for tools a live plan names as a
        # source (docs/design/GATEWAY-PLANS.md). Kept across set_plan(): they are what the session has seen.
        self._choices: dict[str, dict[str, set[str]]] = {}
        self._context_origin: str | None = None  # first untrusted ingress of the current task
        self.context_flags: set[str] = set()  # result flags of everything ingested this session
        self.engine = Engine(policy or Policy.default(), identity=identity, audit_path=audit_path)
        self._tracker = _TaintTracker(self.engine._known_secret)
        if request:
            self.set_request(request)
        self._on_step_up = on_step_up
        self._detector = detector  # duck-typed: any object with .score(text).score
        self._risk = 0.0  # session risk from probabilistic detection (L0–L2)
        self.decisions: list = []  # every adjudication, for observability / monitor mode
        self.degraded = False  # True if the advisory detector has failed (deterministic layers unaffected)
        self.detect_failures = 0  # count of detector errors — surface to telemetry/health
        # Optional control-plane reporting: when a URL + enrollment token are given, ship scrubbed
        # decision METADATA to the control plane so the tenant sees them in the console. Fail-safe:
        # a background reporter that never blocks/breaks enforcement.
        self._reporter = None
        if control_plane_url and token:
            from .reporter import DecisionReporter

            self._reporter = DecisionReporter(control_plane_url, token)
            self._reporter.attach_policy(lambda: self.engine.policy)

    @property
    def mode(self) -> str:
        """The mode this session enforces in now: the workspace mode when the control plane has said one
        (it wins, both ways; monitor only while fresh and unexpired), else the `mode` given in code."""
        return self.mode_and_source()[0]

    @mode.setter
    def mode(self, value: str) -> None:
        if value not in ("enforce", "monitor"):
            raise ValueError("mode must be 'enforce' or 'monitor'")
        self._local_mode = value

    def mode_and_source(self) -> tuple[str, str]:
        from .workspace import resolve

        source = getattr(self._reporter, "workspace_mode", None)  # a custom reporter may not carry it
        wm, at = source() if callable(source) else (None, None)
        return resolve(self._local_mode, wm, at, self._clock())

    @property
    def context_tainted(self) -> bool:
        return self.session_taint and self._context_origin is not None

    def mark_untrusted(self, value, origin: str = "external") -> None:
        """Manually tag data brought in from an untrusted source."""
        self._tracker.record(value, Trust.UNTRUSTED, origin)
        self._context_origin = self._context_origin or origin

    def set_request(self, text: str) -> None:
        """The user's request for this task. Values the agent takes from it have lineage "user", and a read whose
        arguments name something in it (a file, a sender) is a source the user pointed at (VALUE-LINEAGE.md)."""
        self._tracker.request = str(text or "").lower()

    def set_plan(self, steps: list[PlanStep], request: str | None = None) -> None:
        """Replace the plan (e.g. for a new user request). Steps must come from the user's request and a
        planner that never saw tool output; never build a plan from tool results. Every write the request implies
        needs a step: one whose destination the planner can't know yet is a step with `open` arguments."""
        self._plan, self._plan_used = list(steps or []), set()
        self._plan_declared = True
        if request is not None:
            self.set_request(request)

    @property
    def plan_actions(self) -> frozenset[str] | None:
        """Every action the plan declares, or None when the session has no plan."""
        return frozenset(step.action for step in self._plan) if self._plan_declared else None

    def _named_source(self, action: str, named_args: dict) -> bool:
        """A read whose arguments name something in the user's request: "pay the bill in bill-december.txt"."""
        req = self._tracker.request
        if not req or not is_read_only(self.engine.policy, action):
            return False
        for v in named_args.values():
            leaves = _leaves(v) if isinstance(v, _CONTAINERS) else [v]
            for x in leaves or []:
                t = str(x).strip().lower() if x is not None else ""
                if len(t) >= _TaintTracker.SHORT and _whole_word(t, req):
                    return True
        return False

    def _plan_step_for(self, action: str, args: dict):
        for i, step in enumerate(self._plan):
            if i not in self._plan_used and plan_matches(step, action, args, self._choices, self.engine.policy):
                return i, step
        return None, None

    def _record_choices(self, action: str, result) -> None:
        """Remember the list elements `action` returned, for every live plan step that may choose from it."""
        for i, step in enumerate(self._plan):
            if i in self._plan_used:
                continue
            for src in (getattr(step, "choose_from", None) or {}).values():
                if isinstance(src, dict) and src.get("tool") == action:
                    fld = str(src.get("field", ""))
                    have = self._choices.setdefault(action, {}).setdefault(fld, set())
                    for v in extract_choices(result, fld):
                        if len(have) >= PLAN_CHOICES_MAX:
                            break
                        have.add(v)

    def new_task(self) -> None:
        """Mark the start of a new user task. Session taint and the ingested-content flags are KEPT:
        the model can carry a reworded copy of earlier untrusted content into the next task, so
        clearing here would let it reach a sink unapproved. Context taint only ever holds sinks
        (reads are unaffected). For a genuinely fresh conversation, create a new Session."""

    def guard(self, source: bool = False, origin: str | None = None) -> Callable:
        """Decorator. `source=True` marks the tool's OUTPUT as untrusted provenance
        (e.g. read_file, http_fetch, mcp_call) so it taints downstream actions."""

        def deco(func: Callable) -> Callable:
            action = func.__name__
            sig = inspect.signature(func)
            if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()):
                # Positional *args reach the engine as args_0, args_1, ...: secrets, taint and URLs in them are still
                # checked, but a rule that reads an argument by name (the transfer hold on `amount`, destination
                # checks on `to`/`iban`) cannot find it. Refused where it is defined (fail closed): a tool that takes
                # ONLY *args (no named parameter, no **kwargs), so no rule could ever read it by name, and a tool that
                # moves money with no named `amount` and no **kwargs, whose transfer hold could never apply. A tool
                # with named parameters as well warns once.
                from xtrom.core import is_amount_arg, sink_class

                params = list(sig.parameters.values())
                amount_visible = any(is_amount_arg(n, self.engine.policy.amount_args) for n in sig.parameters) or any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in params
                )
                if sink_class(action, self.engine.policy) == "financial" and not amount_visible:
                    raise TypeError(
                        f"xtrom: tool {action!r} moves money and takes *args, so the transfer hold can't read its "
                        "amount. Give it named parameters (e.g. def wire_transfer(iban, amount))."
                    )
                if all(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params):
                    raise TypeError(
                        f"xtrom: tool {action!r} takes only *args, so rules that read arguments by name (amount, to, "
                        "iban, url) could never see them. Give it named parameters (e.g. def http_post(url, body)), "
                        "or **kwargs."
                    )
                warnings.warn(
                    f"xtrom: tool {action!r} takes *args; rules that read arguments by name (amount, to, iban, url) "
                    "can't see positional values. Give the tool named parameters.",
                    stacklevel=2,
                )

            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                named = _named_arguments(sig, bound.arguments)
                arg_values = {name: Value(val, self._tracker.label_for(val)) for name, val in named.items()}
                # SESSION taint applies to every call, source tools included. `source=True` says where
                # a tool's OUTPUT goes, not what the tool can DO: a dual-use tool (execute_sql, an MCP
                # call) can read and write, and a reworded write through it must not slip past. The
                # engine already ignores context taint for non-sinks (read-only, LOW sensitivity), and
                # exempts read-only fetches to allowlisted hosts; Policy.context_taint_exempt is the
                # explicit, auditable opt-out (e.g. browsing agents).
                context = self.context_tainted
                # full pipeline in one call: probabilistic risk (L0–L2) + deterministic (L3/L4)
                step_i, step = self._plan_step_for(action, arg_values)
                decision = self.engine.authorize(
                    action,
                    arg_values,
                    risk=self._risk,
                    context_tainted=context,
                    plan_step=step,
                    plan_choices=self._choices,
                    plan_actions=self.plan_actions,
                )
                decision = self._apply_hold(decision)
                # The identity of the exact call the person is asked about, taken before they are asked.
                call_key = self._call_key(action, named)
                if decision.verdict is Verdict.STEP_UP:
                    decision = self._apply_allowance(decision, call_key)
                self.decisions.append(decision)

                approved = None
                if decision.verdict is Verdict.STEP_UP:
                    approved = bool(self._on_step_up(decision)) if self._on_step_up else False
                    if approved and self._call_key(action, named) != call_key:
                        # The call changed while it waited (an argument object was mutated): the person approved a
                        # different call. It does not run (docs/design/APPROVAL-INTEGRITY.md, "approve A, run B").
                        decision = dataclasses.replace(
                            decision,
                            verdict=Verdict.BLOCK,
                            layer="L4:approval",
                            reason="the call changed after it was approved",
                            reason_code="approval.changed",
                        )
                        self.decisions[-1] = decision
                        approved = None
                    elif approved and self._apply_hold(decision).verdict is Verdict.BLOCK:
                        # The agent was quarantined, or every agent stopped, while the call waited for its answer.
                        decision = self._apply_hold(decision)
                        self.decisions[-1] = decision
                        approved = None
                    elif approved:
                        self._inherit(decision, call_key)
                prior_flags = tuple(self.context_flags)
                # A quarantine or SOC hold is enforced in monitor mode too.
                mode = "enforce" if decision.reason_code in _HELD_CODES else self.mode
                runs = not (
                    mode == "enforce"
                    and (decision.verdict is Verdict.BLOCK or (decision.verdict is Verdict.STEP_UP and not approved))
                )
                if not runs:
                    self._report(decision, approved, source, prior_flags, None)
                    if decision.verdict is Verdict.BLOCK:
                        raise BlockedError(decision)
                    raise StepUpRequired(decision)

                if step_i is not None and getattr(decision, "planned", False):
                    self._plan_used.add(step_i)  # a planned step runs once
                # The call runs: its decision is reported once, AFTER the result is inspected, so a
                # single evidence event carries the decision and what the call returned.
                try:
                    result = func(*args, **kwargs)
                except BaseException:
                    self._report(decision, approved, source, prior_flags, None)
                    raise
                self._record_choices(action, result)
                self._memory_write(action, named, arg_values)
                recalled_untrusted = self._memory_recall_untrusted(action, result)
                inspection = self._ingest_result(
                    result,
                    source or recalled_untrusted,
                    "memory" if recalled_untrusted else (origin or f"tool:{action}"),
                    named_source=self._named_source(action, named),
                )
                self._report(decision, approved, source, prior_flags, inspection)
                return result

            return wrapper

        return deco

    def _apply_hold(self, d):
        """The workspace's quarantine (refuse every call) or SOC hold (every call waits for a person), from the
        directive the control plane returns (design/CONTAINMENT-ENFORCEMENT.md)."""
        from .workspace import held_as

        source = getattr(self._reporter, "workspace_mode", None)
        wm, _at = source() if callable(source) else (None, None)
        how = held_as(wm, self.identity, self._clock())
        if how == "stopped":
            return dataclasses.replace(
                d,
                verdict=Verdict.BLOCK,
                layer="L0:stopped",
                reason="every agent in this workspace is stopped",
                reason_code="workspace.stopped",
            )
        if how == "block":
            return dataclasses.replace(
                d,
                verdict=Verdict.BLOCK,
                layer="L0:quarantine",
                reason="the agent is quarantined",
                reason_code="agent.quarantined",
            )
        if how == "hold" and d.verdict is Verdict.ALLOW:
            return dataclasses.replace(
                d,
                verdict=Verdict.STEP_UP,
                layer="L0:quarantine",
                reason="the agent is held by the SOC: every call waits for a person",
                reason_code="agent.held",
            )
        return d

    def _hold(self, d) -> dict:
        # Destination key: every destination the call names (to_fp), so an approval for one recipient
        # never covers another address at the same domain.
        return {
            "action": d.action,
            "reason_code": d.reason_code,
            "dest_fp": (d.target or {}).get("to_fp", ""),
            "session_id": self.session_id,
            "tainted": d.tainted,
            "context_tainted": d.context_tainted,
            "call_only": bool(getattr(d, "call_only", False)),
        }

    @staticmethod
    def _call_key(action: str, arguments: dict) -> str:
        """Identity of an exact call (tool + arguments), kept in memory only."""
        raw = json.dumps([action, {k: repr(v) for k, v in sorted(arguments.items())}], sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()

    def _apply_allowance(self, d, call_key: str = ""):
        """A held call that a live allowance covers runs, recorded as approved by that allowance."""
        exp = self._exact.get(call_key)
        if exp is not None and exp > self._clock():
            return dataclasses.replace(
                d,
                verdict=Verdict.ALLOW,
                layer=_allowances.LAYER,
                reason="exact repeat of a call approved in this session",
                reason_code=_allowances.REASON_CODE,
            )
        a = _allowances.match(self.allowances, self._hold(d), self._clock(), self._spent)
        if a is None:
            return d
        if a.get("scope") == "call":
            self._spent.add(a["id"])
        return dataclasses.replace(
            d,
            verdict=Verdict.ALLOW,
            layer=_allowances.LAYER,
            reason=f"covered by approval {a['id']} ({a['scope']})",
            reason_code=_allowances.REASON_CODE,
        )

    def _inherit(self, d, call_key: str = "") -> None:
        """After a human approves a hold, cover what they saw: exact repeats of that call ("exact"), or,
        opted in, any call with the same tool, destination and same-or-cleaner data ("destination",
        never without a destination). For approval_ttl seconds, this session only."""
        if self.inherit_approvals == "off" or d.reason_code not in _allowances.COVERABLE:
            return
        if self.inherit_approvals == "exact":
            if call_key:
                self._exact[call_key] = self._clock() + self.approval_ttl
            return
        h = self._hold(d)
        if h["call_only"]:  # the person saw one value; only its exact repeat is covered
            if call_key:
                self._exact[call_key] = self._clock() + self.approval_ttl
            return
        if not h["dest_fp"] or "session" not in _allowances.COVERABLE.get(d.reason_code, ()):
            return
        self.allowances.append(
            {
                "id": f"local_{len(self.allowances) + 1}",
                "action": d.action,
                "scope": "session",
                "dest_fp": h["dest_fp"],
                "data": _allowances.data_condition(h),
                "session_id": self.session_id,
                "expires_at": self._clock() + self.approval_ttl,
            }
        )

    def _report(self, decision, approved, source, context_flags, inspection) -> None:
        if self._reporter is None:  # best-effort, metadata-only, never blocks
            return
        try:
            from .reporter import decision_event

            self._reporter.report(
                decision_event(
                    self.identity,
                    decision,
                    session_id=self.session_id,
                    mode=self.mode,
                    approved=approved,
                    taint_source=source,
                    result=inspection,
                    context_flags=context_flags,
                    **self.attribution,
                )
            )
        except Exception:  # noqa: S110 — reporting never changes or fails the guarded call
            pass

    def _memory_store(self):
        if self._memory is None:
            from .memory_store import FileMemoryProvenance, default_path

            try:
                self._memory = FileMemoryProvenance(default_path(self.identity))
            except Exception:  # no usable home (containers, Lambda): keep provenance for this process only
                from xtrom.memory import MemoryProvenance

                self._memory = MemoryProvenance()
        return self._memory

    def _memory_write(self, action: str, arguments: dict, arg_values: dict) -> None:
        """A memory write that ran: remember whether what it stored was clean or carried untrusted data."""
        if action not in self.engine.policy.memory_write_actions:
            return
        tainted = self.context_tainted or any(v.label.trust is Trust.UNTRUSTED for v in arg_values.values())
        try:
            self._memory_store().record_write({k: v for k, v in arguments.items() if k not in ("self", "cls")}, tainted)
        except Exception:  # noqa: S110 — the tool already ran; unrecorded content reads as unknown (untrusted by default)
            pass

    def _memory_recall_untrusted(self, action: str, result) -> bool:
        """Recalled memory is untrusted if any of it was written tainted, or Xtrom never saw it written
        (the policy's memory_unknown); it then taints the session like any untrusted source."""
        if action not in self.engine.policy.memory_read_actions:
            return False
        try:
            return self._memory_store().trust_of(result, self.engine.policy.memory_unknown) is Trust.UNTRUSTED
        except Exception:  # could not be judged: fail closed
            return True

    def _ingest_result(self, result, source: bool, src_origin: str, named_source: bool = False):
        """Label a tool's output and fold its inspection into session state. Returns the
        ResultInspection (or None on an engine without inspection)."""
        inspection = None
        if _inspect_result is not None:
            inspection = _inspect_result(result)
            self.context_flags.update(inspection.flags)
        steering = inspection is not None and bool(_STEERING_FLAGS & set(inspection.flags))
        if source or steering:
            self._tracker.record(result, Trust.UNTRUSTED, src_origin, named=named_source)
            self._context_origin = self._context_origin or src_origin
            # run the probabilistic detector over freshly-ingested untrusted content;
            # elevate session risk so later actions get fused L1/L2 escalation.
            if self._detector is not None:
                try:
                    self._risk = max(self._risk, float(self._detector.score(str(result)).score))
                except Exception:
                    # detection is ADVISORY — never break the call path or fail open.
                    # The deterministic guarantee (L3/L4) is unaffected; we only lose the
                    # probabilistic escalation. Record it so health/telemetry can surface it.
                    self.detect_failures += 1
                    self.degraded = True
        elif inspection is not None and "secret" in inspection.flags:
            # A trusted tool returned a credential. An exfil firewall must catch BOTH verbatim and
            # laundered reuse, so two layers:
            #   • record it TRUSTED-secret so a VERBATIM copy at an egress arg hard-blocks (secret-egress);
            #   • taint the context so a PARAPHRASED / reformatted copy of the same secret is stepped-up
            #     at the next sink (Rule 2b). The engine ignores context taint for non-sink reads, so this
            #     only gates egress/writes — no friction on ordinary reads.
            self._tracker.record(result, Trust.TRUSTED, src_origin)
            self._context_origin = self._context_origin or src_origin
        return inspection
