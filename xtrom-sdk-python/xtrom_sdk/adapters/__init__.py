"""Framework adapters for guarding agent tool calls with an Xtrom Session.

The adapters are intentionally dependency-free: OpenAI/Anthropic payloads are
duck-typed dicts/objects, and LangChain/CrewAI tools are wrapped by interface
shape rather than imported base classes.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Mapping
from typing import Any

from xtrom.core import Verdict

from xtrom_sdk import BlockedError, StepUpRequired

__all__ = [
    "wrap_openai_tools",
    "wrap_anthropic_tools",
    "wrap_langchain_tool",
    "wrap_crewai_tool",
]


_MISSING = object()


def _get(obj: Any, key: str, default: Any = _MISSING) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default if default is not _MISSING else None)
    return getattr(obj, key, default if default is not _MISSING else None)


def _loads_args(raw: Any) -> dict:
    if raw in (None, ""):
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("tool arguments must decode to a JSON object")
        return parsed
    raise ValueError("tool arguments must be a dict or JSON object string")


def _jsonable(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    except Exception:  # noqa: BLE001 - result rendering must not break enforcement
        return str(value)


def _source_for(name: str, sources: Any) -> bool:
    if sources is None:
        return False
    if isinstance(sources, Mapping):
        return bool(sources.get(name, False))
    if isinstance(sources, (str, bytes)):
        return name == str(sources)
    return name in set(sources)


def _call_tool(func: Callable, args: dict) -> Any:
    try:
        return func(**args)
    except TypeError:
        if len(args) == 1:
            return func(next(iter(args.values())))
        raise


def _with_action_name(name: str, func: Callable) -> Callable:
    try:
        func.__name__ = name
    except Exception:  # noqa: S110 — a callable without a settable name keeps its own
        pass
    return func


def _with_arg_signature(func: Callable, names) -> Callable:
    try:
        params = [inspect.Parameter(str(n), inspect.Parameter.KEYWORD_ONLY, default=None) for n in names]
        func.__signature__ = inspect.Signature(params)  # type: ignore[attr-defined]
    except Exception:  # noqa: S110 — a callable without a settable signature keeps its own
        pass
    return func


def _blocked_payload(
    action: str, reason: str, *, layer: str = "adapter", code: str = "xtrom.block", steer: dict | None = None
) -> dict:
    out: dict = {
        "xtrom": {"verdict": "BLOCK", "action": action, "layer": layer, "reason": reason, "code": code},
        "error": "Tool call denied by Xtrom.",
    }
    if steer:  # what the model should do next, so it can recover without a person (VALUE-LINEAGE.md)
        out["xtrom"]["remedies"] = list(steer["remedies"])
        out["next_step"] = steer["next_step"]
    return out


def _step_up_payload(exc: StepUpRequired) -> dict:
    d = exc.decision
    return {
        "xtrom": {
            "verdict": "STEP_UP",
            "action": getattr(d, "action", ""),
            "layer": getattr(d, "layer", ""),
            "reason": getattr(d, "reason", ""),
            "code": getattr(d, "reason_code", "") or "xtrom.step_up",
        },
        "error": "Tool call requires human approval.",
    }


def _run_guarded(session, name: str, func: Callable, args: dict, *, source: bool, origin: str | None) -> Any:
    ran = False

    def invoke(**kwargs):
        nonlocal ran
        ran = True
        return _call_tool(func, kwargs)

    guarded = session.guard(source=source, origin=origin or f"tool:{name}")(
        _with_arg_signature(_with_action_name(name, invoke), args.keys())
    )
    try:
        return guarded(**args)
    except (BlockedError, StepUpRequired):
        raise
    except Exception as exc:
        if not ran:
            # Anything that breaks adjudication fails closed. The tool has not run.
            raise BlockedError(
                type(
                    "Decision",
                    (),
                    {
                        "verdict": Verdict.BLOCK,
                        "layer": "adapter:fail-closed",
                        "reason": f"adjudication failed: {exc.__class__.__name__}",
                        "action": name,
                        "reason_code": "xtrom.adjudication_error",
                    },
                )()
            ) from exc
        raise


def _openai_parts(tool_call: Any) -> tuple[str, dict, str | None]:
    fn = _get(tool_call, "function", {}) or {}
    name = _get(fn, "name", None) or _get(tool_call, "name", None)
    raw_args = _get(fn, "arguments", None)
    if raw_args is None:
        raw_args = _get(tool_call, "arguments", None)
    if not name:
        raise ValueError("OpenAI tool_call is missing a tool name")
    return str(name), _loads_args(raw_args), _get(tool_call, "id", None)


def _anthropic_parts(tool_use: Any) -> tuple[str, dict, str | None]:
    name = _get(tool_use, "name", None)
    if not name:
        raise ValueError("Anthropic tool_use is missing a tool name")
    raw = _get(tool_use, "input", {}) or {}
    return str(name), _loads_args(raw), _get(tool_use, "id", None)


def wrap_openai_tools(
    session,
    tools: dict[str, Callable],
    *,
    sources=(),
    origins: dict[str, str] | None = None,
    return_message: bool = True,
):
    """Return a dispatcher for OpenAI Chat Completions / Responses tool calls."""

    def dispatch(tool_call):
        name, args, call_id = _openai_parts(tool_call)
        if name not in tools:
            content = _jsonable(_blocked_payload(name, "unknown tool", code="xtrom.unknown_tool"))
        else:
            try:
                result = _run_guarded(
                    session,
                    name,
                    tools[name],
                    args,
                    source=_source_for(name, sources),
                    origin=(origins or {}).get(name),
                )
                content = _jsonable(result)
            except BlockedError as exc:
                d = exc.decision
                content = _jsonable(
                    _blocked_payload(
                        getattr(d, "action", name),
                        getattr(d, "reason", str(exc)),
                        layer=getattr(d, "layer", ""),
                        code=getattr(d, "reason_code", "") or "xtrom.block",
                        steer=getattr(exc, "steer", None),
                    )
                )
            except StepUpRequired as exc:
                content = _jsonable(_step_up_payload(exc))
        if not return_message:
            return content
        msg = {"role": "tool", "name": name, "content": content}
        if call_id:
            msg["tool_call_id"] = call_id
        return msg

    return dispatch


def wrap_anthropic_tools(session, tools: dict[str, Callable], *, sources=(), origins: dict[str, str] | None = None):
    """Return a dispatcher for Anthropic Messages `tool_use` blocks."""

    def dispatch(tool_use):
        name, args, use_id = _anthropic_parts(tool_use)
        is_error = False
        if name not in tools:
            content = _jsonable(_blocked_payload(name, "unknown tool", code="xtrom.unknown_tool"))
            is_error = True
        else:
            try:
                result = _run_guarded(
                    session,
                    name,
                    tools[name],
                    args,
                    source=_source_for(name, sources),
                    origin=(origins or {}).get(name),
                )
                content = _jsonable(result)
            except BlockedError as exc:
                d = exc.decision
                content = _jsonable(
                    _blocked_payload(
                        getattr(d, "action", name),
                        getattr(d, "reason", str(exc)),
                        layer=getattr(d, "layer", ""),
                        code=getattr(d, "reason_code", "") or "xtrom.block",
                        steer=getattr(exc, "steer", None),
                    )
                )
                is_error = True
            except StepUpRequired as exc:
                content = _jsonable(_step_up_payload(exc))
                is_error = True
        block = {"type": "tool_result", "content": [{"type": "text", "text": content}], "is_error": is_error}
        if use_id:
            block["tool_use_id"] = use_id
        return block

    return dispatch


class _WrappedTool:
    def __init__(self, session, tool, *, source: bool, origin: str | None, prefer: tuple[str, ...]):
        self._xtrom_session = session
        self._xtrom_tool = tool
        self._xtrom_source = source
        self._xtrom_origin = origin
        self._xtrom_prefer = prefer
        self.name = getattr(tool, "name", tool.__class__.__name__)
        if hasattr(tool, "description"):
            self.description = tool.description
        if hasattr(tool, "args_schema"):
            self.args_schema = tool.args_schema

    def __getattr__(self, item):
        return getattr(self._xtrom_tool, item)

    def _target(self, preferred: str | None = None):
        names = (preferred,) if preferred else self._xtrom_prefer
        for attr in names:
            if attr and callable(getattr(self._xtrom_tool, attr, None)):
                return getattr(self._xtrom_tool, attr)
        raise AttributeError(f"wrapped tool {self.name!r} has no callable interface")

    def _call(self, method: str | None, *args, **kwargs):
        target = self._target(method)
        ran = False

        dict_input = method == "invoke" and len(args) == 1 and isinstance(args[0], dict) and not kwargs
        positional = bool(args) and not dict_input
        flat_args = dict(args[0]) if dict_input else dict(kwargs)
        if positional:
            # `tool.invoke("…")`, `tool.run("…")`, `tool.invoke("…", config=…)`: the engine must see the positional
            # input too. Without this it judged only the keywords, or no arguments at all, so a secret or an untrusted
            # URL in the string went unchecked. A keyword already named `input` is refused rather than shadowed.
            pos = {"input": args[0]} if len(args) == 1 else {f"input_{i}": a for i, a in enumerate(args)}
            if set(pos) & set(flat_args):
                raise BlockedError(
                    type(
                        "Decision",
                        (),
                        {
                            "verdict": Verdict.BLOCK,
                            "layer": "adapter:fail-closed",
                            "reason": "positional input clashes with a keyword argument named the same",
                            "action": str(self.name),
                            "reason_code": "xtrom.adjudication_error",
                        },
                    )()
                )
            flat_args.update(pos)

        def invoke(**flat):
            nonlocal ran
            ran = True
            if positional:
                return target(*args, **kwargs)
            if flat_args:
                if dict_input:
                    return target(flat)
                return target(**flat)
            return target(*args, **kwargs)

        guarded = self._xtrom_session.guard(
            source=self._xtrom_source, origin=self._xtrom_origin or f"tool:{self.name}"
        )(_with_arg_signature(_with_action_name(str(self.name), invoke), flat_args.keys()))
        try:
            if flat_args:
                return guarded(**flat_args)
            return guarded()
        except (BlockedError, StepUpRequired):
            raise
        except Exception as exc:
            if not ran:
                raise BlockedError(
                    type(
                        "Decision",
                        (),
                        {
                            "verdict": Verdict.BLOCK,
                            "layer": "adapter:fail-closed",
                            "reason": f"adjudication failed: {exc.__class__.__name__}",
                            "action": str(self.name),
                            "reason_code": "xtrom.adjudication_error",
                        },
                    )()
                ) from exc
            raise

    def invoke(self, *args, **kwargs):
        return self._call("invoke", *args, **kwargs)

    def _run(self, *args, **kwargs):
        return self._call("_run", *args, **kwargs)

    def run(self, *args, **kwargs):
        return self._call("run", *args, **kwargs)


def wrap_langchain_tool(session, tool, *, sources=(), source: bool | None = None, origin: str | None = None):
    """Wrap a LangChain/LangGraph-style BaseTool without importing LangChain."""
    name = getattr(tool, "name", tool.__class__.__name__)
    return _WrappedTool(
        session,
        tool,
        source=_source_for(str(name), sources) if source is None else bool(source),
        origin=origin,
        prefer=("invoke", "_run", "run"),
    )


def wrap_crewai_tool(session, tool, *, sources=(), source: bool | None = None, origin: str | None = None):
    """Wrap a CrewAI-style BaseTool without importing CrewAI."""
    name = getattr(tool, "name", tool.__class__.__name__)
    return _WrappedTool(
        session,
        tool,
        source=_source_for(str(name), sources) if source is None else bool(source),
        origin=origin,
        prefer=("_run", "run", "invoke"),
    )
