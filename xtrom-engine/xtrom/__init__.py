"""Xtrom Engine — deterministic runtime enforcement for AI agents."""

from .core import (
    RESULT_FLAGS,
    Decision,
    Engine,
    Label,
    Policy,
    ResultInspection,
    Sensitivity,
    Trust,
    Value,
    Verdict,
    inspect_result,
    looks_like_secret,
)

__all__ = [
    "Engine",
    "Policy",
    "Value",
    "Label",
    "Trust",
    "Sensitivity",
    "Verdict",
    "Decision",
    "looks_like_secret",
    "inspect_result",
    "ResultInspection",
    "RESULT_FLAGS",
]
__version__ = "0.4.10"
