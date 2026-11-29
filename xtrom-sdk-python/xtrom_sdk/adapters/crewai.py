"""CrewAI tool adapter."""

from __future__ import annotations


def wrap_crewai_tool(*args, **kwargs):
    from . import wrap_crewai_tool as _impl

    return _impl(*args, **kwargs)
