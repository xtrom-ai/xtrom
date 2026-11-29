"""OpenAI tool-call adapter."""

from __future__ import annotations


def wrap_openai_tools(*args, **kwargs):
    from . import wrap_openai_tools as _impl

    return _impl(*args, **kwargs)
