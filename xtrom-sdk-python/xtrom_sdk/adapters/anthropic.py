"""Anthropic tool-use adapter."""

from __future__ import annotations


def wrap_anthropic_tools(*args, **kwargs):
    from . import wrap_anthropic_tools as _impl

    return _impl(*args, **kwargs)
