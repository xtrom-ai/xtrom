"""LangChain/LangGraph tool adapter."""

from __future__ import annotations


def wrap_langchain_tool(*args, **kwargs):
    from . import wrap_langchain_tool as _impl

    return _impl(*args, **kwargs)
