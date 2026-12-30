"""Which tools run code, and which command arguments carry a key (shared with the TypeScript SDK and the gateway)."""

import json
from pathlib import Path

from xtrom.core import is_code_tool, looks_like_secret_arg

DOC = json.loads((Path(__file__).parents[1] / "command_golden.json").read_text())


def test_tools_that_run_code():
    assert [v for v in DOC["tools"] if is_code_tool(v["tool"]) != v["code"]] == []


def test_command_arguments():
    assert len(DOC["args"]) >= 3000
    forms = DOC["forms"]
    bad = [v for v in DOC["args"] if looks_like_secret_arg(v[0], v[1], forms[v[2]].replace("{}", v[3])) != v[4]]
    assert bad[:5] == []
