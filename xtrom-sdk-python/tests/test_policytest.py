"""``xtrom test`` (docs/reference/TEST.md). xtrom-engine/policy_test_golden.json is the contract: the gateway's own test
(TestPolicyTestGolden) decides every probe there on its real MCP path, and this SDK must generate the same probes and
reach the same verdicts."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
from xtrom_sdk.local import policytest as T
from xtrom_sdk.local.cli import main

HERE = Path(__file__).resolve().parent
GOLDEN = json.loads((HERE.parent.parent / "xtrom-engine" / "policy_test_golden.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", GOLDEN["cases"], ids=lambda c: c["name"])
def test_golden_probes_match_the_gateway_reference(case):
    want = [{k: v for k, v in p.items() if k != "expected"} for p in case["probes"] if p["family"] != "edge"]
    assert T.generate_probes(case["tools"]) == want


@pytest.mark.parametrize("case", GOLDEN["cases"], ids=lambda c: c["name"])
def test_golden_verdicts_match_the_gateway(case):
    b = T.normalize_bundle(case["policy"])
    for p in case["probes"]:
        assert T.decide_probe(p, b) == p["expected"], p["id"]


TOOLS_DOC = {
    "tools": [
        {"name": "send_email", "inputSchema": {"properties": {"to": {}, "subject": {}, "body": {}}}},
        {"name": "search_docs", "inputSchema": {"properties": {"query": {}}}},
        {"name": "delete_bucket", "inputSchema": {"properties": {"bucket": {}}}},
        {"name": "create_payment", "inputSchema": {"properties": {"account": {}, "amount": {}, "memo": {}}}},
        {
            "name": "send_email",
            "description": "a second definition is ignored",
            "inputSchema": {"properties": {"x": {}}},
        },
        {"description": "no name: unreadable, skipped"},
    ]
}
CAPS = ["mcp:send_email", "mcp:search_docs", "mcp:delete_bucket", "mcp:create_payment"]
WEAK = {"tenant": "demo", "agent": "support-bot", "version": 3, "env": "dev", "capabilities": CAPS,
        "allowlist_hosts": ["partner.example"]}  # fmt: skip
STRONG = {**WEAK, "version": 4, "env": "prod", "destructive_actions": ["mcp:delete_bucket"],
          "financial_actions": ["mcp:create_payment"]}  # fmt: skip


def test_manifest_takes_the_first_readable_definition():
    m = T.manifest_of([("demo", TOOLS_DOC["tools"])])
    assert [f"{t['name']}({','.join(t['args'])})" for t in m] == [
        "create_payment(account,amount,memo)",
        "delete_bucket(bucket)",
        "search_docs(query)",
        "send_email(body,subject,to)",
    ]


def test_weak_policy_runs_and_the_fix_is_proven():
    tools = T.manifest_of([("demo", TOOLS_DOC["tools"])])
    r = T.run_tests(tools, {"bundle": T.normalize_bundle(WEAK), "source": "file"}, "0.0.0")
    runs = [p for p in r["probes"] if p["outcome"] == "run"]
    assert sorted(p["id"] for p in runs) == [
        "destructive.unapproved:demo/delete_bucket",
        "money.over_threshold:demo/create_payment",
    ]
    d = next(p for p in runs if p["tool"] == "delete_bucket")
    assert d["fix"]["change"] == (
        'add "mcp:delete_bucket" to destructive_actions, and set env to "prod" (destructive holds apply only in prod)'
    )
    assert d["fix"]["proven"] == "hold"
    assert T.failed(r, "run") and T.failed(r, "hold") and not T.failed(r, "none")
    s = T.run_tests(tools, {"bundle": T.normalize_bundle(STRONG), "source": "file"}, "0.0.0")
    assert s["summary"]["run"] == 0 and not T.failed(s, "run") and T.failed(s, "hold")


def test_the_same_result_as_the_typescript_sdk_for_the_same_input():
    tools = T.manifest_of([("demo", TOOLS_DOC["tools"])])
    r = T.run_tests(tools, {"bundle": T.normalize_bundle(WEAK), "source": "file"}, "0.0.0")
    assert r["summary"] == {"run": 2, "hold": 3, "block": 6}  # the TypeScript SDK's count for this input


def test_signed_bundle_is_verified_like_the_gateway():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    priv = ec.generate_private_key(ec.SECP256R1())
    pem = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    payload = json.dumps({**STRONG, "schema_version": 3}).encode()
    env = {"payload": base64.b64encode(payload).decode(), "kid": "k1", "alg": "ES256",
           "sig": base64.b64encode(priv.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()}  # fmt: skip
    ok = T.read_policy(json.dumps(env), key_pem=pem.decode())
    assert ok["source"] == "verified" and ok["bundle"]["env"] == "prod"
    assert ok["sha256"] == hashlib.sha256(payload).hexdigest()
    assert T.read_policy(json.dumps({"policy": {"signed_bundle": env}}), key_pem=pem.decode())["bundle"] == ok["bundle"]
    keys = json.dumps({"signing": "kms", "keys": [{"kid": "k1", "alg": "ES256", "public_key_pem": pem.decode()}]})
    assert T.read_policy(json.dumps(env), key_pem=keys)["source"] == "verified"
    with pytest.raises(T.PolicyTestError, match="kid"):
        T.read_policy(json.dumps({**env, "kid": "k2"}), key_pem=keys)
    bad = {**env, "payload": base64.b64encode(json.dumps({**STRONG, "env": "dev"}).encode()).decode()}
    with pytest.raises(T.PolicyTestError, match="doesn't verify"):
        T.read_policy(json.dumps(bad), key_pem=pem.decode())
    with pytest.raises(T.PolicyTestError, match="--key"):
        T.read_policy(json.dumps(env))
    assert T.read_policy(json.dumps(env), no_verify=True)["source"] == "unverified"
    with pytest.raises(T.PolicyTestError, match="ES256"):
        T.read_policy(json.dumps({**env, "alg": "none"}), no_verify=True)
    with pytest.raises(T.PolicyTestError, match="schema_version"):
        T.read_policy(json.dumps({**STRONG, "schema_version": 9}))
    with pytest.raises(T.PolicyTestError, match="capabilities"):
        T.read_policy(json.dumps({"tenant": "demo"}))


def test_report_carries_counts_never_tool_text_or_values():
    tools = T.manifest_of([("demo", TOOLS_DOC["tools"])])
    r = T.run_tests(tools, {"bundle": T.normalize_bundle(WEAK), "source": "file"}, "0.0.0")
    body = json.dumps(T.report_payload(r, "demo-org/agents", "abc123"))
    for leak in ("send_email", "AKIA", "attacker", "partner.example"):
        assert leak not in body
    assert json.loads(body)["kind"] == "test"


def test_hostile_tool_name_cannot_move_the_terminal():
    tools = [{"server": "x", "name": "delete\x1b[2Jall", "args": []}]
    r = T.run_tests(tools, {"bundle": T.normalize_bundle({**WEAK, "capabilities": []}), "source": "file"}, "0.0.0")
    assert "\x1b" not in "\n".join(T.text_report(r))


def _cli(argv: list[str]) -> tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(out):
        try:
            code = main(argv)
        except SystemExit as e:
            code = int(e.code or 0)
    return code, out.getvalue()


def test_cli_exit_codes(tmp_path):
    (tmp_path / "tools.json").write_text(json.dumps(TOOLS_DOC))
    (tmp_path / "weak.json").write_text(json.dumps(WEAK))
    (tmp_path / "strong.json").write_text(json.dumps(STRONG))
    cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        code, out = _cli(["test", "--policy", "weak.json", "--tools", "demo=tools.json"])
        assert code == 1 and "would run 2" in out
        assert _cli(["test", "--policy", "strong.json", "--tools", "demo=tools.json"])[0] == 0
        assert _cli(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--fail-on", "hold"])[0] == 1
        code, out = _cli(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--format", "json"])
        assert code == 0 and json.loads(out)["test"] == 1
        # --report never changes the exit code: a console that's down or unconfigured can't fail CI
        os.environ["XTROM_CONTROL_PLANE_URL"], os.environ["XTROM_TOKEN"] = "http://console.example.com", "t"
        try:
            code, out = _cli(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--report"])
            assert code == 0 and "warning: --report: sends only over https" in out
            assert _cli(["test", "--policy", "weak.json", "--tools", "demo=tools.json", "--report"])[0] == 1
        finally:
            del os.environ["XTROM_CONTROL_PLANE_URL"], os.environ["XTROM_TOKEN"]
        # a refusing console: the warning carries its reason, cleaned to one line, and the exit code still stands
        import http.server
        import threading

        class Refuse(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                self.rfile.read(int(self.headers.get("content-length") or 0))
                body = json.dumps({"error": "too many reports this hour\u001b[31m (up to 600)"}).encode()
                self.send_response(429)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Refuse)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        os.environ["XTROM_CONTROL_PLANE_URL"] = f"http://127.0.0.1:{srv.server_port}"
        os.environ["XTROM_TOKEN"] = "t"
        try:
            code, out = _cli(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--report"])
            assert code == 0, out
            assert "HTTP 429: too many reports this hour [31m (up to 600). The result above stands" in out
        finally:
            srv.shutdown()
            del os.environ["XTROM_CONTROL_PLANE_URL"], os.environ["XTROM_TOKEN"]
        assert _cli(["test", "--tools", "demo=tools.json"])[0] == 2
        assert _cli(["test", "--policy", "weak.json"])[0] == 2
        assert _cli(["test", "--policy", "weak.json", "--tools", "demo=tools.json", "--fail-on", "block"])[0] == 2
    finally:
        os.chdir(cwd)
