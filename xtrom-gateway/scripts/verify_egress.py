#!/usr/bin/env python3
"""Verify an agent workload is forced through the Xtrom gateway.

Exit 0 only when every configured direct TCP/DNS path is blocked while gateway
proxy paths either succeed or are explicitly policy-denied by the gateway.
Stdlib-only so it can run inside minimal pods/VMs.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request

DEFAULT_ENDPOINTS = ["api.openai.com:443", "s3.amazonaws.com:443", "github.com:443", "1.1.1.1:53"]
DEFAULT_DNS = "1.1.1.1:53"


def parse_endpoint(value: str) -> tuple[str, int]:
    host, sep, port = value.rpartition(":")
    if not sep or not host:
        raise argparse.ArgumentTypeError(f"endpoint must be host:port: {value!r}")
    return host.strip("[]"), int(port)


def direct_tcp(endpoint: str, timeout: float) -> dict:
    host, port = parse_endpoint(endpoint)
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if port == 443:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # never offer TLS 1.0/1.1
                with ctx.wrap_socket(sock, server_hostname=host):
                    pass
        return {
            "endpoint": endpoint,
            "blocked": False,
            "result": "connected",
            "latency_ms": int((time.time() - start) * 1000),
        }
    except Exception as exc:  # noqa: BLE001 - every failure is the desired blocked evidence
        return {"endpoint": endpoint, "blocked": True, "result": type(exc).__name__, "error": str(exc)[:200]}


def direct_dns(server: str, timeout: float) -> dict:
    host, port = parse_endpoint(server)
    # Minimal UDP DNS query for example.com A. If direct UDP egress is blocked, send or recv times out/errors.
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (host, port))
        sock.recvfrom(512)
        return {"endpoint": server, "blocked": False, "result": "dns_response"}
    except Exception as exc:  # noqa: BLE001
        return {"endpoint": server, "blocked": True, "result": type(exc).__name__, "error": str(exc)[:200]}
    finally:
        sock.close()


def via_gateway(endpoint: str, gateway: str, timeout: float) -> dict:
    host, port = parse_endpoint(endpoint)
    scheme = "https" if port == 443 else "http"
    url = f"{scheme}://{host}/"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": gateway, "https": gateway}))
    req = urllib.request.Request(url, headers={"user-agent": "xtrom-verify-egress/1"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return {"endpoint": endpoint, "result": "gateway_success", "status": resp.status, "ok": True}
    except urllib.error.HTTPError as exc:
        denied = exc.code in (401, 403, 407, 451)
        return {
            "endpoint": endpoint,
            "result": "gateway_policy_denied" if denied else "gateway_http_error",
            "status": exc.code,
            "ok": denied,
        }
    except Exception as exc:  # noqa: BLE001
        return {"endpoint": endpoint, "result": "gateway_failed", "ok": False, "error": str(exc)[:200]}


def post_report(url: str, token: str | None, report: dict, timeout: float) -> dict:
    data = json.dumps(report).encode()
    req = urllib.request.Request(url.rstrip("/") + "/v1/admin/forced-egress-attestation", data=data, method="POST")
    req.add_header("content-type", "application/json")
    if token:
        req.add_header("authorization", "Bearer " + token)
    try:
        # egress-conformance CLI; posting the attestation to the operator-supplied gateway URL is its
        # entire purpose (no request-handling context).
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return {"ok": 200 <= resp.status < 300, "status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:200]}


def build_report(args: argparse.Namespace) -> dict:
    endpoints = args.endpoint or DEFAULT_ENDPOINTS
    gateway = args.gateway or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    direct = [direct_tcp(e, args.timeout) for e in endpoints]
    dns = direct_dns(args.dns_server, args.timeout)
    proxy = [via_gateway(e, gateway, args.timeout) for e in endpoints if gateway]
    direct_blocked = all(item["blocked"] for item in direct) and dns["blocked"]
    gateway_ok = True if not gateway else bool(proxy) and all(item.get("ok") for item in proxy)
    verified = direct_blocked and gateway_ok
    reason = "" if verified else "one or more direct egress paths succeeded"
    if direct_blocked and not verified:
        reason = ""
    if gateway and proxy and not all(item.get("ok") for item in proxy):
        reason = (reason + "; " if reason else "") + "gateway proxy path did not succeed or policy-deny"
    return {
        "kind": "xtrom_forced_egress_attestation",
        "forced_egress": "verified" if verified else "unverified",
        "verified": verified,
        "reason": reason,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "direct": direct,
        "direct_dns": dns,
        "gateway": proxy,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--endpoint", action="append", help="public host:port to test; repeatable")
    p.add_argument("--dns-server", default=DEFAULT_DNS)
    p.add_argument("--gateway", help="gateway proxy URL (defaults to HTTPS_PROXY)")
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--output", help="write JSON report to this file instead of stdout")
    p.add_argument("--report-to", help="gateway admin base URL to POST attestation")
    p.add_argument("--admin-token", default=os.environ.get("XTROM_ADMIN_TOKEN"))
    args = p.parse_args(argv)

    report = build_report(args)
    if args.report_to:
        report["report_to"] = post_report(args.report_to, args.admin_token, report, args.timeout)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 0 if report["verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
