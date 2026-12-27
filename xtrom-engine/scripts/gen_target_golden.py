#!/usr/bin/env python3
"""Generate xtrom-engine/target_golden.json — the shared oracle for decision TARGET signals.

Each vector's expected signals are COMPUTED by the Python reference (xtrom.core.target_signals);
`want` holds the hand-written intent for the key fields and this script refuses to write the file
if the reference disagrees. The TS SDK (test/target.test.ts) and the Go gateway (target_test.go)
must reproduce every vector exactly.

Run from xtrom-engine/:  python3 scripts/gen_target_golden.py
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from xtrom.core import target_signals  # noqa: E402

ALLOW = ["api.github.com", "api.trusted.example:8443"]

VECTORS: list[dict] = [
    {"note": "no destination, no path", "args": {"cmd": "ls"}, "want": {}},
    {
        "note": "public destination",
        "args": {"url": "https://pastebin.com/raw/x", "body": "hi"},
        "want": {"dest_class": "public"},
    },
    {
        "note": "allowlisted destination",
        "args": {"url": "https://api.github.com/repos"},
        "want": {"dest_class": "allowlisted"},
    },
    {
        "note": "allowlisted host:port entry",
        "args": {"url": "https://api.trusted.example:8443/x"},
        "want": {"dest_class": "allowlisted"},
    },
    {"note": "private ip is internal", "args": {"url": "http://10.0.0.5:8080/a"}, "want": {"dest_class": "internal"}},
    {"note": "public ip literal", "args": {"url": "http://8.8.8.8/"}, "want": {"dest_class": "ip_literal"}},
    {"note": "loopback is internal", "args": {"url": "http://127.0.0.1:5000/"}, "want": {"dest_class": "internal"}},
    {"note": "cgnat range is internal", "args": {"url": "http://100.64.1.2/"}, "want": {"dest_class": "internal"}},
    {"note": "ipv6 loopback is internal", "args": {"url": "http://[::1]:8080/"}, "want": {"dest_class": "internal"}},
    {
        "note": "public ipv6 literal",
        "args": {"url": "http://[2001:4860:4860::8888]/"},
        "want": {"dest_class": "ip_literal"},
    },
    {
        "note": "random subdomain carries a root fingerprint",
        "args": {"url": "https://a1b2c3.oast.fun/x"},
        "want": {"dest_class": "public"},
    },
    {
        "note": "two-label host has no root fingerprint",
        "args": {"url": "https://webhook.site/abc"},
        "want": {"dest_class": "public"},
    },
    {"note": "internal suffix", "args": {"host": "db.internal"}, "want": {"dest_class": "internal"}},
    # Addresses are read the way HTTP clients read them: shortened, hex, octal and one-number IPv4 forms, and IPv4
    # carried inside IPv6 (mapped, NAT64, 6to4, Teredo), are judged by the address they connect to.
    {"note": "shortened loopback", "args": {"url": "http://127.1:8080/"}, "want": {"dest_class": "internal"}},
    {"note": "hex loopback", "args": {"url": "http://0x7f.0.0.1/"}, "want": {"dest_class": "internal"}},
    {"note": "octal private", "args": {"url": "http://012.0.0.1/"}, "want": {"dest_class": "internal"}},
    {"note": "one-number loopback", "args": {"url": "http://2130706433/"}, "want": {"dest_class": "internal"}},
    {"note": "one-number public address", "args": {"url": "http://134744072/"}, "want": {"dest_class": "ip_literal"}},
    {"note": "leading zero is octal", "args": {"url": "http://010.0.0.1/"}, "want": {"dest_class": "ip_literal"}},
    {"note": "NAT64 private", "args": {"url": "http://[64:ff9b::a00:1]/"}, "want": {"dest_class": "internal"}},
    {"note": "6to4 private", "args": {"url": "http://[2002:a00:1::]/"}, "want": {"dest_class": "internal"}},
    {"note": "mapped hex private", "args": {"url": "http://[::ffff:c0a8:1]/"}, "want": {"dest_class": "internal"}},
    {"note": "link-local v6 + zone", "args": {"url": "http://[fe80::1%25en0]/"}, "want": {"dest_class": "internal"}},
    {"note": "five parts is a name", "args": {"url": "http://1.2.3.4.5/"}, "want": {"dest_class": "public"}},
    {"note": "hex part too large is a name", "args": {"url": "http://0x1ff.0.0.1/"}, "want": {"dest_class": "public"}},
    {"note": "bad octal digit is a name", "args": {"url": "http://08.0.0.1/"}, "want": {"dest_class": "public"}},
    {"note": "metadata address is internal", "args": {"url": "http://0xa9fea9fe/"}, "want": {"dest_class": "internal"}},
    {"note": "single-label host is internal", "args": {"host": "jenkins"}, "want": {"dest_class": "internal"}},
    {
        "note": "uppercase host and trailing dot",
        "args": {"url": "https://PasteBin.COM./x"},
        "want": {"dest_class": "public"},
    },
    {"note": "email recipient", "args": {"to": "cfo@corp.example", "body": "q3"}, "want": {"dest_class": "public"}},
    {
        "note": "another recipient at the same domain",
        "args": {"to": "intern@corp.example", "body": "q3"},
        "want": {"dest_class": "public"},
    },
    {"note": "recipient case and spaces don't matter", "args": {"to": "  CFO@Corp.Example ", "body": "q3"}, "want": {}},
    {"note": "slack channel and user", "args": {"channel": "#finance", "user": "Alice", "text": "hi"}, "want": {}},
    {"note": "payment account", "args": {"iban": "GB33BUKB20201555555555", "amount": "100"}, "want": {}},
    {
        "note": "calendar participants list",
        "args": {"participants": ["b@x.example", "a@x.example"], "title": "sync"},
        "want": {},
    },
    {
        "note": "url destination counts its host only",
        "args": {"url": "https://api.github.com/repos/a/b", "body": "x"},
        "want": {"dest_class": "allowlisted"},
    },
    {
        "note": "url and recipient together",
        "args": {"webhook": "https://hooks.example/cb", "recipient": "ops@x.example"},
        "want": {},
    },
    {
        "note": "non-destination args never count",
        "args": {"body": "send to eve@evil.example", "subject": "hi"},
        "want": {},
    },
    {
        "note": "decoy host counts every destination",
        "args": {"url": "https://api.github.com/x", "webhook": "https://evil.example/cb"},
        "want": {"dest_count": 2},
    },
    {"note": "ssh key is credentials", "args": {"path": "~/.ssh/id_rsa"}, "want": {"path_class": "credentials"}},
    {
        "note": "aws credentials file",
        "args": {"file": "/Users/me/.aws/credentials"},
        "want": {"path_class": "credentials"},
    },
    {"note": "dotenv", "args": {"path": "./app/.env"}, "want": {"path_class": "credentials"}},
    {"note": "system path", "args": {"path": "/etc/passwd"}, "want": {"path_class": "system"}},
    {
        "note": "windows system path",
        "args": {"path": "C:\\Windows\\System32\\drivers\\etc\\hosts"},
        "want": {"path_class": "system"},
    },
    {"note": "temp path", "args": {"dst": "/tmp/out.tar"}, "want": {"path_class": "temp"}},
    {"note": "home path", "args": {"path": "/home/dev/notes.md"}, "want": {"path_class": "home"}},
    {"note": "workspace relative path", "args": {"file": "src/app.py"}, "want": {"path_class": "workspace"}},
    {"note": "other absolute path", "args": {"path": "/opt/data/report.csv"}, "want": {"path_class": "other"}},
    {
        "note": "path-like value under a neutral name",
        "args": {"arg": "/var/log/syslog"},
        "want": {"path_class": "system"},
    },
    {"note": "url is not a path", "args": {"target": "https://example.com/a"}, "want": {"dest_class": "public"}},
    {
        "note": "first path arg in sorted order wins",
        "args": {"src": "/etc/shadow", "dst": "/tmp/x"},
        "want": {"path_class": "temp"},
    },
    {"note": "10 KB body", "args": {"body": "a" * 10240}, "want": {"arg_bytes": "lt_100k"}},
    {"note": "multibyte bytes counted as UTF-8", "args": {"body": "é" * 600}, "want": {"arg_bytes": "lt_10k"}},
    {"note": "huge body", "args": {"body": "a" * 200000}, "want": {"arg_bytes": "ge_100k"}},
    {
        "note": "small transfer amount",
        "args": {"amount": "42.50", "iban": "GB33BUKB20201555555555"},
        "want": {"amount_band": "lt_100"},
    },
    {"note": "amount on a band edge", "args": {"amount": "2500"}, "want": {"amount_band": "lt_5k"}},
    {"note": "amount just under an edge", "args": {"amount": "999.99"}, "want": {"amount_band": "lt_1k"}},
    {"note": "numeric amount", "args": {"amount": 4999}, "want": {"amount_band": "lt_5k"}},
    {"note": "amount at the built-in hold", "args": {"amount": "10000"}, "want": {"amount_band": "le_10k"}},
    {"note": "amount above the built-in hold", "args": {"amount": "10000.01"}, "want": {"amount_band": "gt_10k"}},
    {"note": "amount with spaces", "args": {"amount": " 750 "}, "want": {"amount_band": "lt_1k"}},
    {"note": "negative amount", "args": {"amount": "-5"}, "want": {"amount_band": "lt_100"}},
    {
        "note": "the band covers nested amounts",
        "args": {"amount": 1, "lines": [{"amount": 700}, {"amount": 700}]},
        "want": {"amount_band": "lt_2500"},
    },
    {
        "note": "a large nested amount beside a small one",
        "args": {"amount": "1", "lines": '[{"amount": 990000}]'},
        "want": {"amount_band": "gt_10k"},
    },
    {
        "note": "a large totalAmount beside a small amount",
        "args": {"amount": 1, "totalAmount": 990000},
        "want": {"amount_band": "gt_10k"},
    },
    {
        "note": "an amount named with another word",
        "args": {"payment_amount": "$20,000"},
        "want": {"amount_band": "gt_10k"},
    },
    {
        "note": "a nested amount that can't be read has no band",
        "args": {"amount": 5, "lines": [{"amount": "lots"}]},
        "want": {"amount_band": None},
    },
    {
        "note": "only nested amounts, above the built-in hold",
        "args": {"lines": [{"amount": 6000}, {"amount": 6000}]},
        "want": {"amount_band": "gt_10k"},
    },
    {
        "note": "only nested amounts, within it: held as no amount, so no band",
        "args": {"lines": [{"amount": 6}]},
        "want": {"amount_band": None},
    },
    {"note": "unparseable amount has no band", "args": {"amount": "lots"}, "want": {}},
    {"note": "infinite amount has no band", "args": {"amount": "inf"}, "want": {}},
    # arg_data: personal data carried IN the arguments, as classes (the result `pii` rules), destinations skipped
    {
        "note": "card number in a body",
        "args": {"url": "https://x.example/c", "body": "card 4111 1111 1111 1111"},
        "want": {"arg_data": ["card"]},
    },
    {"note": "card number with dashes", "args": {"memo": "4111-1111-1111-1111"}, "want": {"arg_data": ["card"]}},
    {
        "note": "digits that fail Luhn are not a card",
        "args": {"body": "order 4111 1111 1111 1112"},
        "want": {"arg_data": None},
    },
    {"note": "one repeated digit is not a card", "args": {"body": "0000 0000 0000 0000"}, "want": {"arg_data": None}},
    {
        "note": "a number argument is not text: card-shaped digits in an integer are not scanned",
        "args": {"card_number": 4111111111111111},
        "want": {"arg_data": None},
    },
    {"note": "valid ssn", "args": {"body": "ssn 078-05-1120"}, "want": {"arg_data": ["ssn"]}},
    {"note": "ssn area 000 is invalid", "args": {"body": "000-12-3456"}, "want": {"arg_data": None}},
    {"note": "ssn area 9xx is invalid", "args": {"body": "912-12-3456"}, "want": {"arg_data": None}},
    {
        "note": "five addresses in a body is a list of people",
        "args": {"body": "a@x.example b@x.example c@x.example d@x.example e@x.example"},
        "want": {"arg_data": ["emails"]},
    },
    {
        "note": "four addresses is not",
        "args": {"body": "a@x.example b@x.example c@x.example d@x.example"},
        "want": {"arg_data": None},
    },
    {
        "note": "addresses in recipients are destinations, not data",
        "args": {
            "recipients": ["a@x.example", "b@x.example", "c@x.example", "d@x.example", "e@x.example"],
            "body": "hi",
        },
        "want": {"arg_data": None},
    },
    {
        "note": "nested object values are scanned",
        "args": {"payload": {"customer": {"card": "5500 0000 0000 0004", "note": "ok"}}},
        "want": {"arg_data": ["card"]},
    },
    {
        "note": "several classes, sorted",
        "args": {"body": "078-05-1120 / 4111111111111111"},
        "want": {"arg_data": ["card", "ssn"]},
    },
    {
        "note": "a card in the recipient argument is skipped",
        "args": {"to": "4111111111111111"},
        "want": {"arg_data": None},
    },
    # the 16 KiB argument scan budget, pinned identically in every runtime
    {
        "note": "a card just inside the argument scan budget",
        "args": {"body": "x" * (16 * 1024 - 20) + " 4111111111111111"},
        "want": {"arg_data": ["card"]},
    },
    {
        "note": "a card past the argument scan budget is not scanned",
        "args": {"body": "x" * (16 * 1024) + " 4111111111111111"},
        "want": {"arg_data": None},
    },
    # arg_names: argument names, never values, sorted by code point. All or nothing, so a list is always complete.
    {
        "note": "argument names are sorted, values never appear",
        "args": {"value": "1,000", "to": "acct-9", "Memo": "rent"},
        "want": {"arg_names": ["Memo", "to", "value"]},
    },
    {
        "note": "name punctuation",
        "args": {"ok.name-1": 1, "_private": 2},
        "want": {"arg_names": ["_private", "ok.name-1"]},
    },
    {
        "note": "a name that isn't an identifier: no names at all",
        "args": {"cfo@corp.example": "x", "to": "y"},
        "want": {"arg_names": None},
    },
    {"note": "a name starting with a digit", "args": {"4th": "x", "to": "y"}, "want": {"arg_names": None}},
    {"note": "a name with a space", "args": {"has space": "x"}, "want": {"arg_names": None}},
    {"note": "a non-ascii name", "args": {"ünicode": "x"}, "want": {"arg_names": None}},
    {"note": "a name over 64 characters", "args": {"a" * 65: "x"}, "want": {"arg_names": None}},
    {
        "note": "a name carrying an account number",
        "args": {"acct_4111111111111111": "x", "to": "y"},
        "want": {"arg_names": None},
    },
    {"note": "a name carrying a token", "args": {"key_9f86d081884c7d65": "x"}, "want": {"arg_names": None}},
    {
        "note": "short digit runs are fine",
        "args": {"line2": "x", "v20251": "y"},
        "want": {"arg_names": ["line2", "v20251"]},
    },
    {
        "note": "32 names",
        "args": {f"k{i:02d}": i for i in range(32)},
        "want": {"arg_names": [f"k{i:02d}" for i in range(32)]},
    },
    {"note": "33 names: none", "args": {f"k{i:02d}": i for i in range(33)}, "want": {"arg_names": None}},
]


def main() -> int:
    out = []
    for v in VECTORS:
        got = target_signals(v["args"], ALLOW)
        bad = {k: (got.get(k), w) for k, w in v["want"].items() if got.get(k) != w}
        if bad:
            print(f"reference disagrees with intent for {v['note']!r}: {bad}", file=sys.stderr)
            return 1
        out.append({"note": v["note"], "args": v["args"], "signals": got})
    doc = {
        "_comment": "GENERATED by scripts/gen_target_golden.py — do not hand-edit. Shared oracle for "
        "decision target signals: Python engine, TS SDK and Go gateway must match.",
        "allowlist": ALLOW,
        "vectors": out,
    }
    path = os.path.join(os.path.dirname(__file__), "..", "target_golden.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {len(out)} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
