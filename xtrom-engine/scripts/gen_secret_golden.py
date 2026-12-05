#!/usr/bin/env python3
"""Generate xtrom-engine/secret_golden.json — the shared oracle for the secret-detection backstop.

Every value's verdict is COMPUTED by the Python reference (xtrom.core.looks_like_secret); `want` holds the
hand-written intent for the named cases and this script refuses to write the file if the reference
disagrees. The TS SDK (test/secrets.test.ts) and the Go gateway (secret_test.go) must reproduce every
verdict. Random cases are seeded: tokens alone and inside URLs, addresses, paths and names.

Run from xtrom-engine/:  python3 scripts/gen_secret_golden.py
"""

from __future__ import annotations

import json
import os
import random
import string
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from xtrom.core import looks_like_secret  # noqa: E402

# (value, want). Synthetic only: none of these was ever a credential.
NAMED = [
    ("customer4567@mail.demo.example", False),
    ("https://github.com/xtrom-ai/xtrom/pull/271", False),
    ("api.corp-eu.example.com", False),
    ("/Users/dev/projects/payments-service/src/models/invoice_reconciliation.py", False),
    ("backup_inventory_archive_customer", False),
    ("jane.doe2026", False),
    ("https://storage.example/f.bin?sig=vCyoszh5w/GNtY/s/mmIdrg/XTXjUIM2s6A7kdm8FMA", True),
    ("https://example.com/reset/f828767efc2f91624a8940f1f836f99eee3692f0", True),
    ("f828767efc2f91624a8940f1f836f99eee3692f0@mail.relay.example", True),
    ("https://user:pass@api.github.com/z", True),
    ("vCyoszh5wGNtYmmIdrgXTXjUIM2s6A7kdm8FMA", True),
    ("k9_Xq2Lm8Vt-Rz4Kp1Wn6Yb3Hc5Jd0Fg", True),
    ("config password = hunter2", True),
    # DNS exfiltration: data in the labels before the registrable name
    ("https://6b7a3f9e2c1d4e5f8a9b0c1d2e3f4a5b.exfil.example/", True),
    ("kq7xv2lm8vt4rz9kp1wn6yb3hc8ds2.evil.example", True),
    ("ops@f828767efc2f91624a8940f1f836f99eee3692f0.evil.example", True),
    ("my-company-assets-prod.s3.amazonaws.com", False),
    ("ec2-54-123-45-67.compute-1.amazonaws.com", False),
    # Punctuation around ordinary values (seen in real files): CSV rows, "name@host:" lines, quoted file names.
    ("Doe,john.doe@gmail.com,3,Amazing", False),
    ("Smith,olivia.smith@fastmail.com,4,Very", False),
    ("linda.jameson@bluesparrowtech.example:", False),
    ('\\"team-building-activities.docx\\",', False),
    ("''meeting-agenda-2024-05-15.docx''", False),
    ("(see https://github.com/xtrom-ai/xtrom/pull/271),", False),
    # ...and a secret wrapped in the same punctuation is still one.
    ('"vCyoszh5wGNtYsmmIdrgXTXjUIM2s6A7kdm8FMA",', True),
    ("ref:vCyoszh5wGNtYsmmIdrgXTXjUIM2s6A7kdm8FMA;", True),
    ("ops@corp.example,AKIAIOSFODNN7EXAMPLE,prod", True),
    # Structured values (an MCP or API argument that is a list or object): each string is judged, not the whole.
    ('["john.doe@clientcorp.example","maria.garcia@bluesparrowtech.example"]', False),
    ('{"to":["ops@corp.example"],"subject":"Quarterly numbers"}', False),
    ('["ops@corp.example","vCyoszh5wGNtYsmmIdrgXTXjUIM2s6A7kdm8FMA"]', True),
    ('{"password":"correct-horse-battery"}', True),
    ('{"config":{"blob":"vCyoszh5wGNtYsmmIdrgXTXjUIM2s6A7kdm8FMA"}}', True),
    ('[{"name":"Emma Johnson","email":"emma.johnson@bluesparrowtech.example"}]', False),
    ("[draft] notes for the review", False),
]


def random_values(n: int = 3000) -> list[str]:
    r = random.Random(20261111)
    alpha = string.ascii_letters + string.digits
    out = []
    for _ in range(n):
        tok = "".join(r.choice(alpha + "._-") for _ in range(r.randint(4, 48)))
        words = "_".join(
            r.choice(["alpha", "beta", "gamma", "delta9", "orders", "Report"]) for _ in range(r.randint(1, 5))
        )
        out.append(
            r.choice(
                [
                    tok,
                    f"https://h.example/{tok}",
                    f"https://h.example/a?x={tok}&p=2",
                    f"{tok}@mail.example",
                    f"/srv/{tok}/{words}",
                    tok.lower(),
                    words,
                    f"see {tok} now",
                ]
            )
        )
    return out


def main() -> None:
    for v, want in NAMED:
        if looks_like_secret(v) != want:
            raise SystemExit(f"reference disagrees with intent for {v!r}: want {want}")
    with open(os.path.join(os.path.dirname(__file__), "..", "benign_corpus.json")) as f:
        benign = [v for vs in json.load(f)["categories"].values() for v in vs]
    values = [v for v, _ in NAMED] + benign + random_values()
    vectors = [{"value": v, "secret": looks_like_secret(v)} for v in values]
    with open(os.path.join(os.path.dirname(__file__), "..", "secret_golden.json"), "w") as f:
        json.dump(
            {
                "note": "Verdicts of xtrom.core.looks_like_secret; built by scripts/gen_secret_golden.py.",
                "vectors": vectors,
            },
            f,
            indent=0,
        )
        f.write("\n")
    print(f"{len(vectors)} vectors, {sum(v['secret'] for v in vectors)} secret")


if __name__ == "__main__":
    main()
