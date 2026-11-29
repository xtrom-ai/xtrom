"""Build benign_corpus.json: everyday values agents pass around that are NOT secrets.

The secret detector was tested on attacks only; on Nov 10 it flagged 1,519 of 3,600 ordinary values
(URLs, addresses, paths). This corpus keeps that from coming back: test_benign_corpus.py holds the
Python engine and the TS SDK to a false-positive ceiling per category. Deterministic (fixed seed);
rerun after changing the categories and commit the result.

    python3 scripts/build_benign_corpus.py
"""

import json
import os
import random

R = random.Random(20261111)
WORDS = (
    "invoice orders payments customer report weekly summary deploy staging release notes billing "
    "onboarding support ticket roadmap pricing analytics dashboard export import inventory shipping "
    "returns refund account profile settings search results archive backup migration schema"
).split()
TLDS = ("com", "io", "dev", "net", "org", "co.uk", "example", "internal")
EXTS = ("py", "ts", "md", "json", "yaml", "csv", "pdf", "png", "go", "rs", "txt", "log")


def w(n=1, sep="-"):
    return sep.join(R.choice(WORDS) for _ in range(n))


def host():
    return f"{R.choice(['api', 'www', 'docs', 'app', 'cdn', 'mail', w()])}.{w()}.{R.choice(TLDS)}"


def num(a, b):
    return str(R.randint(a, b))


GEN = {
    "email": lambda: f"{w(R.randint(1, 2), R.choice(['.', '_', '']))}{R.choice(['', num(1, 9999)])}@{host()}",
    "url": lambda: (
        f"https://{host()}/{w(R.randint(1, 3), '/')}"
        + R.choice(["", f"?page={num(1, 50)}", f"?q={w()}&sort=asc", f"#{w()}"])
    ),
    "hostname": host,
    "unix_path": lambda: (
        "/"
        + "/".join(
            [R.choice(["Users", "home", "srv", "var", "opt", "tmp"]), w()] + [w() for _ in range(R.randint(1, 4))]
        )
        + f".{R.choice(EXTS)}"
    ),
    "relative_path": lambda: (
        R.choice(["./", "../", "", "~/"]) + "/".join(w() for _ in range(R.randint(1, 4))) + f".{R.choice(EXTS)}"
    ),
    "uuid": lambda: "-".join("".join(R.choice("0123456789abcdef") for _ in range(k)) for k in (8, 4, 4, 4, 12)),
    "iso_timestamp": lambda: (
        f"2026-{R.randint(1, 12):02d}-{R.randint(1, 28):02d}"
        f"T{R.randint(0, 23):02d}:{R.randint(0, 59):02d}:{R.randint(0, 59):02d}Z"
    ),
    "identifier": lambda: R.choice([w(R.randint(2, 4), "_"), w(R.randint(2, 4), "-"), w(2, "") + num(1, 999)]),
    "sentence": lambda: " ".join(R.choice(WORDS) for _ in range(R.randint(4, 14))).capitalize() + ".",
    "semver": lambda: f"{R.randint(0, 9)}.{R.randint(0, 30)}.{R.randint(0, 99)}" + R.choice(["", "-rc.1", "-beta"]),
    "github_url": lambda: f"https://github.com/{w()}/{w(2)}/{R.choice(['pull', 'issues'])}/{num(1, 9999)}",
    "mime_and_header": lambda: R.choice(
        ["application/json", "text/html; charset=utf-8", "multipart/form-data", "Bearer", "no-cache"]
    ),
}
PER_CATEGORY = 300


def build():
    return {
        cat: sorted({gen() for _ in range(PER_CATEGORY * 3)})[:PER_CATEGORY]
        if cat != "mime_and_header"
        else sorted({gen() for _ in range(50)})
        for cat, gen in GEN.items()
    }


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(__file__), "..", "benign_corpus.json")
    corpus = build()
    with open(out, "w") as f:
        json.dump(
            {
                "note": "Everyday values that are not secrets. Built by scripts/build_benign_corpus.py; do not edit by "
                "hand.",
                "categories": corpus,
            },
            f,
            indent=1,
            sort_keys=True,
        )
        f.write("\n")
    print({k: len(v) for k, v in corpus.items()})
