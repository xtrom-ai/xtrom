"""Everyday values must not look like secrets.

The secret detector was tested on attacks only, and on 2026-11-10 it flagged 1,519 of 3,600 ordinary
values. benign_corpus.json (scripts/build_benign_corpus.py) holds it to a false-positive ceiling, overall
and per category, so a change that starts flagging addresses, paths or names fails here, not on alpha.
The TS SDK reads the same file (xtrom-sdk-ts/test/secrets.test.ts)."""

import json
import os

from xtrom import looks_like_secret

CEILING_OVERALL = 0.001  # measured 2026-11-11: 1 of 3,305 (a 17-letter name plus digits)
CEILING_PER_CATEGORY = 0.01


def _corpus():
    with open(os.path.join(os.path.dirname(__file__), "..", "benign_corpus.json")) as f:
        return json.load(f)["categories"]


def test_benign_values_stay_under_the_false_positive_ceiling():
    corpus = _corpus()
    total = sum(len(v) for v in corpus.values())
    flagged = {cat: [v for v in values if looks_like_secret(v)] for cat, values in corpus.items()}
    n = sum(len(v) for v in flagged.values())
    assert n / total <= CEILING_OVERALL, f"{n}/{total} benign values flagged: {flagged}"
    for cat, values in corpus.items():
        assert len(flagged[cat]) / len(values) <= CEILING_PER_CATEGORY, (cat, flagged[cat])


def test_names_joined_by_separators_are_not_secrets_but_keys_still_are():
    for v in (
        "backup_inventory_archive_customer",
        "billing-support-archive-dashboard",
        "jane.doe2026",
        "customer.inventory9261@api.payments.com",
    ):
        assert not looks_like_secret(v), v
    for v in ("vCyoszh5wGNtYmmIdrgXTXjUIM2s6A7kdm8FMA", "k9_Xq2Lm8Vt-Rz4Kp1Wn6Yb3Hc5Jd0Fg"):
        assert looks_like_secret(v), v
