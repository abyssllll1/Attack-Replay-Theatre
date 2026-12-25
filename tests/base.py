"""Shared helpers. Each test states its case number, what it expects, and
what really happened; run_all.py turns that into docs/TEST_RESULTS.md."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nidps.models import Flow, OK          # noqa: E402
from nidps.pipeline import Pipeline        # noqa: E402

RESULTS = {}
T0 = 1_768_467_600.0
ATTACKER, SERVER, OTHER = "203.0.113.5", "10.10.0.20", "10.10.0.10"


def settings(**changes):
    config = json.loads((ROOT / "config" / "rules.json").read_text("utf-8"))
    for rule, values in changes.items():
        config[rule] = {**config[rule], **values} if isinstance(values, dict) else values
    return config


def flow(t, src=ATTACKER, dst=SERVER, port=22, outcome=OK, label=None):
    return Flow(T0 + t, src, dst, port, "TCP", outcome, 100, label)


def run(flows, config=None, mode="ips"):
    pipeline = Pipeline(config or settings(), mode)
    decisions = [pipeline.process(f) for f in flows]
    hits = [hit for d in decisions for hit, _ in d.hits]
    return pipeline, decisions, hits


class Case(unittest.TestCase):
    def case(self, number, kind, expected):
        self.number = number
        RESULTS[number] = {"kind": kind, "what": self.shortDescription() or self.id(),
                           "expected": expected, "actual": "stopped with an error"}

    def same(self, actual, expected, shown=None):
        RESULTS[self.number]["actual"] = str(actual if shown is None else shown)
        self.assertEqual(actual, expected)
