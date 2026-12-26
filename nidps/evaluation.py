"""Compares alerts with the ground-truth labels of generated traffic.

Counting unit: one attacker (or one flood) counts once, and one harmless
source counts once. Counting single packets would inflate the results.
"""
from __future__ import annotations

import copy
import json
from functools import lru_cache

from .models import NORMAL, Flow
from .pipeline import IPS, Pipeline
from .rules import RULES
from .traffic import SCENARIOS, generate


def attack_unit(flow: Flow):
    return (flow.label,) if flow.label == "syn_flood" else (flow.label, flow.src)


def score(flows: list[Flow], settings: dict, mode: str = IPS) -> dict:
    pipeline = Pipeline(settings, mode)
    attacks, benign = set(), set()
    caught, false_alarms = {}, {}
    attack_total = attack_passed = normal_total = normal_dropped = 0
    for flow in flows:
        decision = pipeline.process(flow)
        if flow.label == NORMAL:
            benign.add(flow.src)
            normal_total += 1
            normal_dropped += bool(decision.dropped)
        else:
            attacks.add(attack_unit(flow))
            attack_total += 1
            attack_passed += not decision.dropped
        for hit, _ in decision.hits:
            truth = hit.trigger
            if truth.label == NORMAL:
                false_alarms.setdefault(truth.src, hit.rule)
            else:
                caught.setdefault(attack_unit(truth), hit.rule)
    tp, fp = len(caught), len(false_alarms)
    return {"tp": tp, "fn": len(attacks) - tp, "fp": fp, "tn": len(benign) - fp,
            "attack_total": attack_total, "attack_passed": attack_passed,
            "normal_total": normal_total, "normal_dropped": normal_dropped,
            "missed": sorted(" from ".join(u) for u in attacks - set(caught)),
            "false_alarms": [f"{s} ({RULES[r]['title']})" for s, r in sorted(false_alarms.items())]}


def _rates(t: dict) -> dict:
    def ratio(a, b):
        return round(a / b, 4) if b else None
    return {"precision": ratio(t["tp"], t["tp"] + t["fp"]),
            "recall": ratio(t["tp"], t["tp"] + t["fn"]),
            "false_positive_rate": ratio(t["fp"], t["fp"] + t["tn"])}


COUNTS = ("tp", "fn", "fp", "tn", "attack_total", "attack_passed",
          "normal_total", "normal_dropped")


def evaluate_all(settings: dict, mode: str = IPS) -> dict:
    return _evaluate_all(json.dumps(settings), mode)


@lru_cache(maxsize=32)              # same rules, same traffic, same answer
def _evaluate_all(settings_json: str, mode: str) -> dict:
    settings = json.loads(settings_json)
    rows, total = [], dict.fromkeys(COUNTS, 0)
    for name, scenario in SCENARIOS.items():
        result = score(generate(name), settings, mode)
        for key in COUNTS:
            total[key] += result[key]
        rows.append({"id": name, "title": scenario.title, **result})
    return {"rows": rows, "total": {**total, **_rates(total)}}


SWEEPS = {
    "port_scan": [2, 3, 4, 6, 8, 10, 12, 15, 18, 22, 26, 30],
    "repeated_attempts": [2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 30, 50, 70],
    "host_sweep": [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
    "slow_scan": [2, 3, 4, 6, 8, 10, 11, 12, 14, 16, 18, 20, 24],
    "syn_flood": [5, 20, 40, 80, 120, 160, 200, 240, 280, 320],
    "decoy_contact": [1, 2, 3, 4, 5, 6],
}


def tune(rule: str, settings: dict) -> dict:
    """Try one rule, alone, at many thresholds on every scenario."""
    return _tune(rule, json.dumps(settings))


@lru_cache(maxsize=32)
def _tune(rule: str, settings_json: str) -> dict:
    settings = json.loads(settings_json)
    base = copy.deepcopy(settings)
    for name in RULES:
        base[name]["enabled"] = name == rule
    traffic = [generate(name) for name in SCENARIOS]
    # Only attacks of this kind count as "should be caught" here.
    points = []
    for threshold in sorted(set(SWEEPS[rule]) | {settings[rule]["threshold"]}):
        base[rule]["threshold"] = threshold
        caught = total = false_alarms = 0
        for flows in traffic:
            kept = [f for f in flows if f.label in (NORMAL, rule)]
            result = score(kept, base)
            caught += result["tp"]
            total += result["tp"] + result["fn"]
            false_alarms += result["fp"]
        points.append({"threshold": threshold, "caught": caught, "attacks": total,
                       "false_alarms": false_alarms})
    return {"rule": rule, "current": settings[rule]["threshold"], "points": points}
