"""Runs every test and writes docs/TEST_RESULTS.md."""
import sys
import unittest
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import base                                             # noqa: E402
from nidps.evaluation import evaluate_all               # noqa: E402


class Recorder(unittest.TextTestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        base.RESULTS[test.number]["passed"] = True


def report(result) -> str:
    rows = base.RESULTS
    passed = sum(r.get("passed", False) for r in rows.values())
    out = ["# Test results", "",
           f"Run on {datetime.now():%Y-%m-%d %H:%M} with Python {sys.version.split()[0]}. "
           f"**{passed} of {result.testsRun} tests passed.**", "",
           "| No. | Type | Test | Expected | Actual | Result |", "|---|---|---|---|---|---|"]
    for number, r in sorted(rows.items(), key=lambda x: (x[1]["kind"] != "Normal use", x[0])):
        cells = [number, r["kind"], r["what"], r["expected"], r["actual"],
                 "Pass" if r.get("passed") else "FAIL"]
        out.append("| " + " | ".join(str(c).replace("|", "/").replace("<", "&lt;") for c in cells) + " |")
    e = evaluate_all(base.settings())
    t = e["total"]
    out += ["", "## Evaluation with the default rules", "",
            "| Traffic | Attacks caught | Missed | False alarms | Attack connections stopped | Normal connections stopped |",
            "|---|---|---|---|---|---|"]
    out += [f"| {r['title']} | {r['tp']} | {r['fn']} | {r['fp']} | {r['attack_total'] - r['attack_passed']} of "
            f"{r['attack_total']} | {r['normal_dropped']} of {r['normal_total']} |" for r in e["rows"]]
    out += ["", f"Precision {t['precision']:.0%}, recall {t['recall']:.0%}, false positive rate "
            f"{t['false_positive_rate']:.1%}. One attacker counts once, one harmless source counts once.", "",
            "Tests marked *Known limit* pass when the weakness shows up as documented. All traffic was",
            "written for this project, so these numbers do not predict accuracy on a real network.", ""]
    return "\n".join(out)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(str(HERE))
    outcome = unittest.TextTestRunner(resultclass=Recorder, verbosity=2).run(suite)
    target = HERE.parent / "docs" / "TEST_RESULTS.md"
    target.write_text(report(outcome), "utf-8")
    print(f"Results written to {target}")
    sys.exit(not outcome.wasSuccessful())
