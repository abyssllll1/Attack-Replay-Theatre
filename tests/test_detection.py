import unittest

from base import ATTACKER, OTHER, SERVER, Case, flow, run, settings
from nidps.models import AUTH_FAIL, HALF_OPEN, OK, REJECTED
from nidps.traffic import (DECOY, DNS, HOSTS, MONITOR, explain_escape, generate, generate_attack,
                           validate_attack)
from nidps.models import ValidationError
from nidps.evaluation import score
from dataclasses import replace


class Normal(Case):
    def test_normal_day(self):
        """Normal campus day in blocking mode"""
        self.case("N1", "Normal use", "0 alerts, 0 connections blocked")
        _, decisions, hits = run(generate("normal"))
        self.same((len(hits), sum(bool(d.dropped) for d in decisions)), (0, 0),
                  f"{len(hits)} alerts, 0 of {len(decisions)} connections blocked")

    def test_typo(self):
        """User mistypes a password twice, then signs in"""
        self.case("N2", "Normal use", "0 alerts")
        _, _, hits = run([flow(0, outcome=AUTH_FAIL), flow(4, outcome=AUTH_FAIL), flow(8)])
        self.same(len(hits), 0, "0 alerts")

    def test_monitor(self):
        """Trusted health monitor contacts every machine, the decoy included"""
        self.case("N3", "Normal use", "0 alerts, because the monitor is trusted")
        flows = [flow(i * .4, MONITOR, ip, 9100) for i, ip in enumerate(HOSTS)]
        self.same(len(run(flows)[2]), 0, "0 alerts")

    def test_untrusted_monitor(self):
        """The same monitor after it is removed from the trusted list"""
        self.case("N4", "Normal use", "host sweep alert, which shows the list matters")
        flows = [flow(i * .4, MONITOR, ip, 9100) for i, ip in enumerate(HOSTS)]
        self.same([h.rule for h in run(flows, settings(trusted=[]))[2]], ["host_sweep"])


class Attacks(Case):
    def scenario(self, number, name, rule):
        self.case(number, "Attack", f"{rule} alert, later connections stopped")
        flows = generate(name)
        _, decisions, hits = run(flows)
        stopped = sum(bool(d.dropped) and f.label == rule for d, f in zip(decisions, flows))
        total = sum(f.label == rule for f in flows)
        self.same({h.rule for h in hits} == {rule} and stopped > total * .5, True,
                  f"{hits[0].rule} alert, {stopped} of {total} attack connections stopped")

    def test_port_scan(self):
        """Port scan of the exam database and the portal"""
        self.scenario("A1", "port_scan", "port_scan")

    def test_repeated(self):
        """Repeated connection attempts on remote login"""
        self.scenario("A2", "repeated_attempts", "repeated_attempts")

    def test_sweep(self):
        """Host sweep from an infected lab PC"""
        self.scenario("A3", "host_sweep", "host_sweep")

    def test_slow(self):
        """Slow scan, one port every 32 seconds"""
        self.scenario("A4", "slow_scan", "slow_scan")

    def test_flood(self):
        """Connection flood from forged addresses"""
        self.scenario("A5", "syn_flood", "syn_flood")

    def test_flood_shield(self):
        """Known users during a flood"""
        self.case("A6", "Attack", "known user gets in, new source is stopped")
        flows = [flow(0, "198.51.100.21", OTHER, 443)]
        flows += [flow(1 + i * .01, f"192.0.2.{i + 1}", OTHER, 443, HALF_OPEN) for i in range(80)]
        flows += [flow(3, "198.51.100.21", OTHER, 443), flow(3.1, "192.0.2.200", OTHER, 443, HALF_OPEN)]
        d = run(flows)[1]
        self.same((d[-2].dropped, d[-1].dropped), (None, "service shielded"),
                  f"known user: {d[-2].dropped or 'let in'}, new source: {d[-1].dropped}")

    def test_ids_mode(self):
        """Detect-only mode during a port scan"""
        self.case("A7", "Attack", "alert raised, nothing blocked")
        _, d, hits = run(generate("port_scan"), mode="ids")
        self.same((bool(hits), any(x.dropped for x in d)), (True, False),
                  f"{len(hits)} alerts, 0 blocked")

    def test_alert_fields(self):
        """An alert contains time, source, destination and reason"""
        self.case("A8", "Attack", "all four fields and the evidence are present")
        hit = run([flow(i, outcome=AUTH_FAIL) for i in range(6)])[2][0]
        self.same((hit.ts, hit.src, hit.dst, "failed 6 times" in hit.reason, len(hit.evidence)),
                  (flow(5).ts, ATTACKER, SERVER, True, 6), hit.reason)

    def test_repeat_offender(self):
        """Attacker returns after the block has ended"""
        self.case("A9", "Attack", "blocked for 120 s, then for 240 s")
        flows = [flow(i, outcome=AUTH_FAIL) for i in range(6)]
        flows += [flow(200 + i, outcome=AUTH_FAIL) for i in range(6)]
        p = run(flows)[0]
        block = p.firewall.blocks[ATTACKER]
        self.same(block["until"] - block["since"], 240, "second block lasts 240 s")


class Decoy(Case):
    def test_decoy(self):
        """Attacker knocks once a minute, with the decoy rule on, then off"""
        self.case("D1", "Attack", "caught by the decoy alone, missed without it")
        flows = generate("decoy")
        on = {h.rule for h in run(flows)[2]}
        off = {h.rule for h in run(flows, settings(decoy_contact={"enabled": False}))[2]}
        self.same((on, off), ({"decoy_contact"}, set()), "caught by decoy_contact, then missed")

    def test_decoy_forged(self):
        """20 half-open connections to the decoy, which may carry forged addresses"""
        self.case("D2", "Boundary", "nobody is blocked, because the address may be innocent")
        p, _, hits = run([flow(i, f"192.0.2.{i + 1}", DECOY, 445, HALF_OPEN) for i in range(20)])
        self.same((len(hits), len(p.firewall.blocks)), (0, 0), "0 alerts, 0 blocks")


class Boundaries(Case):
    def attempts(self, n, gap=1.0):
        return len(run([flow(i * gap, outcome=AUTH_FAIL) for i in range(n)])[2])

    def test_limit_attempts(self):
        """5, then 6 failed attempts with the limit at 6"""
        self.case("B1", "Boundary", "0 alerts, then 1 alert")
        got = self.attempts(5), self.attempts(6)
        self.same(got, (0, 1), f"{got[0]} alerts, then {got[1]} alert")

    def test_limit_ports(self):
        """9, then 10 ports with the limit at 10"""
        self.case("B2", "Boundary", "0 alerts, then 1 alert")
        got = tuple(len(run([flow(i * .1, port=100 + i, outcome=REJECTED) for i in range(n)])[2]) for n in (9, 10))
        self.same(got, (0, 1), f"{got[0]} alerts, then {got[1]} alert")

    def test_window_edge(self):
        """Sixth failure exactly 30 s, then 29.9 s, after the first"""
        self.case("B3", "Boundary", "0 alerts, then 1 alert")
        def at(last):
            return len(run([flow(t, outcome=AUTH_FAIL) for t in (0, 1, 2, 3, 4, last)])[2])
        self.same((at(30), at(29.9)), (0, 1), f"{at(30)} alerts, then {at(29.9)} alert")

    def test_same_port(self):
        """50 successful connections to one port"""
        self.case("B4", "Boundary", "0 alerts, one port is not a scan")
        self.same(len(run([flow(i * .1) for i in range(50)])[2]), 0, "0 alerts")

    def test_block_end(self):
        """Connection just before and exactly at the end of a block"""
        self.case("B5", "Boundary", "stopped, then let in")
        flows = [flow(i, outcome=AUTH_FAIL) for i in range(6)] + [flow(124.9), flow(125)]
        d = run(flows)[1]
        self.same((d[-2].dropped, d[-1].dropped), ("source blocked", None), "stopped, then let in")

    def test_never_block(self):
        """DNS server on the never-block list behaves suspiciously"""
        self.case("B6", "Boundary", "alert raised, but not blocked")
        p, d, hits = run([flow(i, DNS, outcome=AUTH_FAIL) for i in range(7)])
        self.same((len(hits), len(p.firewall.blocks)), (1, 0), "1 alert, 0 blocks")

    def test_known_miss(self):
        """Scan with one port every 58 s (known weakness)"""
        self.case("B7", "Known limit", "missed: a false negative")
        result = score(generate("hard_cases"), settings())
        self.same(result["fn"], 1, "missed, " + result["missed"][0])

    def test_known_false_alarm(self):
        """Forgetful user fails 8 times (known weakness)"""
        self.case("B8", "Known limit", "blocked by mistake: a false positive")
        result = score(generate("hard_cases"), settings())
        self.same(result["fp"], 1, "false alarm for " + result["false_alarms"][0])

    def test_labels_unused(self):
        """Detector gives the same alerts when the truth labels are removed"""
        self.case("B9", "Failure", "identical alerts, so there is no cheating")
        flows = generate("full_story")
        a = [(h.rule, h.ts, h.src) for h in run(flows)[2]]
        b = [(h.rule, h.ts, h.src) for h in run([replace(f, label=None) for f in flows])[2]]
        self.same(a == b and len(a) == 4, True, f"identical, {len(a)} alerts each")


class Lab(Case):
    def attack(self, kind, count, gap):
        return validate_attack({"kind": kind, "target": SERVER, "count": count, "gap": gap})

    def caught(self, attack):
        return score(generate_attack(attack), settings())["tp"] == 1

    def test_lab_pair(self):
        """Attack Lab: a fast port scan, then one with 58 s between ports"""
        self.case("C1", "Attack", "caught, then escaped")
        got = [self.caught(self.attack("port_scan", 25, gap)) for gap in (.3, 58)]
        self.same(got, [True, False], ", then ".join("caught" if g else "escaped" for g in got))

    def test_lab_reason(self):
        """Attack Lab: the explanation of an escape names the right numbers"""
        self.case("C2", "Boundary", "slow scan rule saw 11, the limit is 12")
        text = explain_escape(self.attack("port_scan", 25, 58), settings())
        self.same("in 600 seconds was 11, and the limit is 12" in text, True, text)

    def test_lab_consistent(self):
        """Attack Lab: 36 attacks, comparing each result with the calculated limit"""
        self.case("C3", "Boundary", "all results agree with the calculation")
        wrong, total = [], 0
        for kind, counts, gaps in (("port_scan", (5, 12, 25), (.3, 20, 58)),
                                   ("repeated_attempts", (5, 6, 30), (1, 5.9, 7)),
                                   ("host_sweep", (5, 6, 10), (.5, 3.9, 5)),
                                   ("syn_flood", (79, 80, 300), (.01, .06, .07))):
            for count in counts:
                for gap in gaps:
                    a, total = self.attack(kind, count, gap), total + 1
                    rules = ("port_scan", "slow_scan") if kind == "port_scan" else (kind,)
                    cfg = settings()
                    due = any(count >= cfg[r]["threshold"] and (cfg[r]["threshold"] - 1) * gap
                              < cfg[r]["window"] for r in rules)
                    # A sweep visits the target first and the decoy eighth.
                    due = due or kind == "host_sweep" and count >= 7
                    if self.caught(a) != due:
                        wrong.append((kind, count, gap))
        self.same(wrong, [], f"{total} of {total} agree")

    def test_lab_limits(self):
        """Attack Lab: unknown attack, outside target, 9,999 ports, gap of 0"""
        self.case("C4", "Failure", "all four refused")
        good = {"kind": "port_scan", "target": SERVER, "count": 5, "gap": 1}
        refused = 0
        for change in ({"kind": "worm"}, {"target": "8.8.8.8"}, {"count": 9999}, {"gap": 0}):
            try:
                validate_attack({**good, **change})
            except ValidationError:
                refused += 1
        self.same(refused, 4, f"{refused} of 4 refused")


if __name__ == "__main__":
    unittest.main()
