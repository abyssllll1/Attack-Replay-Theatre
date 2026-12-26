"""Generates the simulated campus traffic, both normal and hostile.

Every scenario uses a fixed random seed, so a demo or test gives the same
result on every run. Records are created in memory; nothing is transmitted.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .models import (AUTH_FAIL, HALF_OPEN, NORMAL, OK, REJECTED, Flow,
                     ValidationError, clean_int)
from .rules import RULES

START = datetime(2026, 1, 15, 9, 0, tzinfo=timezone.utc).timestamp()

# The imaginary campus. zone "server" = asset, zone "pc" = internal client.
HOSTS = {
    "10.10.0.10": {"name": "Student portal", "zone": "server", "ports": [80, 443]},
    "10.10.0.20": {"name": "Exam database", "zone": "server", "ports": [22, 5432]},
    "10.10.0.30": {"name": "Mail server", "zone": "server", "ports": [25, 443, 993]},
    "10.10.0.40": {"name": "File server", "zone": "server", "ports": [22, 445]},
    "10.10.0.53": {"name": "DNS server", "zone": "server", "ports": [53]},
    "10.10.0.60": {"name": "Health monitor", "zone": "server", "ports": [443]},
    "10.10.0.99": {"name": "Old backup server", "zone": "server", "ports": [22, 445]},   # the decoy
    "10.10.1.11": {"name": "Lab PC 1", "zone": "pc", "ports": []},
    "10.10.1.12": {"name": "Lab PC 2", "zone": "pc", "ports": []},
    "10.10.1.13": {"name": "Staff PC", "zone": "pc", "ports": []},
    "10.10.1.14": {"name": "Library PC", "zone": "pc", "ports": []},
}
PORTAL, DATABASE, MAIL, FILES, DNS, MONITOR, DECOY = list(HOSTS)[:7]
PCS = [ip for ip, h in HOSTS.items() if h["zone"] == "pc"]
HOME_USERS = ["198.51.100.21", "198.51.100.34", "198.51.100.57", "198.51.100.80"]
ATTACKER_A, ATTACKER_B, ATTACKER_C = "203.0.113.66", "203.0.113.99", "203.0.113.150"

SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
              1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]


class Builder:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.flows: list[Flow] = []

    def add(self, t, src, dst, port, outcome=OK, label=NORMAL, proto="TCP", size=None):
        if size is None:
            size = self.rng.randint(400, 60000) if outcome == OK else self.rng.randint(40, 400)
        self.flows.append(Flow(round(START + t, 3), src, dst, port, proto, outcome, size, label))

    # ---- normal behaviour -------------------------------------------------
    def background(self, duration: float, rate: float = 2.5):
        """Ordinary campus use, including the small mistakes real users make."""
        rng, t = self.rng, 0.0
        while True:
            t += rng.expovariate(rate)
            if t >= duration:
                break
            pick = rng.random()
            if pick < 0.36:
                self.add(t, rng.choice(HOME_USERS), PORTAL, 443)
            elif pick < 0.62:
                self.add(t, rng.choice(PCS), PORTAL, 443)
            elif pick < 0.78:
                self.add(t, rng.choice(PCS), DNS, 53, proto="UDP", size=rng.randint(60, 300))
            elif pick < 0.88:
                self.add(t, rng.choice(PCS), MAIL, 993)
            elif pick < 0.96:
                self.add(t, rng.choice(PCS), FILES, 445)
            else:
                self.add(t, PORTAL, DATABASE, 5432)
        # One user mistypes a password twice, then gets in.
        user = rng.choice(PCS)
        at = duration * 0.4
        for i, result in enumerate((AUTH_FAIL, AUTH_FAIL, OK)):
            self.add(at + i * 5, user, FILES, 445, result)

    def health_checks(self, duration: float):
        """The monitor contacts every machine each minute: harmless, but it
        looks exactly like a host sweep. That is why it is on the trusted list."""
        t = 12.0
        while t < duration:
            for i, ip in enumerate(ip for ip in HOSTS if ip != MONITOR):
                self.add(t + i * 0.4, MONITOR, ip, 9100, size=300)
            t += 60

    def mistyped_password(self, t, src, tries, gap=3.0):
        for i in range(tries):
            self.add(t + i * gap, src, FILES, 445, AUTH_FAIL)
        self.add(t + tries * gap, src, FILES, 445, OK)

    # ---- simulated attacks ------------------------------------------------
    def port_scan(self, t, src, dst, ports=None, gap=0.35, label="port_scan"):
        ports = list(ports or SCAN_PORTS)
        self.rng.shuffle(ports)
        for i, port in enumerate(ports):
            is_open = port in HOSTS.get(dst, {}).get("ports", [])
            self.add(t + i * gap, src, dst, port, OK if is_open else REJECTED, label)

    def repeated_attempts(self, t, src, dst, port, tries=40, gap=0.8):
        for i in range(tries):
            self.add(t + i * gap + self.rng.uniform(0, 0.2), src, dst, port,
                     AUTH_FAIL, "repeated_attempts")

    def host_sweep(self, t, src, port=445, gap=0.6, rounds=2):
        for r in range(rounds):
            for i, ip in enumerate(HOSTS):
                self.add(t + (r * len(HOSTS) + i) * gap, src, ip, port,
                         OK if port in HOSTS[ip]["ports"] else REJECTED, "host_sweep")

    def patient_probe(self, t, src, port=445, gap=60):
        """One quiet knock per machine and minute. Every counting rule stays
        silent, because nothing ever adds up. The decoy needs only one."""
        for i, ip in enumerate((FILES, PORTAL, MAIL, DATABASE, DECOY, DNS, MONITOR)):
            self.add(t + i * gap, src, ip, port,
                     OK if port in HOSTS[ip]["ports"] else REJECTED, "decoy_contact")

    def syn_flood(self, t, dst, port, count=900, seconds=18.0):
        """Many forged sources, so blocking one address at a time cannot work."""
        for i in range(count):
            src = f"192.0.2.{self.rng.randint(1, 254)}"
            self.add(t + seconds * i / count, src, dst, port, HALF_OPEN, "syn_flood", size=60)


def _normal(b: Builder):
    b.background(120)
    b.health_checks(120)


def _port_scan(b: Builder):
    b.background(75)
    b.port_scan(20, ATTACKER_A, DATABASE)
    b.port_scan(32, ATTACKER_A, PORTAL)


def _repeated(b: Builder):
    b.background(90)
    b.repeated_attempts(20, ATTACKER_B, DATABASE, 22, tries=60)


def _sweep(b: Builder):
    b.background(75)
    b.health_checks(75)
    b.host_sweep(25, "10.10.1.12")      # an infected lab PC, inside the campus


def _slow(b: Builder):
    b.background(900, rate=0.5)
    b.port_scan(60, ATTACKER_C, DATABASE, gap=32, label="slow_scan")


def _flood(b: Builder):
    b.background(75, rate=4)
    b.syn_flood(25, PORTAL, 443)
    # A genuine first-time visitor during the flood. The shield turns them
    # away: a known cost of this response, and visible in the evaluation.
    for t in (34, 41):
        b.add(t, "198.51.100.99", PORTAL, 443)


def _decoy(b: Builder):
    b.background(480, rate=0.8)
    b.health_checks(480)            # the trusted monitor may visit the decoy
    b.patient_probe(30, ATTACKER_A)


def _story(b: Builder):
    b.background(170)
    b.health_checks(170)
    b.host_sweep(20, ATTACKER_A, port=22, rounds=1)
    b.port_scan(45, ATTACKER_B, DATABASE)
    b.repeated_attempts(75, ATTACKER_C, DATABASE, 22, tries=45)
    b.syn_flood(130, PORTAL, 443)


def _hard(b: Builder):
    b.background(1500, rate=0.4)
    # One new port every 58 s: at most 11 fit in the 10 minute window.
    b.port_scan(30, ATTACKER_C, DATABASE, gap=58, label="slow_scan")
    b.mistyped_password(300, "10.10.1.13", tries=5)    # just under the limit
    b.mistyped_password(700, "10.10.1.14", tries=8)    # forgetful, not hostile


@dataclass(frozen=True)
class Scenario:
    title: str
    watch: str
    seed: int
    speed: int
    build: Callable[[Builder], None]


SCENARIOS = {
    "normal": Scenario(
        "Normal campus day",
        "Students browse, send mail and open files. One mistypes a password twice. "
        "Nothing should be blocked.", 11, 5, _normal),
    "port_scan": Scenario(
        "Port scan",
        "An outsider tries one door after another on the exam database, then on the portal.",
        12, 2, _port_scan),
    "repeated_attempts": Scenario(
        "Repeated connection attempts",
        "An outsider keeps guessing the remote login of the exam database.", 13, 2, _repeated),
    "host_sweep": Scenario(
        "Host sweep from inside",
        "An infected lab PC looks for file sharing on every machine. The health monitor "
        "does something similar, but is trusted.", 14, 2, _sweep),
    "slow_scan": Scenario(
        "Slow, quiet scan",
        "The attacker waits 32 seconds between ports to stay under the fast scan rule.",
        15, 20, _slow),
    "syn_flood": Scenario(
        "Connection flood",
        "Hundreds of forged addresses half-open connections to the portal. Blocking them "
        "one by one is useless, so the service is shielded instead.", 16, 2, _flood),
    "decoy": Scenario(
        "Decoy trap",
        "The attacker knocks once a minute, too slowly for every counting rule. "
        "One of the servers is a decoy that nobody honest ever visits.", 19, 20, _decoy),
    "full_story": Scenario(
        "Full attack story",
        "Four attackers in sequence: sweep, port scan, password guessing, then a flood.",
        17, 4, _story),
    "hard_cases": Scenario(
        "Hard cases",
        "Built to defeat the default rules: a scan slow enough to escape, and a forgetful "
        "user who looks like an attacker.", 18, 40, _hard),
}


# ---- Attack Lab: attacks designed by the user ---------------------------------
LAB_LIMITS = {        # attack: (what is counted, count range, seconds-between range)
    "port_scan": {"unit": "ports to try", "count": (2, 60), "gap": (0.05, 120)},
    "repeated_attempts": {"unit": "password guesses", "count": (2, 200), "gap": (0.1, 120)},
    "host_sweep": {"unit": "machines to contact", "count": (2, len(HOSTS)), "gap": (0.1, 120)},
    "syn_flood": {"unit": "half-open connections", "count": (10, 2000), "gap": (0.005, 1)},
}
LAB_LEAD = 10           # seconds of normal traffic before and after the attack


def validate_attack(raw) -> dict:
    """Check the Attack Lab form. Only imaginary campus servers are targets."""
    if not isinstance(raw, dict):
        raise ValidationError("the attack is missing")
    kind, target = raw.get("kind"), raw.get("target")
    if not isinstance(kind, str) or kind not in LAB_LIMITS:
        raise ValidationError("unknown attack")
    if not isinstance(target, str) or HOSTS.get(target, {}).get("zone") != "server":
        raise ValidationError("the target must be a campus server")
    limits = LAB_LIMITS[kind]
    count = clean_int(raw.get("count"), *limits["count"], limits["unit"])
    low, high = limits["gap"]
    gap = raw.get("gap")
    if isinstance(gap, bool) or not isinstance(gap, (int, float)) or not low <= gap <= high:
        raise ValidationError(f"seconds between connections must be between {low} and {high}")
    return {"kind": kind, "target": target, "count": count, "gap": round(gap, 3)}


def generate_attack(attack: dict) -> list[Flow]:
    """The user's attack, hidden in normal campus traffic."""
    duration = 2 * LAB_LEAD + attack["count"] * attack["gap"]
    b = Builder(seed=99)
    b.background(duration, rate=min(2.5, 900 / duration))
    add_attack(b, attack, LAB_LEAD, ATTACKER_A)
    return sorted(b.flows, key=lambda f: f.ts)


def add_attack(b: Builder, attack: dict, at: float, src: str, shuffle=False):
    """Turn one validated attack into records that start `at` seconds in."""
    kind, target = attack["kind"], attack["target"]
    count, gap = attack["count"], attack["gap"]
    ports = HOSTS[target]["ports"]
    if kind == "port_scan":
        pool = SCAN_PORTS + [p for p in range(8000, 8100) if p not in SCAN_PORTS]
        b.port_scan(at, src, target, ports=pool[:count], gap=gap)
    elif kind == "repeated_attempts":
        for i in range(count):
            b.add(at + i * gap, src, target, ports[0], AUTH_FAIL, kind)
    elif kind == "host_sweep":
        others = [ip for ip in HOSTS if ip != target]
        if shuffle:
            b.rng.shuffle(others)
        for i, ip in enumerate([target] + others[:count - 1]):
            b.add(at + i * gap, src, ip, 445,
                  OK if 445 in HOSTS[ip]["ports"] else REJECTED, kind)
    else:
        b.syn_flood(at, target, ports[0], count=count, seconds=count * gap)


def explain_escape(attack: dict, settings: dict) -> str:
    """Say why the rules did not fire for a user-designed attack."""
    kind, count, gap = attack["kind"], attack["count"], attack["gap"]
    if kind == "host_sweep" and ATTACKER_A in settings["trusted"]:
        return "The attacker's address is on the trusted list."
    parts = []
    for rule in ("port_scan", "slow_scan") if kind == "port_scan" else (kind,):
        cfg, title = settings[rule], RULES[rule]["title"]
        if not cfg["enabled"]:
            parts.append(f"The {title.lower()} rule is switched off.")
            continue
        most = min(count, math.ceil(round(cfg["window"] / gap, 6)))
        parts.append(f"{title} rule: the most it saw in {cfg['window']} seconds was {most}, "
                     f"and the limit is {cfg['threshold']} {RULES[rule]['unit']}.")
    return " ".join(parts)


def generate(name: str) -> list[Flow]:
    scenario = SCENARIOS[name]
    builder = Builder(scenario.seed)
    scenario.build(builder)
    return sorted(builder.flows, key=lambda f: f.ts)
