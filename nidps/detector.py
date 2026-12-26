"""The intrusion detection rules.

Each rule counts something inside a sliding time window and fires when the
count reaches the threshold. A hit carries the records that caused it, so the
dashboard can explain every decision.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from .models import FAILED, HALF_OPEN, Flow
from .rules import RULES

EVIDENCE_LIMIT = 40


class Window:
    """Sliding window that counts distinct values. An event leaves the window
    once it is `seconds` old, so an event exactly that old no longer counts."""

    def __init__(self):
        self.items = deque()
        self.counts = Counter()

    def expire(self, now, seconds):
        while self.items and self.items[0][0] <= now - seconds:
            _, value, _ = self.items.popleft()
            self.counts[value] -= 1
            if not self.counts[value]:
                del self.counts[value]

    def add(self, flow, value, seconds) -> int:
        self.expire(flow.ts, seconds)
        self.items.append((flow.ts, value, flow))
        self.counts[value] += 1
        return len(self.counts)

    def evidence(self) -> list[Flow]:
        """The newest record for each distinct value, oldest first."""
        latest = {value: flow for _, value, flow in self.items}
        return sorted(latest.values(), key=lambda f: f.ts)[-EVIDENCE_LIMIT:]


@dataclass
class Hit:
    rule: str
    ts: float
    src: str
    dst: str
    dport: int | None
    count: int
    threshold: int
    window: int
    span: float
    reason: str
    trigger: Flow
    evidence: list[Flow] = field(default_factory=list)


class Detector:
    def __init__(self, settings: dict):
        self.settings = settings
        self.windows: dict[tuple, Window] = {}
        self.quiet_until: dict[tuple, float] = {}
        self.serial = 0
        self.last_prune = 0.0

    def observe(self, flow: Flow) -> list[Hit]:
        """Feed one record through every rule. Reads metadata only."""
        self.serial += 1
        self._prune(flow.ts)
        trusted = flow.src in self.settings["trusted"]
        pair = (flow.src, flow.dst)
        hits = []

        scan = self._check("port_scan", pair, flow, flow.dport)
        if scan:
            # Same behaviour, so do not raise the slow rule for it as well.
            self.quiet_until[("slow_scan", pair)] = \
                flow.ts + self.settings["slow_scan"]["window"]
        slow = self._check("slow_scan", pair, flow, flow.dport)
        hits += [scan, slow]
        if flow.outcome in FAILED:
            hits.append(self._check("repeated_attempts", pair + (flow.dport,), flow, self.serial))
        if not trusted:
            hits.append(self._check("host_sweep", (flow.src, flow.dport), flow, flow.dst))
        if flow.outcome == HALF_OPEN:
            hits.append(self._check("syn_flood", (flow.dst, flow.dport), flow, self.serial))
        elif flow.dst in self.settings["decoys"] and not trusted:
            # Half-open records are left out: their source may be forged, and
            # blocking it could punish an innocent address.
            hits.append(self._check("decoy_contact", pair, flow, self.serial))
        return [h for h in hits if h]

    def forget(self, src: str):
        """Drop the per-source counters after a block, so that the source is
        judged on new behaviour once the block ends."""
        for key in [k for k in self.windows if k[0] != "syn_flood" and k[1][0] == src]:
            del self.windows[key]
        for key in [k for k in self.quiet_until if k[0] != "syn_flood" and k[1][0] == src]:
            del self.quiet_until[key]

    def _check(self, rule, key, flow, value) -> Hit | None:
        cfg = self.settings[rule]
        if not cfg["enabled"]:
            return None
        window = self.windows.setdefault((rule, key), Window())
        count = window.add(flow, value, cfg["window"])
        if count < cfg["threshold"] or flow.ts < self.quiet_until.get((rule, key), 0):
            return None
        self.quiet_until[(rule, key)] = flow.ts + cfg["window"]
        span = flow.ts - window.items[0][0]
        return Hit(rule, flow.ts,
                   "many sources" if rule == "syn_flood" else flow.src,
                   "many machines" if rule == "host_sweep" else flow.dst,
                   None if rule in ("port_scan", "slow_scan") else flow.dport,
                   count, cfg["threshold"], cfg["window"], round(span, 1),
                   self._reason(rule, flow, count, cfg, span, window),
                   flow, window.evidence())

    @staticmethod
    def _reason(rule, flow, count, cfg, span, window) -> str:
        if rule == "decoy_contact":
            return (f"{flow.src} contacted the decoy {flow.dst} on port {flow.dport}. "
                    "Nothing real runs there, so no honest user has a reason to do this.")
        limit = f"The limit is {cfg['threshold']} in {cfg['window']} seconds."
        took = f"{span:.0f} seconds" if span >= 1 else "under a second"
        if rule in ("port_scan", "slow_scan"):
            return f"{flow.src} tried {count} {RULES[rule]['unit']} on {flow.dst} in {took}. {limit}"
        if rule == "repeated_attempts":
            return f"{flow.src} failed {count} times on {flow.dst} port {flow.dport} in {took}. {limit}"
        if rule == "host_sweep":
            return f"{flow.src} contacted port {flow.dport} on {count} machines in {took}. {limit}"
        sources = len({f.src for _, _, f in window.items})
        return (f"{flow.dst} port {flow.dport} received {count} half-open connections "
                f"from {sources} addresses in {took}. {limit}")

    def _prune(self, now):
        """Free memory of idle sources."""
        if now - self.last_prune < 60:
            return
        self.last_prune = now
        for key in list(self.windows):
            self.windows[key].expire(now, self.settings[key[0]]["window"])
            if not self.windows[key].items:
                del self.windows[key]
        self.quiet_until = {k: t for k, t in self.quiet_until.items() if t > now}
