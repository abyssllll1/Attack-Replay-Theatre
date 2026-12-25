"""One record in, one decision out. Used by the live replay AND by the
evaluation, so the numbers in the report describe the code shown in the demo."""
from __future__ import annotations

from dataclasses import dataclass, field

from .detector import Detector, Hit
from .firewall import Firewall
from .models import Flow

IDS, IPS = "ids", "ips"      # detect only / detect and block


@dataclass
class Decision:
    dropped: str | None = None
    hits: list[tuple[Hit, dict | None]] = field(default_factory=list)   # (hit, response)
    ended: list[dict] = field(default_factory=list)


class Pipeline:
    def __init__(self, settings: dict, mode: str = IPS):
        self.settings, self.mode = settings, mode
        self.detector = Detector(settings)
        self.firewall = Firewall(settings)

    def process(self, flow: Flow) -> Decision:
        decision = Decision(ended=self.firewall.expire(flow.ts))
        decision.dropped = self.firewall.check(flow)
        if decision.dropped:
            return decision
        self.firewall.learn(flow)
        for hit in self.detector.observe(flow):
            decision.hits.append((hit, self._respond(hit) if self.mode == IPS else None))
        return decision

    def _respond(self, hit: Hit) -> dict | None:
        seconds = self.settings[hit.rule]["block"]
        if hit.rule == "syn_flood":
            return self.firewall.shield(hit.dst, hit.dport, hit.ts, seconds)
        if hit.src in self.firewall.blocks:        # a second rule on the same record
            return self.firewall.blocks[hit.src]
        response = self.firewall.block(hit.src, hit.ts, seconds, hit.rule)
        if response:
            self.detector.forget(hit.src)
        return response
