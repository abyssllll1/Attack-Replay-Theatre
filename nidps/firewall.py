"""Simulated firewall. It changes only the replay, never the real computer."""
from __future__ import annotations

from .models import OK, Flow

MAX_BLOCK = 86400


class Firewall:
    def __init__(self, settings: dict):
        self.settings = settings
        self.blocks: dict[str, dict] = {}         # source address -> block
        self.shields: dict[tuple, dict] = {}      # (host, port) -> shield
        self.offences: dict[str, int] = {}
        self.known_good: set[tuple] = set()       # (source, host, port)

    def check(self, flow: Flow) -> str | None:
        """Return why the connection is dropped, or None to let it pass."""
        block = self.blocks.get(flow.src)
        if block:
            block["dropped"] += 1
            return "source blocked"
        shield = self.shields.get((flow.dst, flow.dport))
        if shield and (flow.src, flow.dst, flow.dport) not in self.known_good:
            shield["dropped"] += 1
            return "service shielded"
        return None

    def learn(self, flow: Flow):
        if flow.outcome == OK:
            self.known_good.add((flow.src, flow.dst, flow.dport))

    def block(self, src: str, now: float, seconds: int, why: str) -> dict | None:
        """Block a source. Each repeat offence doubles the time."""
        if src in self.settings["never_block"]:
            return None
        self.offences[src] = self.offences.get(src, 0) + 1
        seconds = min(seconds * 2 ** min(self.offences[src] - 1, 16), MAX_BLOCK)
        self.blocks[src] = {"src": src, "since": now, "until": now + seconds,
                            "why": why, "offence": self.offences[src], "dropped": 0}
        return self.blocks[src]

    def shield(self, dst: str, port: int, now: float, seconds: int) -> dict:
        """Admit only sources that already completed a connection to the
        service. Used for floods, where source addresses are forged."""
        old = self.shields.get((dst, port))
        self.shields[(dst, port)] = {
            "dst": dst, "port": port, "since": old["since"] if old else now,
            "until": now + seconds, "dropped": old["dropped"] if old else 0}
        return self.shields[(dst, port)]

    def unblock(self, src: str) -> dict | None:
        return self.blocks.pop(src, None)

    def expire(self, now: float) -> list[dict]:
        ended = [self.blocks.pop(k) for k in [k for k, b in self.blocks.items() if b["until"] <= now]]
        ended += [self.shields.pop(k) for k in [k for k, s in self.shields.items() if s["until"] <= now]]
        return ended
