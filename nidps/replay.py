"""Plays a list of traffic records through the pipeline at a chosen speed."""
from __future__ import annotations

import threading
import time

from .audit import AuditLog
from .evaluation import attack_unit
from .models import NORMAL, Flow, ValidationError, iso
from .pipeline import IDS, IPS, Pipeline
from .rules import RULES
from .traffic import HOSTS, explain_escape

SPEEDS = (1, 2, 5, 10, 20, 40, 100)
BUCKETS = 120
MAX_SEND = 400          # records per poll sent to the map


def flow_view(f: Flow) -> dict:
    return {"time": iso(f.ts), "src": f.src, "dst": f.dst, "port": f.dport,
            "proto": f.proto, "outcome": f.outcome}


class Replay:
    def __init__(self, audit: AuditLog, get_settings):
        self.audit, self.get_settings = audit, get_settings
        self.lock = threading.RLock()
        self.run_id = 0
        self.status = "idle"
        self.user = "system"
        self._reset([], "", IPS, 1)

    def _reset(self, flows, title, mode, speed):
        self.flows, self.title, self.speed = flows, title, speed
        self.pipeline = Pipeline(self.get_settings(), mode)
        self.start = flows[0].ts if flows else 0.0
        self.end = flows[-1].ts if flows else 0.0
        self.now, self.position = self.start, 0
        self.feed: list[tuple] = []
        self.alerts: list[dict] = []
        self.labelled = bool(flows) and all(f.label for f in flows)
        self.totals = {"seen": 0, "blocked": 0, "attack_passed": 0, "attack_blocked": 0,
                       "normal_blocked": 0}
        self.attack = None                 # set for Attack Lab replays
        self.attackers: dict[tuple, dict] = {}
        self.buckets = [[0, 0, 0] for _ in range(BUCKETS)]     # normal, suspicious, blocked

    # ---- controls ----------------------------------------------------------
    def play(self, flows: list[Flow], title: str, mode: str, speed: int, user: str,
             attack: dict | None = None):
        if mode not in (IDS, IPS) or speed not in SPEEDS:
            raise ValidationError("unknown mode or speed")
        with self.lock:
            if self.status in ("running", "paused"):
                self._finish("STOPPED", user)
            self._reset(flows, title, mode, speed)
            self.attack = attack
            self._launch_thread(user, records=len(flows))

    def _launch_thread(self, user: str, **details):
        self.run_id += 1
        self.status, self.user = "running", user
        self.audit.write("REPLAY_START", "STARTED", user, traffic=self.title,
                         mode=self.pipeline.mode, **details)
        threading.Thread(target=self._run, args=(self.run_id,), daemon=True).start()

    def control(self, action: str, value=None, user="system"):
        with self.lock:
            if action == "pause" and self.status == "running":
                self.status = "paused"
            elif action == "resume" and self.status == "paused":
                self.status = "running"
            elif action == "stop" and self.status in ("running", "paused"):
                self._finish("STOPPED", user)
            elif action == "speed" and value in SPEEDS:
                self.speed = value
            else:
                raise ValidationError("that control is not available now")

    def _run(self, run_id):
        last = time.monotonic()
        while True:
            time.sleep(0.05)
            with self.lock:
                now = time.monotonic()
                elapsed, last = now - last, now
                if run_id != self.run_id or self.status not in ("running", "paused"):
                    return
                if self.status == "running":
                    self.advance(elapsed * self.speed)

    def advance(self, seconds: float):
        """Move simulated time forward. Tests call this directly."""
        with self.lock:
            self.now = min(self.now + seconds, self.end)
            while self.position < len(self.flows) and self.flows[self.position].ts <= self.now:
                self._step(self.flows[self.position])
                self.position += 1
            self._log_ended(self.pipeline.firewall.expire(self.now))
            if self.position >= len(self.flows):
                self._finish("FINISHED", self.user)

    # ---- one record ----------------------------------------------------------
    def _step(self, flow: Flow):
        decision = self.pipeline.process(flow)
        self._log_ended(decision.ended)
        self.totals["seen"] += 1
        hostile = flow.label not in (None, NORMAL)
        if decision.dropped:
            self.totals["blocked"] += 1
            self.totals["attack_blocked" if hostile else "normal_blocked"] += flow.label is not None
        elif hostile:
            self.totals["attack_passed"] += 1
        if hostile:
            self._track(flow, decision)
        verdict = "blocked" if decision.dropped else "alert" if decision.hits else "passed"
        spread = max(self.end - self.start, 0.001)
        bucket = self.buckets[min(int((flow.ts - self.start) / spread * BUCKETS), BUCKETS - 1)]
        bucket[2 if decision.dropped else 1 if flow.outcome != "OK" else 0] += 1
        self.feed.append((flow.src, flow.dst, flow.dport, flow.outcome, verdict))
        for hit, response in decision.hits:
            self._alert(hit, response)

    def _track(self, flow, decision):
        """Per attacker: when it was noticed and how much got through. Uses the
        truth labels, so it feeds the report only, never the detector."""
        one = self.attackers.setdefault(attack_unit(flow), {
            "kind": flow.label, "src": "many sources" if flow.label == "syn_flood" else flow.src,
            "first": flow.ts, "caught_after": None, "rule": None, "passed": 0, "stopped": 0})
        one["stopped" if decision.dropped else "passed"] += 1
        if decision.hits and one["rule"] is None:
            one["caught_after"] = round(flow.ts - one["first"], 1)
            one["rule"] = decision.hits[0][0].rule

    def _results(self) -> dict | None:
        """Shown once the replay is over, so the ending is not given away."""
        if self.status not in ("finished", "stopped"):
            return None
        rows = [{**{k: v for k, v in a.items() if k != "first"}, "title": RULES[a["kind"]]["title"],
                 "time": iso(a["first"])} for a in self.attackers.values()]
        escaped = self.attack and rows and rows[0]["rule"] is None and self.status == "finished"
        return {"attackers": rows,
                "why_escaped": explain_escape(self.attack, self.pipeline.settings) if escaped else None}

    def _alert(self, hit, response):
        info = RULES[hit.rule]
        if response is None:
            protected = hit.src in self.pipeline.settings["never_block"]
            action = "Detected only. Blocking is switched off." if self.pipeline.mode == IDS else (
                "Alert only. This address is on the never-block list." if protected else "Alert only.")
            outcome = "DETECTED"
        elif hit.rule == "syn_flood":
            action = (f"Port {hit.dport} on {hit.dst} is shielded for "
                      f"{int(response['until'] - hit.ts)} seconds. Only sources that connected "
                      "successfully before are let in.")
            outcome = "SHIELDED"
        else:
            again = f" (offence {response['offence']}, time doubled)" if response["offence"] > 1 else ""
            action = f"{hit.src} is blocked for {int(response['until'] - hit.ts)} seconds{again}."
            outcome = "BLOCKED"
        alert = {"id": len(self.alerts) + 1, "rule": hit.rule, "title": info["title"],
                 "severity": info["severity"], "unit": info["unit"], "meaning": info["meaning"],
                 "technique": info["technique"], "advice": info["advice"],
                 "time": iso(hit.ts), "offset": round(hit.ts - self.start, 1),
                 "src": hit.src, "dst": hit.dst, "port": hit.dport,
                 "src_name": HOSTS.get(hit.src, {}).get("name"),
                 "dst_name": HOSTS.get(hit.dst, {}).get("name"),
                 "count": hit.count, "threshold": hit.threshold, "window": hit.window,
                 "span": hit.span, "reason": hit.reason, "action": action, "outcome": outcome,
                 "evidence": [flow_view(f) for f in hit.evidence]}
        self.alerts.append(alert)
        common = {"source": hit.src, "destination": hit.dst, "port": hit.dport,
                  "event_time": alert["time"], "alert": alert["id"], "run": self.run_id,
                  "replay_of": self.user}
        self.audit.write("ALERT", "DETECTED", rule=hit.rule, reason=hit.reason, **common)
        if response:
            self.audit.write("SHIELD" if outcome == "SHIELDED" else "BLOCK", outcome,
                             until=iso(response["until"]), **common)

    def _log_ended(self, ended):
        for item in ended:
            self.audit.write("BLOCK_ENDED", "EXPIRED",
                             source=item.get("src", "any"), destination=item.get("dst", "any"),
                             dropped=item["dropped"], run=self.run_id, replay_of=self.user)

    def _finish(self, outcome, user):
        self.status = "finished" if outcome == "FINISHED" else "stopped"
        self.audit.write("REPLAY_END", outcome, user, traffic=self.title,
                         seen=self.totals["seen"], blocked=self.totals["blocked"],
                         alerts=len(self.alerts), run=self.run_id)

    # ---- manual firewall actions ------------------------------------------------
    def block(self, src: str, user: str):
        with self.lock:
            block = self.pipeline.firewall.block(src, self.now, 120, "manual")
            if not block:
                raise ValidationError("this address is on the never-block list")
            self.audit.write("BLOCK", "BLOCKED", user, source=src, until=iso(block["until"]),
                             manual=True, run=self.run_id)

    def unblock(self, src: str, user: str):
        with self.lock:
            block = self.pipeline.firewall.unblock(src)
            if not block:
                raise ValidationError("this address is not blocked")
            self.audit.write("UNBLOCK", "ALLOWED", user, source=src, dropped=block["dropped"],
                             run=self.run_id)

    # ---- what the dashboard polls -------------------------------------------------
    def snapshot(self, run_id: int, flow_cursor: int, alert_cursor: int) -> dict:
        with self.lock:
            if run_id != self.run_id:
                flow_cursor = alert_cursor = 0
            fresh = self.feed[flow_cursor:]
            fw = self.pipeline.firewall
            return {
                "run": self.run_id, "status": self.status, "title": self.title,
                "mode": self.pipeline.mode, "speed": self.speed, "labelled": self.labelled,
                "clock": iso(self.now) if self.flows else None,
                "elapsed": round(self.now - self.start, 1),
                "duration": round(self.end - self.start, 1),
                "totals": self.totals, "alert_count": len(self.alerts),
                "flow_cursor": len(self.feed), "flows": fresh[-MAX_SEND:],
                "alerts": self.alerts[alert_cursor:],
                "blocks": [{**{k: b[k] for k in ("src", "why", "offence", "dropped")},
                            "left": round(b["until"] - self.now)} for b in fw.blocks.values()],
                "shields": [{**{k: s[k] for k in ("dst", "port", "dropped")},
                             "left": round(s["until"] - self.now)} for s in fw.shields.values()],
                "buckets": self.buckets, "attack": self.attack, "results": self._results(),
            }


class Busy(Exception):
    """Every replay place is in use."""


class Replays:
    """Gives each user a private replay, and frees the ones nobody watches."""
    LIMIT, WATCHED = 25, 60           # places, seconds since the last request

    def __init__(self, audit: AuditLog, get_settings, clock=time.monotonic):
        self.make = lambda: Replay(audit, get_settings)
        self.clock = clock
        self.lock = threading.Lock()
        self.items: dict[str, list] = {}         # user -> [replay, last used]

    def of(self, user: str) -> Replay:
        with self.lock:
            now = self.clock()
            if user not in self.items:
                if len(self.items) >= self.LIMIT:
                    oldest = min(self.items, key=lambda u: self.items[u][1])
                    if now - self.items[oldest][1] < self.WATCHED:
                        raise Busy
                    old = self.items.pop(oldest)[0]
                    if old.status in ("running", "paused"):
                        old.control("stop")
                self.items[user] = [self.make(), now]
            self.items[user][1] = now
            return self.items[user][0]
