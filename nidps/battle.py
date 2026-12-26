"""Class battle: many people attack the same imaginary campus at once.

Players join from their phones with a code and a nickname, no account needed.
They design simulated attacks; one shared firewall answers all of them. The
detector never learns which records belong to a player: the link between a
record and its player is kept here and is used for the score only.
"""
from __future__ import annotations

import hmac
import math
import re
import secrets
import time
from heapq import heapify, heappop, heappush

from .audit import AuditLog
from .models import Flow, ValidationError
from .pipeline import IPS
from .replay import Replay
from .rules import RULES
from .traffic import HOSTS, LAB_LIMITS, START, Builder, add_attack, explain_escape, validate_attack

SPEED = 5                              # simulated seconds per real second
MINUTES = (3, 5, 8)
MAX_PLAYERS, MAX_FLOOD = 60, 600
PAUSE = 3                              # real seconds between two attacks of one player
CODE_LETTERS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"      # no 0/O or 1/I/L
NICKNAME = re.compile(r"[^\W_][\w .'-]{0,14}[\w.]")
# How many connections must get through for full marks.
GOALS = {"port_scan": 25, "repeated_attempts": 40, "host_sweep": 10, "syn_flood": MAX_FLOOD}
LIMITS = {**LAB_LIMITS, "syn_flood": {**LAB_LIMITS["syn_flood"], "count": (10, MAX_FLOOD)}}


def points(launch: dict) -> int:
    """Up to 100 for an attack nobody noticed, and half of that once caught."""
    share = min(1.0, launch["passed"] / GOALS[launch["attack"]["kind"]])
    return round(share * (50 if launch["state"] == "caught" else 100))


class Battle(Replay):
    def __init__(self, audit: AuditLog, get_settings, clock=time.monotonic):
        super().__init__(audit, get_settings)
        self.clock = clock
        self._clear("closed")

    def _clear(self, phase: str):
        self.phase, self.code = phase, ""
        self.players: dict[str, dict] = {}           # token -> player
        self.queue: list[tuple] = []                 # (time, number, record, launch)
        self.names: dict[str, str] = {}              # simulated address -> nickname
        self.news: list[dict] = []
        self.current = None
        self.number = self.next_address = 0

    # ---- the host --------------------------------------------------------------
    def open(self, user: str):
        with self.lock:
            if self.phase == "running":
                raise ValidationError("a battle is still running")
            self._clear("lobby")
            self.status, self.user = "idle", user
            self.run_id += 1
            self._reset([], "Class battle", IPS, SPEED)
            self.code = "".join(secrets.choice(CODE_LETTERS) for _ in range(6))
            self.audit.write("BATTLE_OPEN", "SUCCESS", user)

    def begin(self, minutes, user: str):
        with self.lock:
            if self.phase != "lobby":
                raise ValidationError("open a battle first")
            if minutes not in MINUTES:
                raise ValidationError("unknown battle length")
            if not self.players:
                raise ValidationError("nobody has joined yet")
            length = minutes * 60 * SPEED
            campus = Builder(seed=secrets.randbits(32))
            campus.background(length)
            campus.health_checks(length)
            self._reset(campus.flows, "Class battle", IPS, SPEED)
            self.start = self.now = START
            self.end = START + length
            for flow in campus.flows:
                self._queue(flow, None)
            self.phase = "running"
            self._launch_thread(user, records=len(campus.flows), players=len(self.players))

    def end_now(self, user: str):
        with self.lock:
            if self.phase != "running":
                raise ValidationError("no battle is running")
            self._finish("STOPPED", user)

    def close(self, user: str):
        with self.lock:
            if self.phase == "running":
                self._finish("STOPPED", user)
            self._clear("closed")
            self.status = "idle"

    def remove(self, name, user: str):
        with self.lock:
            token = next((t for t, p in self.players.items() if p["name"] == name), None)
            if token is None:
                raise ValidationError("this player has already left")
            del self.players[token]
            self.names = {ip: n if n != name else "Removed player" for ip, n in self.names.items()}
            self.news = [n for n in self.news if n["name"] != name]
            self.audit.write("BATTLE_REMOVE", "SUCCESS", user, player=name)

    # ---- the players -------------------------------------------------------------
    def join(self, code: str, name: str) -> str:
        with self.lock:
            if self.phase not in ("lobby", "running") or not hmac.compare_digest(
                    code.strip().upper().encode(), self.code.encode()):
                raise ValidationError("this code does not match an open battle")
            name = " ".join(name.split())
            if not NICKNAME.fullmatch(name):
                raise ValidationError("nicknames need 2 to 16 letters or digits")
            if name.casefold() in {p["name"].casefold() for p in self.players.values()}:
                raise ValidationError("this nickname is taken, please choose another one")
            if len(self.players) >= MAX_PLAYERS:
                raise ValidationError("this battle is full")
            token = secrets.token_urlsafe(24)
            self.players[token] = {"name": name, "points": 0, "when": 0.0, "attacks": 0,
                                   "escaped": 0, "launch": None, "ready": 0.0}
            self.audit.write("BATTLE_JOIN", "SUCCESS", "player", player=name)
            return token

    def _player(self, token: str) -> dict:
        if token not in self.players:          # removed by the host a moment ago
            raise ValidationError("you are no longer in this battle")
        return self.players[token]

    def strike(self, token: str, raw):
        with self.lock:
            player = self._player(token)
            if self.phase != "running":
                raise ValidationError("the battle is not running")
            attack = validate_attack(raw)
            if attack["kind"] == "syn_flood" and attack["count"] > MAX_FLOOD:
                raise ValidationError(f"a flood may have at most {MAX_FLOOD} connections here")
            if player["launch"] and player["launch"]["state"] == "running":
                raise ValidationError("your last attack is still under way")
            if self.clock() < player["ready"]:
                raise ValidationError("wait a moment before the next attack")
            source = self._address(player["name"])
            campus = Builder(seed=secrets.randbits(32))
            add_attack(campus, attack, self.now - START + 0.5, source, shuffle=True)
            launch = {"attack": attack, "player": player, "state": "running", "passed": 0,
                      "left": len(campus.flows), "text": "", "rule": None}
            for flow in campus.flows:
                self._queue(flow, launch)
            player["launch"] = launch
            player["attacks"] += 1
            self.audit.write("BATTLE_ATTACK", "STARTED", "player", player=player["name"],
                             source=source, **attack)

    def _address(self, name: str) -> str:
        """Every attack comes from a new address, as real attackers try to do."""
        busy = set(self.pipeline.firewall.blocks)
        busy |= {ip for ip, n in self.names.items()
                 if any(p["name"] == n and p["launch"] and p["launch"]["state"] == "running"
                        for p in self.players.values())}
        for _ in range(254):
            self.next_address = self.next_address % 254 + 1
            ip = f"203.0.113.{self.next_address}"
            if ip not in busy:
                break
        else:
            raise ValidationError("too many attackers are blocked right now, try again soon")
        if ip in self.names:                   # used before: start with a clean slate
            self.queue = [item for item in self.queue if item[2].src != ip]
            heapify(self.queue)
            self.pipeline.detector.forget(ip)
            self.pipeline.firewall.offences.pop(ip, None)
        self.names[ip] = name
        return ip

    # ---- the simulation -------------------------------------------------------------
    def _queue(self, flow: Flow, launch):
        self.number += 1
        heappush(self.queue, (flow.ts, self.number, flow, launch))

    def advance(self, seconds: float):
        with self.lock:
            self.now = min(self.now + seconds, self.end)
            while self.queue and self.queue[0][0] <= self.now:
                _, _, flow, self.current = heappop(self.queue)
                self._step(flow)
                launch = self.current
                if launch:
                    launch["left"] -= 1
                    if not launch["left"] and launch["state"] == "running":
                        self._settle(launch, "escaped", "Nobody noticed. " + explain_escape(
                            launch["attack"], self.pipeline.settings))
            self._log_ended(self.pipeline.firewall.expire(self.now))
            if self.now >= self.end:
                self._finish("FINISHED", self.user)

    def _track(self, flow, decision):
        """Called for every hostile record, before its alerts are written."""
        launch = self.current
        if launch is None or launch["state"] != "running":
            return
        if decision.dropped:
            return self._settle(launch, "caught", "The firewall was already protecting this service.")
        launch["passed"] += 1
        if decision.hits:
            hit = decision.hits[0][0]
            launch["rule"] = hit.rule
            self._settle(launch, "caught", hit.reason)

    def _settle(self, launch, state: str, text: str):
        player = launch["player"]
        launch["state"], launch["text"] = state, text
        score = points(launch)
        player["ready"] = self.clock() + PAUSE
        player["escaped"] += state == "escaped"
        if score > player["points"]:            # only the best attack counts
            player["points"], player["when"] = score, self.now
        if any(p is player for p in self.players.values()):
            self.news.append({"id": len(self.news) + 1, "name": player["name"], "state": state,
                              "title": RULES[launch["attack"]["kind"]]["title"], "points": score,
                              "rule": launch["rule"] and RULES[launch["rule"]]["title"]})

    def _alert(self, hit, response):
        super()._alert(hit, response)
        self.alerts[-1]["player"] = self.names.get(hit.src)

    def _finish(self, outcome, user):
        for player in self.players.values():
            launch = player["launch"]
            if launch and launch["state"] == "running":
                self._settle(launch, "escaped", "Time ran out before anybody noticed.")
        self.phase, self.queue = "finished", []
        super()._finish(outcome, user)

    # ---- what the screens poll ---------------------------------------------------------
    def ranking(self) -> list[dict]:
        return sorted(self.players.values(), key=lambda p: (-p["points"], p["when"]))

    def _left(self) -> int:
        return round((self.end - self.now) / SPEED) if self.phase == "running" else 0

    def screen(self, run_id: int, flow_cursor: int, alert_cursor: int) -> dict:
        """The projector: the shared map and the scoreboard."""
        with self.lock:
            state = self.snapshot(run_id, flow_cursor, alert_cursor)
            state.pop("results")
            return {**state, "phase": self.phase, "code": self.code, "left": self._left(),
                    "names": self.names, "news": self.news[-6:], "minutes": MINUTES,
                    "players": [{k: p[k] for k in ("name", "points", "attacks", "escaped")}
                                | {"busy": bool(p["launch"] and p["launch"]["state"] == "running")}
                                for p in self.ranking()]}

    def phone(self, token: str) -> dict:
        """One player's own screen. It shows nothing about other players' attacks."""
        with self.lock:
            player = self._player(token)
            launch = player["launch"]
            return {"phase": self.phase, "left": self._left(), "name": player["name"],
                    "points": player["points"], "players": len(self.players),
                    "rank": next(i for i, p in enumerate(self.ranking(), 1) if p is player),
                    "wait": max(0, math.ceil((player["ready"] - self.clock()) * 10) / 10),
                    "launch": launch and {
                        "title": RULES[launch["attack"]["kind"]]["title"], "state": launch["state"],
                        "passed": launch["passed"], "count": launch["attack"]["count"],
                        "points": points(launch), "text": launch["text"],
                        "rule": launch["rule"] and RULES[launch["rule"]]["title"]}}


def options() -> dict:
    """What a phone needs to draw the attack form."""
    return {"attacks": [{"id": k, "title": RULES[k]["title"], "about": RULES[k]["about"],
                         "goal": GOALS[k], **LIMITS[k]} for k in LIMITS],
            "targets": [{"id": ip, "name": h["name"]} for ip, h in HOSTS.items() if h["zone"] == "server"]}
