"""Web server for the dashboard.

By default it listens on this computer only. With a public host name (used on
Render) it also accepts that name, sends the session cookie over HTTPS only,
and replaces the first-time setup page with visitor sign-up. Visitors are always
analysts, so a stranger can never become the admin.
"""
from __future__ import annotations

import csv
import io
import json
import os
import threading
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import battle, evaluation, qr
from .audit import AuditLog
from .auth import Auth, AuthError, Locked, WrongLogin, allowed
from .importer import MAX_BYTES, parse_csv
from .models import ValidationError, clean_ip
from .pipeline import IDS, IPS
from .replay import SPEEDS, Busy, Replays
from .rules import LIMITS, RULES, RuleStore
from .traffic import (HOSTS, LAB_LIMITS, SCENARIOS, generate, generate_attack,
                      validate_attack)

ROOT = Path(__file__).resolve().parent.parent
STATIC = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
          **{f"/{name}.js": (f"{name}.js", "text/javascript")
             for name in ("app", "battle", "common", "gate", "join", "lab", "map", "report", "tour")},
          "/join": ("join.html", "text/html")}
COOKIE, PLAYER_COOKIE = "nidps_session", "nidps_player"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class App:
    """Everything the request handler needs, kept apart from HTTP details."""

    def __init__(self, data: Path, public_host: str | None = None):
        self.public_host = public_host
        data.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(data)
        self.auth = Auth(data)
        self.rules = RuleStore(ROOT / "config" / "rules.json", data / "rules.json")
        if self.rules.load_error:
            self.audit.write("SETTINGS_LOAD", "FAILED", reason=self.rules.load_error)
        self.replays = Replays(self.audit, lambda: self.rules.current)
        self.battle = battle.Battle(self.audit, lambda: self.rules.current)


class HttpError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


class Handler(BaseHTTPRequestHandler):
    app: App
    server_version, sys_version = "NIDPS", ""
    protocol_version = "HTTP/1.1"
    timeout = 120

    def log_message(self, *args):       # security events go to the audit log
        pass

    # ---- entry points ----------------------------------------------------------
    def do_GET(self):
        self._handle(self._get)

    def do_POST(self):
        self._handle(self._post)

    def _handle(self, action):
        try:
            url = urlsplit(self.path)
            if url.path == "/healthz":      # asked by the hosting service itself
                return self._send(b"ok", "text/plain")
            self._check_host()
            action(url)
        except HttpError as err:
            self._json({"error": err.message, **err.extra}, err.status)
        except (ValidationError, AuthError) as err:
            self._json({"error": str(err)[:1].upper() + str(err)[1:]}, 400)
        except Busy:
            self._json({"error": "Many people are using the simulator. Please try again in a minute."}, 503)
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as err:         # no internal details reach the browser
            self.app.audit.write("SERVER_ERROR", "FAILED", kind=type(err).__name__)
            self._json({"error": "Something went wrong inside the server."}, 500)

    def _check_host(self):
        """Refuse foreign host names (stops DNS rebinding from a web page)."""
        port = self.server.server_address[1]
        names = {f"127.0.0.1:{port}", f"localhost:{port}", self.app.public_host}
        if (self.headers.get("Host") or "") not in names:
            self.close_connection = True
            raise HttpError(403, "Unknown host.")

    # ---- access control ----------------------------------------------------------
    def _token(self, name=COOKIE):
        try:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return jar[name].value if name in jar else None

    def _player(self) -> str:
        """Phones in a class battle have no account, only a random code."""
        token = self._token(PLAYER_COOKIE)
        if token not in self.app.battle.players:
            raise HttpError(401, "Please join the battle first.")
        return token

    def _need(self, permission: str) -> dict:
        session = self.app.auth.session(self._token())
        if not session:
            raise HttpError(401, "Please sign in.")
        if not allowed(session["role"], permission):
            self.app.audit.write("ACCESS", "DENIED", session["user"], needed=permission,
                                 path=urlsplit(self.path).path)
            raise HttpError(403, "Your role is not allowed to do this. The attempt was logged.")
        return session

    # ---- GET ------------------------------------------------------------------------
    def _get(self, url):
        app, query = self.app, parse_qs(url.query)
        if url.path in STATIC:
            name, kind = STATIC[url.path]      # fixed list, so no path traversal
            return self._send((ROOT / "web" / name).read_bytes(), kind + "; charset=utf-8")
        if url.path == "/api/session":
            session = app.auth.session(self._token())
            return self._json({"setup_needed": app.auth.setup_needed and not app.public_host,
                               "signup": bool(app.public_host),
                               "user": session and session["user"],
                               "role": session and session["role"]})
        if url.path == "/api/info":
            self._need("view")
            return self._json({
                "hosts": {ip: {**h, "decoy": ip in app.rules.current["decoys"]} for ip, h in HOSTS.items()},
                "rules": RULES, "lab": LAB_LIMITS, "limits": LIMITS, "speeds": SPEEDS,
                "scenarios": [{"id": k, "title": s.title, "watch": s.watch, "speed": s.speed}
                              for k, s in SCENARIOS.items()]})
        if url.path == "/api/state":
            user = self._need("view")["user"]
            run, flow, alert = (self._cursor(query, k) for k in ("run", "flow", "alert"))
            return self._json(app.replays.of(user).snapshot(run, flow, alert))
        if url.path == "/api/battle":
            self._need("battle")
            return self._json(app.battle.screen(*(self._cursor(query, k) for k in ("run", "flow", "alert"))))
        if url.path == "/api/battle/code":
            self._need("battle")
            return self._json(self._battle_link())
        if url.path == "/api/battle/me":
            return self._json(app.battle.phone(self._player()))
        if url.path == "/api/battle/options":
            self._player()
            return self._json(battle.options())
        if url.path == "/api/rules":
            self._need("view")
            return self._json({"current": app.rules.current, "defaults": app.rules.defaults})
        if url.path == "/api/evaluate":
            self._need("view")
            return self._json({m: evaluation.evaluate_all(app.rules.current, m) for m in (IPS, IDS)})
        if url.path == "/api/tune":
            self._need("view")
            rule = query.get("rule", [""])[0]
            if rule not in RULES:
                raise ValidationError("unknown rule")
            return self._json(evaluation.tune(rule, app.rules.current))
        if url.path == "/api/audit":
            self._need("audit")
            return self._json({"entries": app.audit.recent()})
        if url.path == "/api/alerts.csv":
            session = self._need("view")
            replay = app.replays.of(session["user"])
            app.audit.write("EXPORT", "ALLOWED", session["user"], alerts=len(replay.alerts))
            return self._send(self._alerts_csv(replay), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="alerts.csv"'})
        raise HttpError(404, "Not found.")

    def _battle_link(self) -> dict:
        """The address behind the QR code. The join code follows a #, which
        browsers never send, so it cannot end up in a server or proxy log."""
        app = self.app
        site = f"https://{app.public_host}" if app.public_host else \
            f"http://127.0.0.1:{self.server.server_address[1]}"
        link = f"{site}/join#{app.battle.code}"
        return {"link": link, "qr": qr.encode(link), "public": bool(app.public_host)}

    @staticmethod
    def _cursor(query, name):
        value = query.get(name, ["0"])[0]
        if not (value.isascii() and value.isdigit() and len(value) < 10):
            raise ValidationError("bad cursor")
        return int(value)

    @staticmethod
    def _alerts_csv(replay) -> bytes:
        out = io.StringIO()
        columns = ["time", "title", "severity", "src", "dst", "port", "count", "threshold",
                   "window", "reason", "action"]
        writer = csv.DictWriter(out, columns, extrasaction="ignore")
        writer.writeheader()
        with replay.lock:
            writer.writerows(replay.alerts)
        return out.getvalue().encode()

    # ---- POST -----------------------------------------------------------------------
    def _post(self, url):
        app = self.app
        body = self._body()
        # A custom header cannot be sent by another website without permission,
        # so together with the SameSite cookie this stops forged requests.
        if self.headers.get("X-NIDPS") != "1":
            raise HttpError(403, "Request refused.")
        if url.path == "/api/import":
            session = self._need("import")
            return self._import(body, session["user"])
        try:
            data = json.loads(body or b"{}")
        except (ValueError, RecursionError):
            raise ValidationError("the request is not valid JSON") from None
        if not isinstance(data, dict):
            raise ValidationError("the request is not valid JSON")

        if url.path == "/api/setup":
            if app.public_host:
                raise HttpError(403, "On a public address, the owner sets the admin account.")
            app.auth.setup([(self._text(data, "admin_name"), self._text(data, "admin_password"), "admin"),
                            (self._text(data, "analyst_name"), self._text(data, "analyst_password"), "analyst")])
            app.audit.write("SETUP", "SUCCESS", accounts=len(app.auth.accounts))
            return self._json({"ok": True})
        if url.path == "/api/signup":
            if not app.public_host:
                raise HttpError(403, "Sign-up is only open on a public address.")
            name = self._text(data, "name")
            token = app.auth.register(name, self._text(data, "password"))
            app.audit.write("SIGNUP", "SUCCESS", name.strip().lower(), role="analyst")
            return self._json({"ok": True}, cookie=f"={token}")
        if url.path == "/api/login":
            return self._login(self._text(data, "name"), self._text(data, "password"))
        if url.path == "/api/logout":
            session = self._need("view")
            app.auth.logout(self._token())
            app.audit.write("LOGOUT", "SUCCESS", session["user"])
            return self._json({"ok": True}, cookie="; Max-Age=0")
        if url.path == "/api/replay":
            user = self._need("replay")["user"]
            replay = app.replays.of(user)
            action = data.get("action")
            if action == "start":
                name = self._text(data, "scenario")
                if name not in SCENARIOS:
                    raise ValidationError("unknown scenario")
                replay.play(generate(name), SCENARIOS[name].title, data.get("mode"),
                                data.get("speed"), user)
            elif action == "attack":
                attack = validate_attack(data.get("attack"))
                flows = generate_attack(attack)
                replay.play(flows, f"Attack Lab: {RULES[attack['kind']]['title'].lower()}",
                                data.get("mode"), self._speed_for(flows, 25), user, attack)
            else:
                replay.control(action, data.get("speed"), user)
            return self._json({"ok": True})
        if url.path == "/api/battle":
            return self._battle(data, self._need("battle")["user"])
        if url.path == "/api/battle/join":
            old = self._token(PLAYER_COOKIE)
            if old in app.battle.players:                 # the page was reloaded
                return self._json({"ok": True})
            token = app.battle.join(self._text(data, "code"), self._text(data, "nickname"))
            return self._json({"ok": True}, cookie=f"={token}", name=PLAYER_COOKIE)
        if url.path == "/api/battle/attack":
            app.battle.strike(self._player(), data.get("attack"))
            return self._json({"ok": True})
        if url.path == "/api/firewall":
            user = self._need("firewall")["user"]
            replay = app.replays.of(user)
            src = clean_ip(self._text(data, "src"))
            if data.get("action") == "block":
                replay.block(src, user)
            elif data.get("action") == "unblock":
                replay.unblock(src, user)
            else:
                raise ValidationError("unknown action")
            return self._json({"ok": True})
        if url.path == "/api/rules":
            user = self._need("rules")["user"]
            before = app.rules.current
            after = app.rules.update(app.rules.defaults if data.get("reset") is True
                                     else data.get("settings"))
            changes = {k: after[k] for k in after if after[k] != before[k]}
            app.audit.write("RULES_CHANGED", "SUCCESS", user, changes=changes)
            return self._json({"current": after})
        if url.path == "/api/audit/verify":
            user = self._need("audit")["user"]
            result = app.audit.verify()
            app.audit.write("LOG_CHECK", "INTACT" if result["ok"] else "TAMPERED", user)
            return self._json(result)
        if url.path == "/api/audit/tamper-demo":
            self._need("audit")
            return self._json(app.audit.tamper_demo())
        raise HttpError(404, "Not found.")

    def _battle(self, data, user):
        game, action = self.app.battle, data.get("action")
        if action == "open":
            game.open(user)
        elif action == "begin":
            game.begin(data.get("minutes"), user)
        elif action == "end":
            game.end_now(user)
        elif action == "close":
            game.close(user)
        elif action == "remove":
            game.remove(self._text(data, "name"), user)
        else:
            raise ValidationError("unknown action")
        self._json({"ok": True})

    def _login(self, name, password):
        app = self.app
        # Only names of real accounts are logged. People sometimes type their
        # password into the username box, and that must not end up in the log.
        shown = name.strip().lower()
        shown = shown if shown in app.auth.accounts else "unknown"
        try:
            token = app.auth.login(name, password)
        except Locked as err:
            app.audit.write("LOGIN", "LOCKED", shown)
            raise HttpError(429, str(err), retry_after=err.seconds) from None
        except WrongLogin as err:
            app.audit.write("LOGIN", "FAILED", shown)
            raise HttpError(401, str(err), remaining=err.remaining) from None
        app.audit.write("LOGIN", "SUCCESS", shown)
        self._json({"ok": True}, cookie=f"={token}")

    def _import(self, body, user):
        try:
            flows, rejected = parse_csv(body.decode("utf-8"))
        except UnicodeDecodeError:
            self.app.audit.write("IMPORT", "REJECTED", user, reason="not UTF-8 text")
            raise ValidationError("the file is not UTF-8 text") from None
        except ValidationError as err:
            self.app.audit.write("IMPORT", "REJECTED", user, reason=str(err))
            raise
        self.app.audit.write("IMPORT", "SUCCESS", user, accepted=len(flows), rejected=len(rejected))
        self.app.replays.of(user).play(flows, "Imported file", IPS, self._speed_for(flows, 45), user)
        self._json({"accepted": len(flows), "rejected": len(rejected), "examples": rejected[:5]})

    @staticmethod
    def _speed_for(flows, seconds) -> int:
        """The slowest speed that finishes within about `seconds`."""
        length = flows[-1].ts - flows[0].ts
        return next((s for s in SPEEDS if length / s <= seconds), SPEEDS[-1])

    # ---- plumbing --------------------------------------------------------------------
    def _body(self) -> bytes:
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit()):
            self.close_connection = True
            raise HttpError(411, "Length required.")
        limit = MAX_BYTES if urlsplit(self.path).path == "/api/import" else 20_000
        if int(length) > limit:
            self.close_connection = True
            raise HttpError(413, "The request is too large.")
        return self.rfile.read(int(length))

    @staticmethod
    def _text(data, key) -> str:
        value = data.get(key)
        if not isinstance(value, str) or len(value) > 200:
            raise ValidationError(f"{key.replace('_', ' ')} is missing or too long")
        return value

    def _json(self, data, status=200, cookie=None, name=COOKIE):
        extra = {}
        if cookie:
            value = cookie if cookie.startswith("=") else "=" + cookie
            extra["Set-Cookie"] = f"{name}{value}; HttpOnly; SameSite=Strict; Path=/"
            if self.app.public_host:
                extra["Set-Cookie"] += "; Secure"
        self._send(json.dumps(data).encode(), "application/json", extra, status)

    def _send(self, body: bytes, kind: str, extra=None, status=200):
        self.send_response(status)
        for key, value in {**HEADERS, "Content-Type": kind, "Content-Length": len(body),
                           **(extra or {})}.items():
            self.send_header(key, str(value))
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, address reuse would let a second copy share the port.
    allow_reuse_address = os.name != "nt"


def make_server(data: Path, port: int = 8765, public_host: str | None = None) -> Server:
    app = App(data, public_host)
    server = Server(("0.0.0.0" if public_host else "127.0.0.1", port), type("BoundHandler", (Handler,), {"app": app}))
    server.app = app
    return server


def serve_in_background(server: Server) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread
