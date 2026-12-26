import hashlib
import http.client
import json
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

from base import Case, ROOT
from nidps import auth as auth_module
from nidps.audit import AuditLog
from nidps.auth import Auth, AuthError, Locked
from nidps.importer import parse_csv, to_csv
from nidps.models import ValidationError
from nidps.qr import encode
from nidps.replay import Busy, Replays
from nidps.rules import RuleStore
from nidps.server import make_server, serve_in_background
from nidps.traffic import generate

ADMIN_PW, ANALYST_PW = "Test-Only-Pass-1", "Test-Only-Pass-2"
HEAD = "timestamp,src_ip,dst_ip,dst_port,protocol,outcome,bytes\n"
GOOD = "2026-01-15T09:00:00Z,203.0.113.5,10.10.0.20,22,TCP,OK,100\n"


class Import(Case):
    def refused(self, text):
        try:
            _, rejected = parse_csv(HEAD + GOOD + text)
            return rejected[0]["reason"] if rejected else "accepted"
        except ValidationError as err:
            return str(err)

    def test_round_trip(self):
        """Export a scenario to CSV and import it again"""
        self.case("I1", "Normal use", "all records return unchanged")
        flows = generate("port_scan")
        back, rejected = parse_csv(to_csv(flows))
        self.same((back == flows, rejected), (True, []), f"{len(back)} records, 0 refused")

    def test_bad_rows(self):
        """Rows with a bad address, port, outcome, time, or too few columns"""
        self.case("I2", "Failure", "5 rows refused, the good row accepted")
        rows = ["2026-01-15T09:00:00Z,999.1.1.1,10.10.0.20,22,TCP,OK,1",
                "2026-01-15T09:00:00Z,203.0.113.5,10.10.0.20,70000,TCP,OK,1",
                "2026-01-15T09:00:00Z,203.0.113.5,10.10.0.20,22,TCP,<script>,1",
                "nan,203.0.113.5,10.10.0.20,22,TCP,OK,1", "2026-01-15T09:00:00Z,203.0.113.5"]
        flows, rejected = parse_csv(HEAD + GOOD + "\n".join(rows))
        self.same((len(flows), len(rejected)), (1, 5), f"{len(rejected)} refused, {len(flows)} accepted")

    def test_public_address(self):
        """Traffic from a real public address"""
        self.case("I3", "Failure", "refused, lab addresses only")
        reason = self.refused("2026-01-15T09:00:00Z,8.8.8.8,10.10.0.20,22,TCP,OK,1\n")
        self.same("outside the lab" in reason, True, reason)

    def test_unusable(self):
        """Empty file, wrong columns, oversized file"""
        self.case("I4", "Failure", "all three refused")
        got = []
        for text in ("", "a,b\n1,2\n", "x" * 2_000_001):
            try:
                parse_csv(text)
                got.append("accepted")
            except ValidationError as err:
                got.append(str(err).split(":")[0])
        self.same("accepted" in got, False, "; ".join(got))


class Log(Case):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.log = AuditLog(self.folder)
        for i in range(5):
            self.log.write("TEST", "SUCCESS", number=i)

    def change(self, edit):
        lines = self.log.path.read_text("utf-8").splitlines()
        self.log.path.write_text("\n".join(edit(lines)) + "\n", "utf-8")
        return self.log.verify()

    def test_intact(self):
        """Check an untouched log, also after a restart"""
        self.case("L1", "Normal use", "intact")
        again = AuditLog(self.folder)
        again.write("TEST", "SUCCESS")
        self.same(again.verify()["ok"], True, again.verify()["message"])

    def test_edit(self):
        """Change one word in line 3"""
        self.case("L2", "Attack", "tampering found at line 3")
        r = self.change(lambda x: x[:2] + [x[2].replace("SUCCESS", "FAILED")] + x[3:])
        self.same((r["ok"], r["line"]), (False, 3), r["message"])

    def test_delete(self):
        """Delete line 3"""
        self.case("L3", "Attack", "tampering found at line 3")
        r = self.change(lambda x: x[:2] + x[3:])
        self.same((r["ok"], r["line"]), (False, 3), r["message"])

    def test_cut(self):
        """Cut the last two lines"""
        self.case("L4", "Attack", "tampering found at the end")
        r = self.change(lambda x: x[:3])
        self.same(r["ok"], False, r["message"])

    def test_redaction(self):
        """A programming mistake passes a password to the log"""
        self.case("L5", "Failure", "the password is not stored")
        self.log.write("TEST", "SUCCESS", password=ADMIN_PW)
        self.same(ADMIN_PW in self.log.path.read_text("utf-8"), False, "stored as [removed]")


class Accounts(Case):
    @classmethod
    def setUpClass(cls):
        cls.full_iterations = auth_module.ITERATIONS
        auth_module.ITERATIONS = 1000            # keeps the tests quick
        cls.addClassCleanup(setattr, auth_module, "ITERATIONS", cls.full_iterations)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 0.0
        self.auth = Auth(Path(self.tmp.name), clock=lambda: self.now)
        self.people = [("admin", ADMIN_PW, "admin"), ("analyst", ANALYST_PW, "analyst")]
        self.auth.setup(self.people)

    def wrong(self, times):
        last = None
        for _ in range(times):
            try:
                self.auth.login("admin", "wrong-password")
            except AuthError as err:
                last = err
        return last

    def test_hashing(self):
        """Look for passwords in the accounts file"""
        self.case("S1", "Attack", "only salted hashes are found")
        text = self.auth.path.read_text("utf-8")
        data = json.loads(text)
        self.same((ADMIN_PW in text, len({a["salt"] for a in data.values()})), (False, 2),
                  "no password found, 2 different salts")

    def test_lockout(self):
        """4 wrong passwords, a 5th, the right one while locked, and after 60 s"""
        self.case("S2", "Boundary", "refused, locked, still locked, signed in")
        steps = ["locked" if isinstance(self.wrong(4), Locked) else "refused",
                 "locked" if isinstance(self.wrong(1), Locked) else "refused"]
        try:
            self.auth.login("admin", ADMIN_PW)
            steps.append("signed in")
        except Locked:
            steps.append("still locked")
        self.now = 60.0
        steps.append("signed in" if self.auth.login("admin", ADMIN_PW) else "")
        self.same(steps, ["refused", "locked", "still locked", "signed in"], ", ".join(steps))

    def test_feedback(self):
        """Message after a wrong password, for a real and an invented username"""
        self.case("S5", "Failure", "asks to try again, shows tries left, same text for both")
        texts = []
        for name in ("admin", "nobody"):
            try:
                self.auth.login(name, "wrong-password")
            except AuthError as err:
                texts.append(str(err))
        self.same((texts[0] == texts[1], "4 tries left" in texts[0]), (True, True), texts[0])

    def test_expiry(self):
        """Session left idle for 30 minutes, then one second longer"""
        self.case("S3", "Boundary", "valid, then ended")
        token = self.auth.login("admin", ADMIN_PW)
        self.now = 1800.0
        first = bool(self.auth.session(token))
        self.now += 1801
        self.same((first, bool(self.auth.session(token))), (True, False), "valid, then ended")

    def test_signup_limit(self):
        """21 sign-ups within one minute, then one more a minute later"""
        self.case("S6", "Boundary", "the 21st is refused, the later one works")
        results = []
        for i in range(22):
            if i == 21:
                self.now += 60
            try:
                self.auth.register(f"guest{i:02}", "Visitor-Pass-9")
                results.append("ok")
            except AuthError:
                results.append("refused")
        self.same(results, ["ok"] * 20 + ["refused", "ok"], "20 accepted, 21st refused, later one accepted")

    def test_places(self):
        """All 25 replay places are in use, and later one is left idle"""
        self.case("S7", "Boundary", "26th user waits, then gets the idle place")
        replays = Replays(AuditLog(Path(self.tmp.name)), lambda: {}, clock=lambda: self.now)
        with unittest.mock.patch("nidps.replay.Pipeline"):
            for i in range(25):
                replays.of(f"u{i}")
            try:
                replays.of("late")
                got = ["let in"]
            except Busy:
                got = ["busy"]
            self.now = 61.0
            replays.of("late")
        got.append("let in" if "late" in replays.items and "u0" not in replays.items else "wrong")
        self.same(got, ["busy", "let in"], ", then ".join(got))

    def test_second_setup(self):
        """Run the first-time setup a second time"""
        self.case("S4", "Attack", "refused")
        with self.assertRaises(AuthError) as caught:
            self.auth.setup(self.people)
        self.same(str(caught.exception), "Setup has already been done.")


class Http(Case):
    @classmethod
    def request(cls, method, path, body=None, cookie="", **headers):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        send = {"X-NIDPS": "1", "Cookie": cookie, **{k.replace("_", "-"): v for k, v in headers.items()}}
        c.request(method, path, json.dumps(body) if isinstance(body, dict) else body, send)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data, r.getheader("Set-Cookie")

    @classmethod
    def sign_in(cls, name, password):
        return cls.request("POST", "/api/login", {"name": name, "password": password})[2].split(";")[0]


class Web(Http):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.server = make_server(Path(cls.tmp.name), 0)
        cls.addClassCleanup(cls.server.server_close)
        serve_in_background(cls.server)
        cls.addClassCleanup(cls.server.shutdown)
        cls.port = cls.server.server_address[1]
        cls.request("POST", "/api/setup", {"admin_name": "admin", "admin_password": ADMIN_PW,
                                           "analyst_name": "analyst", "analyst_password": ANALYST_PW})
        cls.admin = cls.sign_in("admin", ADMIN_PW)
        cls.analyst = cls.sign_in("analyst", ANALYST_PW)

    def test_no_login(self):
        """Read the traffic, rules and log without signing in"""
        self.case("W1", "Attack", "all refused (401)")
        got = [self.request("GET", p)[0] for p in ("/api/state", "/api/rules", "/api/audit")]
        self.same(got, [401, 401, 401])

    def test_analyst(self):
        """Analyst tries to change rules, unblock, and read the log"""
        self.case("W2", "Attack", "all refused (403) and logged")
        got = [self.request("POST", "/api/rules", {"reset": True}, self.analyst)[0],
               self.request("POST", "/api/firewall", {"action": "unblock", "src": "203.0.113.5"}, self.analyst)[0],
               self.request("GET", "/api/audit", None, self.analyst)[0]]
        denied = [e for e in self.server.app.audit.recent() if e["outcome"] == "DENIED"]
        self.same((got, len(denied) >= 3), ([403] * 3, True), f"{got}, {len(denied)} denials in the log")

    def test_forged(self):
        """Request forged by another website, and a foreign host name"""
        self.case("W3", "Attack", "both refused (403)")
        got = [self.request("POST", "/api/rules", {"reset": True}, self.admin, X_NIDPS="")[0],
               self.request("GET", "/api/state", None, self.admin, Host="evil.example")[0]]
        self.same(got, [403, 403])

    def test_traversal(self):
        """Ask the web server for the accounts file"""
        self.case("W4", "Attack", "not found (404)")
        got = [self.request("GET", p)[0] for p in ("/../data/private/accounts.json", "/data/private/audit.key")]
        self.same(got, [404, 404])

    def test_bad_rules(self):
        """Admin enters limits of 0, 501 and text"""
        self.case("W5", "Boundary", "all refused (400), rules unchanged")
        before = json.dumps(self.server.app.rules.current)
        got = []
        for value in (0, 501, "abc"):
            new = json.loads(before)
            new["port_scan"]["threshold"] = value
            got.append(self.request("POST", "/api/rules", {"settings": new}, self.admin)[0])
        self.same((got, json.dumps(self.server.app.rules.current) == before), ([400] * 3, True), got)

    def test_garbage(self):
        """Broken JSON, a list, and an oversized request"""
        self.case("W6", "Failure", "refused (400, 400, 413), server keeps running")
        got = [self.request("POST", "/api/login", b)[0] for b in ("{", "[]", "x" * 30_000)]
        alive = self.request("GET", "/api/session")[0]
        self.same((got, alive), ([400, 400, 413], 200), f"{got}, still answering")

    def test_full_replay(self):
        """Play a port scan through the web interface and read the alert"""
        self.case("W7", "Attack", "alert and block in the dashboard and in an intact log")
        self.request("POST", "/api/replay", {"action": "start", "scenario": "port_scan",
                                             "mode": "ips", "speed": 1}, self.analyst)
        self.server.app.replays.of("analyst").advance(1000)
        state = json.loads(self.request("GET", "/api/state", None, self.analyst)[1])
        events = {e["event"] for e in self.server.app.audit.recent(50)}
        self.same((state["alerts"][0]["rule"], state["status"], {"ALERT", "BLOCK"} <= events,
                   self.server.app.audit.verify()["ok"]), ("port_scan", "finished", True, True),
                  f"alert at {state['alerts'][0]['time']}, {state['totals']['blocked']} blocked, log intact")

    def test_lab(self):
        """Launch an Attack Lab attack through the web interface"""
        self.case("W9", "Attack", "caught, and the result appears only at the end")
        attack = {"kind": "repeated_attempts", "target": "10.10.0.20", "count": 30, "gap": 1}
        self.request("POST", "/api/replay", {"action": "attack", "mode": "ips", "attack": attack}, self.analyst)
        def state():
            return json.loads(self.request("GET", "/api/state", None, self.analyst)[1])["results"]
        early = state()
        self.server.app.replays.of("analyst").advance(1000)
        one = state()["attackers"][0]
        self.same((early, one["rule"], one["passed"]), (None, "repeated_attempts", 6),
                  f"no early result, then caught after {one['caught_after']} s")

    def test_no_secrets(self):
        """Search the finished log for passwords and session codes"""
        self.case("W8", "Failure", "none found")
        self.request("POST", "/api/login", {"name": ADMIN_PW, "password": "oops"})   # typed in the wrong box
        text = self.server.app.audit.path.read_text("utf-8")
        codes = [ADMIN_PW, ADMIN_PW.lower(), ANALYST_PW, self.admin.split("=")[1]]
        self.same([c for c in codes if c in text], [], "none found")


class ClassBattle(Http):
    """Phones join over the web interface; the clock is moved by hand."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.server = make_server(Path(cls.tmp.name), 0)
        cls.addClassCleanup(cls.server.server_close)
        serve_in_background(cls.server)
        cls.addClassCleanup(cls.server.shutdown)
        cls.port = cls.server.server_address[1]
        cls.request("POST", "/api/setup", {"admin_name": "admin", "admin_password": ADMIN_PW,
                                           "analyst_name": "analyst", "analyst_password": ANALYST_PW})
        cls.admin = cls.sign_in("admin", ADMIN_PW)
        cls.analyst = cls.sign_in("analyst", ANALYST_PW)
        cls.game = cls.server.app.battle
        cls.game._run = lambda run_id: None

    def host(self, action, cookie=None, **more):
        return self.request("POST", "/api/battle", {"action": action, **more}, cookie or self.admin)[0]

    def setUp(self):
        self.host("close")
        self.host("open")

    def join(self, name, code=None):
        status, _, cookie = self.request("POST", "/api/battle/join", {"code": code or self.game.code, "nickname": name})
        return status, cookie and cookie.split(";")[0]

    def strike(self, cookie, kind="port_scan", count=25, gap=.3):
        return self.request("POST", "/api/battle/attack", {"attack": {
            "kind": kind, "target": "10.10.0.20", "count": count, "gap": gap}}, cookie)[0]

    def me(self, cookie):
        return json.loads(self.request("GET", "/api/battle/me", None, cookie)[1])

    def test_scores(self):
        """Class battle: one player scans fast, another waits 58 s between ports"""
        self.case("K1", "Normal use", "fast one caught with 20 points, patient one escapes with 100 and wins")
        fast, slow = self.join("Fast")[1], self.join("Patient")[1]
        self.host("begin", minutes=5)
        self.strike(fast), self.strike(slow, gap=58)
        self.game.advance(1490)
        got = [(m["launch"]["state"], m["points"], m["rank"]) for m in (self.me(fast), self.me(slow))]
        self.same(got, [("caught", 20, 2), ("escaped", 100, 1)],
                  ", ".join(f"{s} with {p} points, place {r}" for s, p, r in got))

    def test_strangers(self):
        """Class battle: analyst opens a battle, wrong code, attack without joining"""
        self.case("K2", "Attack", "403, 400, 401")
        got = [self.host("open", self.analyst), self.join("Eve", "AAAAAA")[0], self.strike("")]
        self.same(got, [403, 400, 401])

    def test_player_rights(self):
        """Class battle: a player's code is used to read traffic, rules and log"""
        self.case("K3", "Attack", "all refused (401)")
        player = self.join("Mallory")[1]
        token = player.split("=")[1]
        got = [self.request("GET", p, None, f"{player}; nidps_session={token}")[0]
               for p in ("/api/state", "/api/rules", "/api/audit", "/api/battle")]
        self.same(got, [401] * 4)

    def test_nicknames(self):
        """Class battle: nickname with markup, one letter, 17 letters, and one in use"""
        self.case("K4", "Failure", "all refused (400)")
        self.join("Sara")
        self.same([self.join(n)[0] for n in ("<b>x</b>", "x", "x" * 17, "sARA")], [400] * 4)

    def test_full(self):
        """Class battle: 60 players join, then one more"""
        self.case("K5", "Boundary", "60 accepted, the 61st refused")
        got = [self.join(f"Player {i}")[0] for i in range(61)]
        self.same(got, [200] * 60 + [400], f"{got.count(200)} accepted, {got.count(400)} refused")

    def test_rushing(self):
        """Class battle: attack before the start, twice at once, and a flood of 601"""
        self.case("K6", "Boundary", "400, then 200 and 400, then 400")
        one, two = self.join("One")[1], self.join("Two")[1]
        got = [self.strike(one)]
        self.host("begin", minutes=3)
        got += [self.strike(one), self.strike(one), self.strike(two, "syn_flood", 601, .1)]
        self.same(got, [400, 200, 400, 400])

    def test_removed(self):
        """Class battle: the host removes a player who then attacks"""
        self.case("K7", "Failure", "refused (401), and the removal is in the log")
        gone = self.join("Rude name")[1]
        self.join("Other")
        self.host("begin", minutes=3)
        self.host("remove", name="Rude name")
        logged = any(e["event"] == "BATTLE_REMOVE" for e in self.server.app.audit.recent(20))
        self.same((self.strike(gone), logged), (401, True), "refused (401), removal logged")

    def test_qr(self):
        """QR code for a known address, compared with an independent generator"""
        self.case("K8", "Normal use", "identical")
        rows = encode("https://attack-replay-theatre.onrender.com/join#K7M2QP")
        digest = hashlib.sha256("".join(rows).encode()).hexdigest()
        self.same((len(rows), digest), (33, "f543b4ddeaca8d951d21947e78032d5c9ce2af71ef7226200d2cdcf7ab02bfaf"), "identical, 33 by 33 cells")

    def test_old_rules(self):
        """Rules file saved before the decoy rule existed"""
        self.case("K9", "Failure", "loaded, with the decoy rule added")
        old = {k: v for k, v in self.server.app.rules.defaults.items() if "decoy" not in k}
        old["port_scan"] = {**old["port_scan"], "threshold": 15}
        path = Path(self.tmp.name) / "old.json"
        path.write_text(json.dumps(old), "utf-8")
        store = RuleStore(Path(__file__).resolve().parent.parent / "config" / "rules.json", path)
        self.same((store.load_error, store.current["port_scan"]["threshold"], store.current["decoys"]),
                  (None, 15, ["10.10.0.99"]), "loaded, limit of 15 kept, decoy added")


class Hosted(Http):
    """The same server the way Render runs it, on a public host name."""
    PUBLIC = "demo.onrender.com"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.server = make_server(Path(cls.tmp.name), 0, public_host=cls.PUBLIC)
        cls.addClassCleanup(cls.server.server_close)
        serve_in_background(cls.server)
        cls.addClassCleanup(cls.server.shutdown)
        cls.port = cls.server.server_address[1]

    def sign_up(self, name, **extra):
        return self.request("POST", "/api/signup", {"name": name, "password": "Visitor-Pass-9", **extra}, Host=self.PUBLIC)

    def test_claim(self):
        """Stranger tries the first-time setup, and signs up asking to be admin"""
        self.case("H1", "Attack", "setup refused (403), account is only an analyst")
        status = self.request("POST", "/api/setup", {}, Host=self.PUBLIC)[0]
        cookie = self.sign_up("mallory", role="admin")[2].split(";")[0]
        role = json.loads(self.request("GET", "/api/session", None, cookie, Host=self.PUBLIC)[1])["role"]
        log = self.request("GET", "/api/audit", None, cookie, Host=self.PUBLIC)[0]
        self.same((status, role, log), (403, "analyst", 403), f"{status}, role {role}, security log refused ({log})")

    def test_names(self):
        """Sign up as admin, with a used name, and with a short password"""
        self.case("H4", "Failure", "all refused (400)")
        self.sign_up("sara")
        got = [self.sign_up("Admin")[0], self.sign_up("SARA")[0], self.sign_up("tom", password="short")[0]]
        self.same(got, [400, 400, 400])

    def test_private(self):
        """Two visitors use the simulator at the same time"""
        self.case("H5", "Normal use", "each sees only their own replay")
        one, two = (self.sign_up(n)[2].split(";")[0] for n in ("visitor1", "visitor2"))
        self.request("POST", "/api/replay", {"action": "start", "scenario": "port_scan", "mode": "ips", "speed": 1},
                     one, Host=self.PUBLIC)
        states = [json.loads(self.request("GET", "/api/state", None, c, Host=self.PUBLIC)[1])["status"] for c in (one, two)]
        self.same(states, ["running", "idle"], ", ".join(states))

    def test_hosts(self):
        """Public host name, another host name, and the health check"""
        self.case("H2", "Attack", "200, 403, 200")
        got = [self.request("GET", "/api/session", Host=self.PUBLIC)[0],
               self.request("GET", "/api/session", Host="evil.example")[0],
               self.request("GET", "/healthz", Host="10.0.0.1")[0]]
        self.same(got, [200, 403, 200])

    def test_cookie(self):
        """Session cookie on the public address"""
        self.case("H3", "Normal use", "marked Secure, HttpOnly and SameSite=Strict")
        self.server.app.auth.reset()
        self.server.app.auth.setup([("admin", ADMIN_PW, "admin"), ("analyst", ANALYST_PW, "analyst")])
        self.addCleanup(self.server.app.auth.reset)
        cookie = self.request("POST", "/api/login", {"name": "admin", "password": ADMIN_PW}, Host=self.PUBLIC)[2]
        flags = [f for f in ("Secure", "HttpOnly", "SameSite=Strict") if f in cookie]
        self.same(flags, ["Secure", "HttpOnly", "SameSite=Strict"], ", ".join(flags))


if __name__ == "__main__":
    unittest.main()
