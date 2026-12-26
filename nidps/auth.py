"""Accounts, password hashing, lockout, sessions and roles."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from pathlib import Path

ITERATIONS = 600_000
MIN_PASSWORD, MAX_PASSWORD = 10, 128
MAX_FAILURES, LOCK_SECONDS = 5, 60
SESSION_IDLE = 30 * 60
MAX_ACCOUNTS, MAX_SIGNUPS_PER_MINUTE = 300, 20
RESERVED = ("admin", "system", "unknown")      # would be misleading in the log
USERNAME = re.compile(r"[a-z][a-z0-9_.-]{2,23}")

# Least privilege: the analyst investigates, only the admin changes defences.
PERMISSIONS = {
    "analyst": {"view", "replay", "import"},
    "admin": {"view", "replay", "import", "firewall", "rules", "audit", "battle"},
}


class AuthError(ValueError):
    pass


class WrongLogin(AuthError):
    """A refused sign-in. `remaining` is counted for every name, real or not,
    so it does not reveal which usernames exist."""

    def __init__(self, remaining: int):
        tries = "1 try" if remaining == 1 else f"{remaining} tries"
        super().__init__(f"Incorrect username or password. Please try again. "
                         f"{tries} left before a {LOCK_SECONDS}-second lock.")
        self.remaining = remaining


class Locked(AuthError):
    def __init__(self, seconds: int):
        super().__init__(f"Too many incorrect attempts. Try again in {seconds} seconds.")
        self.seconds = seconds


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()


class Auth:
    def __init__(self, folder: Path, clock=time.monotonic):
        self.path = folder / "accounts.json"
        self.clock = clock
        self.accounts = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}
        self.sessions: dict[str, dict] = {}
        self.failures: dict[str, list] = {}          # name -> [count, locked until]
        self.signups: list[float] = []
        self._lock = threading.Lock()
        self._hashing = threading.Lock()     # one at a time, so guesses cannot use up the CPU
        self._dummy_salt = secrets.token_bytes(16)

    @property
    def setup_needed(self) -> bool:
        return not self.accounts

    def setup(self, people: list[tuple[str, str, str]]):
        """First run only: create the accounts. There are no default passwords."""
        with self._lock:
            if self.accounts:
                raise AuthError("Setup has already been done.")
            accounts = {}
            if len({password for _, password, _ in people}) < len(people):
                raise AuthError("The two accounts need different passwords.")
            for name, password, role in people:
                name = self._check(name, password)
                if name in accounts:
                    raise AuthError("The two usernames must be different.")
                accounts[name] = self._new_account(password, role)
            self._save(accounts)

    def register(self, name: str, password: str) -> str:
        """Visitor sign-up on a public address. The role is fixed here and is
        never taken from the request. Returns a session token."""
        name = self._check(name, password)
        with self._lock:
            now = self.clock()
            self.signups = [t for t in self.signups if now - t < 60]
            if name in RESERVED or name in self.accounts:
                raise AuthError("This username is taken. Please choose another one.")
            if len(self.signups) >= MAX_SIGNUPS_PER_MINUTE or len(self.accounts) >= MAX_ACCOUNTS:
                raise AuthError("Too many people are signing up. Please try again later.")
            self.signups.append(now)
        with self._hashing:
            account = self._new_account(password, "analyst")
        with self._lock:
            if name in self.accounts:            # taken while the hash was computed
                raise AuthError("This username is taken. Please choose another one.")
            self._save({**self.accounts, name: account})
            return self._open_session(name)

    @staticmethod
    def _check(name: str, password: str) -> str:
        name = name.strip().lower()
        if not USERNAME.fullmatch(name):
            raise AuthError("Usernames need 3 to 24 letters, digits, dots or dashes, and start with a letter.")
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            raise AuthError(f"Passwords need {MIN_PASSWORD} to {MAX_PASSWORD} characters.")
        if name in password.lower():
            raise AuthError("A password must not contain the username.")
        return name

    @staticmethod
    def _new_account(password: str, role: str) -> dict:
        salt = secrets.token_bytes(16)
        return {"role": role, "salt": salt.hex(), "hash": hash_password(password, salt)}

    def _save(self, accounts: dict):
        self.path.write_text(json.dumps(accounts, indent=2), "utf-8")
        self.accounts = accounts

    def _open_session(self, name: str) -> str:
        now = self.clock()
        self.sessions = {t: s for t, s in self.sessions.items() if now - s["seen"] <= SESSION_IDLE}
        token = secrets.token_urlsafe(32)
        self.sessions[token] = {"user": name, "role": self.accounts[name]["role"], "seen": now}
        return token

    def reset(self):
        """Forget all accounts. Never reachable from the browser."""
        with self._lock:
            self.path.unlink(missing_ok=True)
            self.accounts, self.sessions = {}, {}

    def login(self, name: str, password: str) -> str:
        """Return a session token, or raise. The error never says whether the
        username exists."""
        name = name.strip().lower()[:40]
        with self._lock:
            now = self.clock()
            count, until = self.failures.get(name, (0, 0))
            if until > now:
                raise Locked(math.ceil(until - now))
            # Count the attempt first, so parallel guesses cannot slip past.
            count += 1
            locked = count >= MAX_FAILURES
            if len(self.failures) > 1000:
                self.failures = {k: v for k, v in self.failures.items() if v[1] > now}
            self.failures[name] = [0 if locked else count, now + LOCK_SECONDS if locked else 0]
        account = self.accounts.get(name)
        salt = bytes.fromhex(account["salt"]) if account else self._dummy_salt
        with self._hashing:
            digest = hash_password(password[:MAX_PASSWORD + 1], salt)
        if not account or not hmac.compare_digest(digest, account["hash"]):
            if locked:
                raise Locked(LOCK_SECONDS)
            raise WrongLogin(MAX_FAILURES - count)
        with self._lock:
            self.failures.pop(name, None)
            return self._open_session(name)

    def session(self, token: str | None) -> dict | None:
        with self._lock:
            session = self.sessions.get(token or "")
            if not session:
                return None
            if self.clock() - session["seen"] > SESSION_IDLE:
                del self.sessions[token]
                return None
            session["seen"] = self.clock()
            return session

    def logout(self, token: str | None):
        with self._lock:
            self.sessions.pop(token or "", None)


def allowed(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, set())
