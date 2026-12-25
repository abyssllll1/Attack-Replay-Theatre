"""Accounts, password hashing, lockout, sessions and roles."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from pathlib import Path

ITERATIONS = 600_000
MIN_PASSWORD, MAX_PASSWORD = 10, 128
MAX_FAILURES, LOCK_SECONDS = 5, 60
SESSION_IDLE = 30 * 60
USERNAME = re.compile(r"[a-z][a-z0-9_.-]{2,23}")

# Least privilege: the analyst investigates, only the admin changes defences.
PERMISSIONS = {
    "analyst": {"view", "replay", "import"},
    "admin": {"view", "replay", "import", "firewall", "rules", "audit"},
}


class AuthError(ValueError):
    pass


class Locked(AuthError):
    pass


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()


class Auth:
    def __init__(self, folder: Path, clock=time.monotonic):
        self.path = folder / "accounts.json"
        self.clock = clock
        self.accounts = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}
        self.sessions: dict[str, dict] = {}
        self.failures: dict[str, list] = {}          # name -> [count, locked until]
        self._lock = threading.Lock()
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
            for name, password, role in people:
                name = name.strip().lower()
                if not USERNAME.fullmatch(name):
                    raise AuthError("Usernames need 3 to 24 letters, digits, dots or dashes.")
                if name in accounts:
                    raise AuthError("The two usernames must be different.")
                if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
                    raise AuthError(f"Passwords need {MIN_PASSWORD} to {MAX_PASSWORD} characters.")
                if name in password.lower():
                    raise AuthError("A password must not contain the username.")
                salt = secrets.token_bytes(16)
                accounts[name] = {"role": role, "salt": salt.hex(),
                                  "hash": hash_password(password, salt)}
            if people[0][1] == people[1][1]:
                raise AuthError("The two accounts need different passwords.")
            self.path.write_text(json.dumps(accounts, indent=2), "utf-8")
            self.accounts = accounts

    def reset(self):
        """Forget all accounts. Only reachable from the command line."""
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
                raise Locked(f"Too many failed attempts. Try again in {int(until - now) + 1} seconds.")
            # Count the attempt first, so parallel guesses cannot slip past.
            count += 1
            locked = count >= MAX_FAILURES
            if len(self.failures) > 1000:
                self.failures = {k: v for k, v in self.failures.items() if v[1] > now}
            self.failures[name] = [0 if locked else count, now + LOCK_SECONDS if locked else 0]
        account = self.accounts.get(name)
        salt = bytes.fromhex(account["salt"]) if account else self._dummy_salt
        digest = hash_password(password[:MAX_PASSWORD + 1], salt)
        if not account or not hmac.compare_digest(digest, account["hash"]):
            if locked:
                raise Locked(f"Too many failed attempts. Try again in {LOCK_SECONDS} seconds.")
            raise AuthError("Wrong username or password.")
        with self._lock:
            self.failures.pop(name, None)
            now = self.clock()
            self.sessions = {t: s for t, s in self.sessions.items() if now - s["seen"] <= SESSION_IDLE}
            token = secrets.token_urlsafe(32)
            self.sessions[token] = {"user": name, "role": account["role"], "seen": now}
            return token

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
