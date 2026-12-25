"""Tamper-evident security log.

Each line stores an HMAC over its own content plus the HMAC of the line
before it. Changing, removing or reordering a line breaks the chain. The
position of the newest line is kept in a second, signed file, which reveals
lines cut from the end.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
SECRET_WORDS = ("password", "secret", "token", "key", "cookie")


def _canonical(entry: dict) -> bytes:
    body = {k: v for k, v in entry.items() if k != "mac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _redact(details: dict) -> dict:
    """Last line of defence: secrets never reach the log, even by mistake."""
    return {k: "[removed]" if any(w in k.lower() for w in SECRET_WORDS)
            else (v[:300] if isinstance(v, str) else v) for k, v in details.items()}


class AuditLog:
    def __init__(self, folder: Path):
        self.path = folder / "audit.jsonl"
        self.head_path = folder / "audit.head"
        key_path = folder / "audit.key"
        if not key_path.exists():
            key_path.write_text(secrets.token_hex(32), "ascii")
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
        self._key = bytes.fromhex(key_path.read_text("ascii").strip())
        self._lock = threading.Lock()
        self._seq, self._last = 0, GENESIS
        for line in self._lines():
            try:
                entry = json.loads(line)
                self._seq, self._last = int(entry["seq"]), str(entry["mac"])
            except (ValueError, KeyError, TypeError):
                continue                    # verify() will report the damage

    def _mac(self, data: bytes) -> str:
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()

    def _lines(self) -> list[str]:
        if not self.path.exists():
            return []
        return self.path.read_text("utf-8", "replace").splitlines()

    def write(self, event: str, outcome: str, user: str = "system", **details) -> dict:
        with self._lock:
            entry = {"seq": self._seq + 1,
                     "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                     "event": event, "outcome": outcome, "user": user[:40],
                     "details": _redact(details), "prev": self._last}
            entry["mac"] = self._mac(_canonical(entry))
            with self.path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(entry) + "\n")
            self._seq, self._last = entry["seq"], entry["mac"]
            head = f"{self._seq}:{self._last}"
            self.head_path.write_text(f"{head}:{self._mac(head.encode())}", "ascii")
            return entry

    def recent(self, limit: int = 200) -> list[dict]:
        with self._lock:
            lines = self._lines()[-limit:]
        out = []
        for line in reversed(lines):
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"event": "UNREADABLE LINE", "outcome": "DAMAGED"})
        return out

    def verify(self) -> dict:
        with self._lock:
            head = self.head_path.read_text("ascii", "replace") if self.head_path.exists() else ""
            return self._verify(self._lines(), head)

    def _verify(self, lines: list[str], head: str) -> dict:
        previous, macs = GENESIS, []
        for number, line in enumerate(lines, 1):
            try:
                entry = json.loads(line)
                good_mac = hmac.compare_digest(str(entry["mac"]), self._mac(_canonical(entry)))
                linked = entry["prev"] == previous and entry["seq"] == number
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._bad(number, len(lines), "the line is unreadable")
            if not good_mac:
                return self._bad(number, len(lines), "the content was changed after it was written")
            if not linked:
                return self._bad(number, len(lines), "a line before it was removed or moved")
            previous = entry["mac"]
            macs.append(previous)
        parts = head.strip().split(":")
        if not lines and not head:
            return {"ok": True, "checked": 0, "message": "The log is empty."}
        if len(parts) != 3 or not hmac.compare_digest(parts[2], self._mac(f"{parts[0]}:{parts[1]}".encode())):
            return self._bad(len(lines), len(lines), "the end marker is missing or forged")
        # A log one line ahead of its marker is an interrupted write, not tampering.
        position = int(parts[0])
        if position > len(macs) or (position and macs[position - 1] != parts[1]):
            return self._bad(len(lines) + 1, len(lines), "lines were cut from the end")
        return {"ok": True, "checked": len(lines),
                "message": f"All {len(lines)} lines are intact."}

    @staticmethod
    def _bad(line, checked, why):
        return {"ok": False, "checked": checked, "line": line,
                "message": f"Tampering found at line {line}: {why}."}

    def tamper_demo(self) -> dict:
        """Alter one line in an in-memory COPY and verify that copy."""
        with self._lock:
            lines = self._lines()
            head = self.head_path.read_text("ascii", "replace") if self.head_path.exists() else ""
        target = next((i for i in range(len(lines) - 1, -1, -1) if '"event": "BLOCK"' in lines[i]),
                      len(lines) // 2)
        entry = json.loads(lines[target])
        before = entry["outcome"]
        entry["outcome"] = "ALLOWED" if before != "ALLOWED" else "BLOCKED"
        lines[target] = json.dumps(entry)
        return {"line": target + 1, "event": entry["event"], "before": before,
                "after": entry["outcome"], "result": self._verify(lines, head)}
