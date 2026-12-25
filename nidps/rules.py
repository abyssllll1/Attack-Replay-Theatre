"""Rule definitions, their limits, and loading/saving of the settings."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from .models import ValidationError, clean_int, clean_ip

RULES = {
    "port_scan": {
        "title": "Port scan", "severity": "high", "unit": "different ports",
        "about": "One source tries many different ports on one machine in a short time.",
        "meaning": "The source is looking for a service it can attack."},
    "repeated_attempts": {
        "title": "Repeated connection attempts", "severity": "high", "unit": "failed attempts",
        "about": "One source keeps failing on the same service.",
        "meaning": "Typical of password guessing against a login service."},
    "host_sweep": {
        "title": "Host sweep", "severity": "medium", "unit": "different machines",
        "about": "One source contacts the same port on many machines.",
        "meaning": "The source is mapping the network, or malware is trying to spread."},
    "slow_scan": {
        "title": "Slow scan", "severity": "medium", "unit": "different ports",
        "about": "A port scan spread over minutes to stay under the fast rule.",
        "meaning": "A patient attacker is trying not to be noticed."},
    "syn_flood": {
        "title": "Connection flood", "severity": "critical", "unit": "half-open connections",
        "about": "One service receives a burst of handshakes that never finish.",
        "meaning": "Someone is trying to exhaust the service so real users cannot connect."},
}
LIMITS = {"threshold": (2, 500), "window": (1, 3600), "block": (10, 86400)}


def validate(raw) -> dict:
    """Return a clean copy of the settings, or raise ValidationError."""
    if not isinstance(raw, dict):
        raise ValidationError("settings must be an object")
    clean = {}
    for name in RULES:
        rule = raw.get(name)
        if not isinstance(rule, dict) or not isinstance(rule.get("enabled"), bool):
            raise ValidationError(f"{name} is missing or incomplete")
        clean[name] = {"enabled": rule["enabled"]}
        for key, (low, high) in LIMITS.items():
            clean[name][key] = clean_int(rule.get(key), low, high, f"{name} {key}")
    for key in ("trusted", "never_block"):
        values = raw.get(key, [])
        if not isinstance(values, list) or len(values) > 50:
            raise ValidationError(f"{key} must be a list of at most 50 addresses")
        clean[key] = sorted({clean_ip(v) for v in values})
    return clean


class RuleStore:
    """Factory settings stay in config/; the admin's changes go to data/."""

    def __init__(self, default_path: Path, saved_path: Path):
        self.defaults = validate(json.loads(default_path.read_text("utf-8")))
        self.saved_path = saved_path
        self.current = copy.deepcopy(self.defaults)
        self.load_error = None
        if saved_path.exists():
            try:
                self.current = validate(json.loads(saved_path.read_text("utf-8")))
            except (ValueError, OSError) as err:   # fail safe: use the defaults
                self.load_error = str(err)

    def update(self, raw) -> dict:
        clean = validate(raw)
        self.saved_path.write_text(json.dumps(clean, indent=2), "utf-8")
        self.current = clean
        return clean
