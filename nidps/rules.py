"""Rule definitions, their limits, and loading/saving of the settings."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from .models import ValidationError, clean_int, clean_ip

# "technique" is the closest entry in the public MITRE ATT&CK catalogue.
RULES = {
    "port_scan": {
        "title": "Port scan", "severity": "high", "unit": "different ports",
        "about": "One source tries many different ports on one machine in a short time.",
        "meaning": "The source is looking for a service it can attack.",
        "technique": "T1046 Network Service Discovery",
        "advice": "Close ports that are not needed and check what the scanned machine exposes."},
    "repeated_attempts": {
        "title": "Repeated connection attempts", "severity": "high", "unit": "failed attempts",
        "about": "One source keeps failing on the same service.",
        "meaning": "Typical of password guessing against a login service.",
        "technique": "T1110 Brute Force",
        "advice": "Check whether any login succeeded, and require a second factor for remote login."},
    "host_sweep": {
        "title": "Host sweep", "severity": "medium", "unit": "different machines",
        "about": "One source contacts the same port on many machines.",
        "meaning": "The source is mapping the network, or malware is trying to spread.",
        "technique": "T1018 Remote System Discovery",
        "advice": "If the source is internal, disconnect that machine and scan it for malware."},
    "slow_scan": {
        "title": "Slow scan", "severity": "medium", "unit": "different ports",
        "about": "A port scan spread over minutes to stay under the fast rule.",
        "meaning": "A patient attacker is trying not to be noticed.",
        "technique": "T1046 Network Service Discovery",
        "advice": "Look for the same source in older logs, because patient attackers often return."},
    "syn_flood": {
        "title": "Connection flood", "severity": "critical", "unit": "half-open connections",
        "about": "One service receives a burst of handshakes that never finish.",
        "meaning": "Someone is trying to exhaust the service so real users cannot connect.",
        "technique": "T1499 Endpoint Denial of Service",
        "advice": "Turn on SYN cookies and ask the internet provider to filter the traffic."},
    "decoy_contact": {
        "title": "Decoy touched", "severity": "high", "unit": "contacts with a decoy", "least": 1,
        "about": "Someone contacts a decoy: a fake server that no honest user has a reason to visit.",
        "meaning": "The source is exploring the network. One contact is enough, however slowly it moves.",
        "technique": "T1018 Remote System Discovery",
        "advice": "Treat the source as hostile and check what else it contacted earlier."},
}
LIMITS = {"threshold": (2, 500), "window": (1, 3600), "block": (10, 86400)}
LISTS = ("trusted", "never_block", "decoys")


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
            if key == "threshold":
                low = RULES[name].get("least", low)
            clean[name][key] = clean_int(rule.get(key), low, high, f"{name} {key}")
    for key in LISTS:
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
                saved = json.loads(saved_path.read_text("utf-8"))
                if isinstance(saved, dict):     # rules added since the file was saved
                    saved = {**self.defaults, **saved}
                self.current = validate(saved)
            except (ValueError, OSError) as err:   # fail safe: use the defaults
                self.load_error = str(err)

    def update(self, raw) -> dict:
        clean = validate(raw)
        self.saved_path.write_text(json.dumps(clean, indent=2), "utf-8")
        self.current = clean
        return clean
