"""Shared data types and the validation applied to every traffic record."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone

# How a connection attempt ended.
OK = "OK"                    # connection completed normally
REJECTED = "REJECTED"        # port closed, connection refused
HALF_OPEN = "HALF_OPEN"      # SYN sent, handshake never completed
AUTH_FAIL = "AUTH_FAIL"      # connected, but the login was refused
OUTCOMES = (OK, REJECTED, HALF_OPEN, AUTH_FAIL)
FAILED = (REJECTED, HALF_OPEN, AUTH_FAIL)

PROTOCOLS = ("TCP", "UDP")
NORMAL = "normal"
LABELS = (NORMAL, "port_scan", "repeated_attempts", "host_sweep",
          "slow_scan", "syn_flood", "decoy_contact")


class ValidationError(ValueError):
    """Raised when a traffic record is not acceptable."""


@dataclass(frozen=True)
class Flow:
    """Metadata of one connection attempt. It never contains payload."""
    ts: float
    src: str
    dst: str
    dport: int
    proto: str = "TCP"
    outcome: str = OK
    bytes: int = 0
    # Ground truth, used ONLY by evaluation.py. The detector never reads it.
    label: str | None = None


def clean_ip(value: str) -> str:
    """Accept only IPv4 lab addresses (private or documentation ranges)."""
    try:
        ip = ipaddress.IPv4Address(value.strip())
    except (ValueError, AttributeError):
        raise ValidationError("invalid IPv4 address") from None
    if not ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        raise ValidationError(
            "address is outside the lab ranges (private or documentation only)")
    return str(ip)


def clean_int(value, low: int, high: int, name: str) -> int:
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValidationError(f"{name} is not a whole number") from None
    if not low <= number <= high:
        raise ValidationError(f"{name} must be between {low} and {high}")
    return number


def clean_choice(value: str, allowed, name: str) -> str:
    if value not in allowed:
        raise ValidationError(f"{name} must be one of {', '.join(allowed)}")
    return value


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
