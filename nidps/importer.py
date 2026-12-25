"""Imports traffic metadata from CSV. All input is treated as untrusted."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

from .models import (LABELS, OUTCOMES, PROTOCOLS, Flow, ValidationError,
                     clean_choice, clean_int, clean_ip, iso)

MAX_BYTES = 2_000_000
MAX_ROWS = 20_000
COLUMNS = ["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "outcome", "bytes"]
MAX_TS = 4_102_444_800  # year 2100


def _timestamp(value: str) -> float:
    value = value.strip()
    try:
        ts = float(value)
    except ValueError:
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            ts = when.timestamp()
        except (ValueError, OverflowError, OSError):
            raise ValidationError("invalid timestamp") from None
    if not 0 <= ts <= MAX_TS:                 # also refuses NaN and infinity
        raise ValidationError("timestamp out of range")
    return ts


def parse_csv(text: str) -> tuple[list[Flow], list[dict]]:
    """Return (accepted flows, rejected rows). Raises if the file is unusable."""
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise ValidationError("file is larger than 2 MB")
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    flows, rejected = [], []
    try:
        header = [h.strip().lower() for h in (reader.fieldnames or [])]
        reader.fieldnames = header
        missing = [c for c in COLUMNS if c not in header]
        if missing:
            raise ValidationError("missing columns: " + ", ".join(missing))
        for count, row in enumerate(reader, 1):
            if count > MAX_ROWS:
                raise ValidationError(f"more than {MAX_ROWS} rows")
            try:
                if any(row[c] is None for c in COLUMNS):
                    raise ValidationError("row has too few columns")
                label = (row.get("label") or "").strip().lower() or None
                if label:
                    clean_choice(label, LABELS, "label")
                flows.append(Flow(
                    _timestamp(row["timestamp"]), clean_ip(row["src_ip"]),
                    clean_ip(row["dst_ip"]),
                    clean_int(row["dst_port"], 1, 65535, "dst_port"),
                    clean_choice(row["protocol"].strip().upper(), PROTOCOLS, "protocol"),
                    clean_choice(row["outcome"].strip().upper(), OUTCOMES, "outcome"),
                    clean_int(row["bytes"], 0, 10**12, "bytes"), label))
            except ValidationError as err:
                rejected.append({"line": reader.line_num, "reason": str(err)})
    except csv.Error:
        raise ValidationError("not a readable CSV file") from None
    if not flows:
        raise ValidationError("no valid rows found")
    flows.sort(key=lambda f: f.ts)
    return flows, rejected


def to_csv(flows: list[Flow]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS + ["label"])
    for f in flows:
        writer.writerow([iso(f.ts), f.src, f.dst, f.dport, f.proto, f.outcome,
                         f.bytes, f.label or ""])
    return out.getvalue()
