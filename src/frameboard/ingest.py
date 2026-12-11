"""Intake for a browser-facing embedding board."""

from __future__ import annotations

from . import Tally

STAMP_LO = 1600000000
STAMP_HI = 1900000000
EXPOSURE_MAX = 120
BROWSERS = ("chrome", "edge", "firefox", "safari")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, reasons)``."""
    tally = Tally() if tally is None else tally
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split(";")
        if len(parts) != 6:
            refuse("bad_fields")
            continue
        stamp_text, browser, page, origin, ancestors_text, xfo = parts
        if not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        exposure = 2
        if ancestors_text != "-":
            exposure += 5
        if xfo != "-":
            exposure += 3
        tally.charge(2)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "browser": browser,
            "page": page,
            "exposure": exposure,
            "decision": "review" if exposure else "deny",
        })
    return records, reasons
