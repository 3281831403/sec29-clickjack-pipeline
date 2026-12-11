"""Grouped postings over accepted embedding observations."""

from __future__ import annotations

import json
import time

from . import Tally

_MAGIC = "FB1"
_ROW = ('id', 'stamp', 'browser', 'page', 'exposure', 'decision',)


def build(records, tally=None):
    """File every accepted item under its page label."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        groups.setdefault(record["page"], []).append(record["id"])
    for ids in groups.values():
        ids.sort()
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index):
    """Write the table out as bytes."""
    payload = {
        "m": _MAGIC,
        "built_at": round(time.time(), 6),
        "records": [dict(record) for record in index["records"]],
        "groups": {name: list(ids) for name, ids in index["groups"].items()},
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    records = [dict(record) for record in payload["records"]]
    groups = {name: [int(rid) for rid in ids] for name, ids in payload["groups"].items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
