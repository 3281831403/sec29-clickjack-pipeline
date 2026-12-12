"""Grouped postings over accepted embedding observations.

Every accepted record is filed under its page label; each group keeps the
record ids in ascending order.  The table can be written as a compact,
deterministic columnar document (``FB2``) and rebuilt from those bytes; the
encoding carries no timestamps or volatile fields, so the same batch always
produces exactly the same bytes and re-serializing a restored table is
byte-identical.
"""

from __future__ import annotations

import json
import sys

from . import Tally

_MAGIC = "FB2"

#: Record columns carried by the wire document, in a fixed order.  These are
#: exactly the six fields an answer row exposes.
_FIELDS = ("id", "stamp", "browser", "page", "exposure", "decision")


def build(records, tally=None):
    """File every accepted item under its page label."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        groups.setdefault(sys.intern(record["page"]), []).append(record["id"])
    for ids in groups.values():
        ids.sort()
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index):
    """Write the table out as deterministic bytes."""
    records = index["records"]
    payload = {"m": _MAGIC, "n": len(records)}
    for field in _FIELDS:
        payload[field] = [record[field] for record in records]
    # Flat group map: name, count, id, id, ... repeated for every page in
    # sorted order.  Group contents are the sorted id lists from the index.
    flat = []
    for name in sorted(index["groups"]):
        ids = index["groups"][name]
        flat.append(name)
        flat.append(len(ids))
        flat.extend(ids)
    payload["g"] = flat
    return json.dumps(
        payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")


def _column_rows(payload):
    count = payload["n"]
    rows = []
    for position in range(count):
        rows.append({field: payload[field][position] for field in _FIELDS})
    return rows


def _column_groups(payload):
    flat = payload.get("g", [])
    groups = {}
    at = 0
    while at < len(flat):
        name = flat[at]
        width = int(flat[at + 1])
        groups[name] = [int(rid) for rid in flat[at + 2:at + 2 + width]]
        at += 2 + width
    return groups


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("table payload must be bytes")
    payload = json.loads(bytes(data).decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    count = payload.get("n")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValueError("ragged table payload")
    for field in _FIELDS:
        column = payload.get(field)
        if not isinstance(column, list) or len(column) != count:
            raise ValueError("ragged table payload")
    records = _column_rows(payload)
    groups = _column_groups(payload)
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
