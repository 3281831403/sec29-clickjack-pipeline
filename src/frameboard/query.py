"""Question checking and answer assembly."""

from __future__ import annotations

import re

from . import Tally

SCORE_MAX = 120
TAKE_MAX = 40

_SUBJECT = re.compile('^[a-z0-9-]+(?:\\.[a-z0-9-]+)+$')


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    return True, ""


def _hit(record):
    return {'id': record['id'], 'stamp': record['stamp'], 'browser': record['browser'], 'page': record['page'], 'exposure': record['exposure'], 'decision': record['decision']}


def run(index, memo, spec, tally=None):
    """Assemble the answer list for an already checked question."""
    tally = Tally() if tally is None else tally
    label = spec.get("page", "")
    take = spec.get("limit", 0)
    key = (label, take)
    ready = memo.fetch(key)
    if ready is not None:
        return ready
    rows = []
    by_id = index["by_id"]
    tally.charge(1)
    for rid in index["groups"].get(label, ()):
        tally.charge(1)
        rows.append(_hit(by_id[rid]))
    rows.sort(key=lambda row: row["id"])
    rows = rows[:take]
    memo.hold(key, rows)
    return rows
