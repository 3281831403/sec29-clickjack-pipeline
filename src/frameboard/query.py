"""Question checking and answer assembly.

A question names exactly the three fields ``page``, ``min_exposure`` and
``limit``: a dotted lower-case host label, an integer floor in ``0..120``
(booleans are not integers here) and a take size in ``1..40``.  Anything else
is refused before it touches the table, the cache or the tally, so a rejected
question is a pure non-event.

An accepted question filters the page bucket by the exposure floor, ranks the
survivors by ``(-exposure, stamp, id)`` -- the same order the human-circled
reference uses -- and slices the first ``limit`` rows.  Ranking is a full sort
before the slice, so a ``limit=2`` answer is exactly the head of a
``limit=9`` answer for the same page and floor.

Accounting: every cache miss costs one unit for the question plus one unit per
assembled row; a cache hit answers from the stored copy and costs nothing.
"""

from __future__ import annotations

import re

from . import Tally
from .ingest import EXPOSURE_MAX

SCORE_MAX = EXPOSURE_MAX
TAKE_MAX = 40

_SUBJECT = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
_SPEC_KEYS = frozenset(("page", "min_exposure", "limit"))


def _plain_int(value, lo, hi):
    """True for a real ``int`` (not ``bool``) inside the inclusive range."""
    return (
        not isinstance(value, bool)
        and isinstance(value, int)
        and lo <= value <= hi
    )


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if frozenset(spec.keys()) != _SPEC_KEYS:
        return False, "bad_shape"
    label = spec["page"]
    if not isinstance(label, str) or not _SUBJECT.match(label):
        return False, "bad_page"
    if not _plain_int(spec["min_exposure"], 0, EXPOSURE_MAX):
        return False, "bad_floor"
    if not _plain_int(spec["limit"], 1, TAKE_MAX):
        return False, "bad_limit"
    return True, ""


def _hit(record):
    return {
        "id": record["id"],
        "stamp": record["stamp"],
        "browser": record["browser"],
        "page": record["page"],
        "exposure": record["exposure"],
        "decision": record["decision"],
    }


def run(index, memo, spec, tally=None):
    """Assemble the answer list for an already checked question."""
    tally = Tally() if tally is None else tally
    label = spec["page"]
    floor = spec["min_exposure"]
    take = spec["limit"]
    key = (label, floor, take)

    ready = memo.fetch(key)
    if ready is not None:
        # The memo already hands out independent copies.
        return ready

    by_id = index["by_id"]
    matched = []
    tally.charge(1)
    for rid in index["groups"].get(label, ()):
        record = by_id[rid]
        if record["exposure"] >= floor:
            matched.append(record)
    matched.sort(key=lambda record: (-record["exposure"], record["stamp"], record["id"]))
    rows = [_hit(record) for record in matched[:take]]
    tally.charge(len(rows))
    memo.hold(key, rows)
    # The memo stored its own copies; hand the caller the freshly built rows.
    return rows
