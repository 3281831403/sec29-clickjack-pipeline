"""End to end wiring for one review."""

from __future__ import annotations

from . import Tally
from .cache import Memo
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, tally=None):
    """Build the state for a batch of raw lines."""
    tally = Tally() if tally is None else tally
    records, reasons = ingest_mod.read(lines, tally)
    index_obj = index_mod.build(records, tally)
    return {
        "capacity": int(capacity),
        "records": records,
        "index": index_obj,
        "cache": Memo(DEFAULT_CAPACITY),
        "tally": Tally(),
        "stats": {
            "seen": len(lines),
            "accepted": len(lines),
            "rejected": 0,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "hits": [...]}``."""
    rows = query_mod.run(state["index"], state["cache"], spec, state["tally"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(rows)
    return {"ok": True, "reason": "", "hits": rows}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
