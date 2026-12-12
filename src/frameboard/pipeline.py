"""End to end wiring for one review."""

from __future__ import annotations

from . import Tally
from .cache import Memo
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8

__all__ = ["Tally", "DEFAULT_CAPACITY", "build", "search", "summarize", "text"]


def build(lines, capacity=DEFAULT_CAPACITY, tally=None):
    """Build the state for a batch of raw lines.

    ``tally`` collects intake and indexing work units for the caller's build
    budget.  Query work is counted on a separate tally held by the state so
    the intake and question budgets stay apart.  ``capacity`` sizes the answer
    cache (``0`` disables retention).
    """
    tally = Tally() if tally is None else tally
    records, reasons = ingest_mod.read(lines, tally)
    index_obj = index_mod.build(records, tally)
    rejected = sum(reasons.values())
    return {
        "capacity": max(0, int(capacity)),
        "records": records,
        "index": index_obj,
        "cache": Memo(capacity),
        "tally": Tally(),
        "stats": {
            "seen": len(lines),
            "accepted": len(records),
            "rejected": rejected,
            "reject_reasons": reasons,
            "records": len(records),
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "hits": [...]}``.

    A malformed question is refused before any stage runs: it does not touch
    the table, cache or query tally and it moves neither the request nor the
    hit counter.
    """
    ok, reason = query_mod.valid(spec)
    if not ok:
        return {"ok": False, "reason": reason, "hits": []}

    cache = state.get("cache")
    if cache is None:
        cache = Memo(DEFAULT_CAPACITY)
    tally = state.get("tally")
    rows = query_mod.run(state["index"], cache, spec, tally)

    stats = state.get("stats")
    if stats is not None:
        stats["requests"] = int(stats.get("requests", 0)) + 1
        stats["hits"] = int(stats.get("hits", 0)) + len(rows)
    return {"ok": True, "reason": "", "hits": rows}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
