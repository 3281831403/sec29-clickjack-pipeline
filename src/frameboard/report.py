"""Run summary (the board footer).

Exactly the ten fixed columns the contract pins and nothing else: what was
taken, what was refused and why (the six reason codes), how many records and
page buckets the batch holds, how many questions were accepted and how many
rows they returned, the cache hit/miss counters and the schema version.

Rendering is canonical and time-free -- no write timestamp, no fractional
milliseconds -- so building the same batch twice renders byte-identical
footer text.
"""

from __future__ import annotations

import json

VERSION = "1"

COLUMNS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "pages",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "version",
)


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    index_obj = state["index"]
    cache_stats = state["cache"].stats()
    report = {
        "accepted": int(stats["accepted"]),
        "rejected": int(stats["rejected"]),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats["records"]),
        "pages": len(index_obj["keys"]),
        "requests": int(stats["requests"]),
        "hits": int(stats["hits"]),
        "cache_hits": int(cache_stats["hits"]),
        "cache_misses": int(cache_stats["misses"]),
        "version": VERSION,
    }
    return {column: report[column] for column in COLUMNS}


def render(report):
    """Render a summary as deterministic JSON text."""
    return json.dumps(report, indent=1, sort_keys=True)
