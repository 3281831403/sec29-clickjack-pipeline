"""Bounded store for assembled answers.

A question is named by the full ``(page, min_exposure, limit)`` triple; an
answer is reused only for the identical question.  The store keeps the most
recent answers and retires the least recently used one when the resident cap
is full.  A capacity of ``0`` disables retention entirely, so every question
is recomputed and the store never holds a cell.

Stored answers are copied on the way in and on the way out: a caller that
clears the returned list, plants a fake row or rewrites a returned hit can
never disturb a later question.
"""

from __future__ import annotations

from collections import OrderedDict


class Memo:
    """A small key/value store with a resident cap."""

    __slots__ = ("capacity", "_items", "hits", "misses")

    def __init__(self, capacity=8):
        self.capacity = max(0, int(capacity))
        self._items = OrderedDict()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def _copy(rows):
        return [dict(row) for row in rows]

    def fetch(self, key):
        if key in self._items:
            self.hits += 1
            self._items.move_to_end(key)
            return self._copy(self._items[key])
        self.misses += 1
        return None

    def hold(self, key, rows):
        if self.capacity <= 0:
            return
        if key in self._items:
            self._items.move_to_end(key)
        self._items[key] = self._copy(rows)
        while len(self._items) > self.capacity:
            self._items.popitem(last=False)

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}

    def keys(self):
        return list(self._items)
