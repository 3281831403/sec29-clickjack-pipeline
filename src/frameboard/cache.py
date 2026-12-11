"""Bounded store for assembled answers."""

from __future__ import annotations

from collections import OrderedDict


class Memo:
    """A small key/value store with a resident cap."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._items = OrderedDict()
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        if key in self._items:
            self.hits += 1
            self._items.move_to_end(key)
            return self._items[key]
        self.misses += 1
        return None

    def hold(self, key, rows):
        if key in self._items:
            self._items.move_to_end(key)
        if len(self._items) > self.capacity:
            self._items.popitem(last=False)
        self._items[key] = rows

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}

    def keys(self):
        return list(self._items)
