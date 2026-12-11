"""Embedding review for a browser-facing application board."""

from __future__ import annotations

__all__ = ["Tally", "__version__"]

__version__ = "1"


class Tally:
    """Counts abstract work units charged by the stages that touch an item."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
