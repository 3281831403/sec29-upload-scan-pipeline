"""Upload quarantine queue.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "bucket": str, "kind": str, "size_kb": int,
              "verdict": str}
    Row    = {"kind": str, "flags": int, "largest": int}
    Spec   = {"bucket": str, "min_flags": int, "take": int}

One line is one uploaded object the scanner finished with: which bucket received
it, which media type it claims, how large it is in kilobytes, and whether the
object went out clear or stayed flagged.  A row is one media type in one bucket:
how many objects were flagged and the largest of them.

Every stage charges abstract work units for what it touches.  A caller may hand
in a :class:`Tally`; without one the stage keeps a throw-away counter.
"""

from __future__ import annotations

__all__ = ["Tally", "FINDINGS", "__version__"]

__version__ = "1"

FINDINGS = (("clear", "flagged"))


class Tally:
    """Counts abstract work units charged by the stages that touch a line."""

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
