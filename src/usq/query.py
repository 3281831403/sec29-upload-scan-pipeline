"""Question screening and row assembly.

A question names a bucket, a floor on flagged objects and a cap on rows.
Screening is strict: exactly those three keys, a bucket shaped like a name, a
floor inside the documented span (zero to eight) and a cap inside its own (one
to twelve).  Booleans are not numbers.  A refused question moves nothing.

Only flagged objects count.  The flags column counts them per media type, the
largest column is the biggest object among them, types below the floor are
dropped, and the rest come out by flags, then by size, then by name before the
cap is applied.  A type with no flagged object never appears, even at floor
zero.
"""

from __future__ import annotations

import re

from . import Tally

_SUBJECT = re.compile(r"^bkt-[a-z]{3,8}$")

_SPEC_KEYS = frozenset(("bucket", "min_flags", "take"))
_FLOOR_MAX = 8
_TAKE_MIN, _TAKE_MAX = 1, 12


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != _SPEC_KEYS:
        return False, "spec_keys"
    subject = spec["bucket"]
    if not isinstance(subject, str) or not _SUBJECT.match(subject):
        return False, "spec_bucket"
    floor = spec["min_flags"]
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "spec_floor"
    if floor < 0 or floor > _FLOOR_MAX:
        return False, "spec_floor"
    take = spec["take"]
    if isinstance(take, bool) or not isinstance(take, int):
        return False, "spec_take"
    if take < _TAKE_MIN or take > _TAKE_MAX:
        return False, "spec_take"
    return True, ""


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    subject = spec["bucket"]
    floor = spec["min_flags"]
    take = spec["take"]
    key = (subject, floor, take)
    ready = memo.take(key)
    if ready is not None:
        return ready
    by_id = index["by_id"]
    rows = []
    for item, ids in index["groups"].get(subject, {}).items():
        tally.charge(1)
        count = 0
        peak = 0
        for rid in ids:
            tally.charge(1)
            record = by_id[rid]
            if record["verdict"] != "flagged":
                continue
            count += 1
            if record["size_kb"] > peak:
                peak = record["size_kb"]
        if count < floor or count == 0:
            continue
        rows.append({"kind": item, "flags": count, "largest": peak})
    rows.sort(key=lambda row: (-row["flags"], -row["largest"], row["kind"]))
    rows = rows[:take]
    memo.hold(key, rows)
    return rows
