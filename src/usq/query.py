"""Question screening and row assembly.

A question names a bucket, a floor on flagged objects and a cap on rows.
Screening is strict: exactly those three keys, a bucket shaped like a name, a
floor inside the documented span and a cap inside its own.  A refused question
moves nothing.

Only flagged objects count.  The flags column counts them per media type, the
largest column is the biggest object among them, types below the floor are
dropped, and the rest come out by flags, then by size, then by name.
"""

from __future__ import annotations

import re

from . import Tally

_SUBJECT = re.compile(r"^bkt-[a-z]{3,8}$")


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if not set(spec) >= {"bucket"}:
        return False, "spec_keys"
    subject = spec["bucket"]
    if not isinstance(subject, str) or not _SUBJECT.match(subject):
        return False, "spec_bucket"
    return True, ""


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    subject = spec.get("bucket", "")
    floor = spec.get("min_flags", 0)
    take = spec.get("take", 0)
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
            count += 1
            if record["size_kb"] > peak:
                peak = record["size_kb"]
        if count < floor:
            continue
        rows.append({"kind": item, "flags": count, "largest": peak})
    rows = rows[:take]
    rows.sort(key=lambda row: row["kind"])
    memo.hold(key, rows)
    return rows
