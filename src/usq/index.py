"""Type table over admitted objects.

A question starts at one bucket, so the table keeps that bucket's media types
and, under each type, the object ids in arrival order.  The packed form keeps
one flat list of id, bucket slot, type, size and finding slot, plus the type
lists per bucket, and its bytes are a function of the batch alone.
"""

from __future__ import annotations

import json

from . import Tally, FINDINGS

_MAGIC = "UP1"


def build(records, tally=None):
    """Group admitted objects by bucket, then by media type."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        subject = record["bucket"]
        slots = groups.setdefault(subject, {})
        tally.charge(1)
        ids = slots.setdefault(record["kind"], [])
        if not ids:
            ids.append(record["id"])
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    subjects = index["keys"]
    slot = {name: position for position, name in enumerate(subjects)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                slot[record["bucket"]],
                record["kind"],
                record["size_kb"],
                FINDINGS.index(record["verdict"]),
            ]
        )
    payload = {
        "m": _MAGIC,
        "s": subjects,
        "r": rows,
        "g": {
            name: {item: list(ids) for item, ids in sorted(index["groups"][name].items())}
            for name in subjects
        },
    }
    return json.dumps(payload, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    subjects = list(payload["s"])
    records = []
    for rid, subject_slot, item, metric, verdict_slot in payload["r"]:
        records.append(
            {
                "id": int(rid),
                "bucket": subjects[subject_slot],
                "kind": item,
                "size_kb": int(metric),
                "verdict": FINDINGS[verdict_slot],
            }
        )
    groups = {}
    for name, slots in payload["g"].items():
        groups[name] = {item: [int(rid) for rid in ids] for item, ids in slots.items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
