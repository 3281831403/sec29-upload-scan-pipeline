"""Type table over admitted objects.

A question starts at one bucket, so the table keeps that bucket's media types
and, under each type, the object ids in arrival order.  The packed form keeps
one flat list of records, a shared bucket table and media-type table, plus the
type lists per bucket, and its bytes are a function of the batch alone.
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
        ids = slots.setdefault(record["kind"], [])
        ids.append(record["id"])
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as compact, deterministic bytes."""
    tally = Tally() if tally is None else tally
    subjects = index["keys"]
    subject_slot = {name: position for position, name in enumerate(subjects)}
    kinds = sorted({record["kind"] for record in index["records"]})
    kind_slot = {name: position for position, name in enumerate(kinds)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                subject_slot[record["bucket"]],
                kind_slot[record["kind"]],
                record["size_kb"],
                FINDINGS.index(record["verdict"]),
            ]
        )
    packed_groups = {}
    for name in subjects:
        slots = {}
        for item, ids in sorted(index["groups"][name].items(),
                                key=lambda pair: kind_slot[pair[0]]):
            slots[str(kind_slot[item])] = list(ids)
        packed_groups[name] = slots
    payload = {
        "m": _MAGIC,
        "s": subjects,
        "k": kinds,
        "r": rows,
        "g": packed_groups,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    subjects = list(payload["s"])
    kinds = list(payload["k"])
    records = []
    for rid, subject_slot, kind_slot, metric, verdict_slot in payload["r"]:
        records.append(
            {
                "id": int(rid),
                "bucket": subjects[int(subject_slot)],
                "kind": kinds[int(kind_slot)],
                "size_kb": int(metric),
                "verdict": FINDINGS[int(verdict_slot)],
            }
        )
    groups = {}
    for name, slots in payload["g"].items():
        groups[name] = {
            kinds[int(kind_slot)]: [int(rid) for rid in ids]
            for kind_slot, ids in slots.items()
        }
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
