"""Batch summary.

Eleven fixed keys in the finished form: what was taken, what was refused and
why, how many records and buckets the batch covers, the two request counters,
the two store counters, the busiest buckets and a version.  The text form is
the same document with sorted keys, so a batch renders the same bytes twice.
"""

from __future__ import annotations

import json


def _busiest(index):
    counts = {}
    for record in index["records"]:
        if record["verdict"] != "flagged":
            continue
        key = record["bucket"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def build(state):
    """Collect the counters for a batch."""
    stats = state["stats"]
    store = state["memo"].stats()
    index = state["index"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(sorted(stats.get("reject_reasons", {}).items())),
        "records": int(stats.get("accepted", 0)),
        "buckets": len(index["keys"]),
        "requests": int(stats.get("requests", 0)),
        "served": int(stats.get("served", 0)),
        "memo_hits": int(store["hits"]),
        "memo_misses": int(store["misses"]),
        "top_buckets": list(_busiest(index)),
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, indent=1, sort_keys=True)
