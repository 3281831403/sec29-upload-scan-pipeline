"""Public checks for the upload quarantine queue.

The export is generated deterministically, so a failure is reproducible.  These
checks pin what a batch reports about itself, what a row looks like, how the
floor trims a row list, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from usq import FINDINGS, pipeline

CORPUS = 280
BAD = 14
QUERIES = 32
CAPACITY = 8

LARGE_CORPUS = 2800
LARGE_BAD = 140
LARGE_QUERIES = 320

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SUBJECTS = (
    "bkt-media",
    "bkt-docs",
    "bkt-arch",
    "bkt-avatars",
    "bkt-tmp",
    "bkt-logs",
    "bkt-scan",
    "bkt-misc",
)
ITEMS = (
    "image/png",
    "image/jpeg",
    "image/webp",
    "text/csv",
    "text/plain",
    "application/pdf",
    "application/zip",
    "audio/mpeg",
    "video/mp4",
    "font/woff2",
)
FLOORS = (0, 1, 2, 3, 4, 6)
TAKES = (1, 2, 3, 4, 6)
CAPACITIES = (0, 1, 2, 8)

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "buckets",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "top_buckets",
    "version",
}

_SUBJECT_RE = re.compile("^bkt-[a-z]{3,8}$")
_ITEM_RE = re.compile("^[a-z]{2,11}/[a-z0-9.+-]{2,20}$")


def make_lines(seed, n):
    """Deterministic scanner export: buckets first, then a seeded spread."""
    rng = random.Random(seed)
    out = []
    for position in range(n):
        if position < len(SUBJECTS):
            subject = SUBJECTS[position]
        else:
            subject = rng.choice(SUBJECTS)
        item = rng.choice(ITEMS)
        verdict = "flagged" if rng.random() < 0.55 else "clear"
        out.append(":".join([
            subject,
            item,
            str(rng.randint(1, 4096)),
            verdict,
        ]))
    return out


def bad_lines():
    """Fourteen broken objects, spread over the five refusal codes."""
    return [
        "a:b:c",
        "bkt-media:image/png:120:clear:extra",
        "BKT-MEDIA:image/png:120:clear",
        "bkt_media:image/png:120:clear",
        "media:image/png:120:clear",
        "bkt-media:image:120:clear",
        "bkt-media:Image/PNG:120:clear",
        "bkt-media:/png:120:clear",
        "bkt-media:image/png:0:clear",
        "bkt-media:image/png:4097:clear",
        "bkt-media:image/png:x:clear",
        "bkt-media:image/png:120:CLEAR",
        "bkt-media:image/png:120:dirty",
        "bkt-media:image/png:120:",
    ]


def malformed_24():
    """Twenty four broken lines spread over the five refusal codes."""
    return [
        "a:b:c",
        "bkt-media:image/png:120",
        "bkt-media:image/png:120:clear:extra",
        "",
        "  ",
        "BKT-MEDIA:image/png:120:clear",
        "bkt_media:image/png:120:clear",
        "media:image/png:120:clear",
        "bkt-:image/png:120:clear",
        "bkt-verylongbucket:image/png:120:clear",
        "bkt-media:image:120:clear",
        "bkt-media:Image/PNG:120:clear",
        "bkt-media:/png:120:clear",
        "bkt-media:png:120:clear",
        "bkt-media:image/png!:120:clear",
        "bkt-media:image/png:0:clear",
        "bkt-media:image/png:4097:clear",
        "bkt-media:image/png:x:clear",
        "bkt-media:image/png:-5:clear",
        "bkt-media:image/png: 120:clear",
        "bkt-media:image/png:120:CLEAR",
        "bkt-media:image/png:120:dirty",
        "bkt-media:image/png:120:",
        "bkt-media:image/png:120:clear.",
    ]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split(":")
        if len(parts) != 4:
            continue
        subject, item, metric_text, verdict = parts
        if not _SUBJECT_RE.match(subject):
            continue
        if not _ITEM_RE.match(item):
            continue
        if not metric_text.isdigit() or not 1 <= int(metric_text) <= 4096:
            continue
        if verdict not in FINDINGS:
            continue
        records.append(
            {
                "id": len(records),
                "bucket": subject,
                "kind": item,
                "size_kb": int(metric_text),
                "verdict": verdict,
            }
        )
    return records


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
    groups = {}
    for record in records:
        if record["bucket"] != spec["bucket"]:
            continue
        slot = groups.setdefault(record["kind"], {"count": 0, "peak": 0})
        if record["verdict"] != "flagged":
            continue
        slot["count"] += 1
        if record["size_kb"] > slot["peak"]:
            slot["peak"] = record["size_kb"]
    rows = [
        {"kind": item, "flags": slot["count"], "largest": slot["peak"]}
        for item, slot in groups.items()
        if slot["count"] >= spec["min_flags"]
    ]
    rows.sort(key=lambda row: (-row["flags"], -row["largest"], row["kind"]))
    return rows[: spec["take"]]


def spec_at(subject, floor, take):
    return {"bucket": subject, "min_flags": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(spec_at(rng.choice(SUBJECTS), rng.choice(FLOORS),
                           take if take is not None else rng.choice(TAKES)))
    return out


def f1(got, want):
    got_items = {row["kind"] for row in got}
    want_items = {row["kind"] for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"bucket": SUBJECTS[0], "min_flags": 1},
    {"bucket": SUBJECTS[0], "min_flags": 1, "take": 3, "kind": 1},
    {"bucket": "", "min_flags": 1, "take": 3},
    {"kind": SUBJECTS[0], "min_flags": 1, "take": 3},
    {"bucket": SUBJECTS[0].upper(), "min_flags": 1, "take": 3},
    {"bucket": SUBJECTS[0], "min_flags": -1, "take": 3},
    {"bucket": SUBJECTS[0], "min_flags": 8 + 1, "take": 3},
    {"bucket": SUBJECTS[0], "min_flags": 1, "take": 0},
    {"bucket": SUBJECTS[0], "min_flags": 1, "take": 12 + 1},
    {"bucket": SUBJECTS[0], "min_flags": True, "take": 3},
]



def test_batch_counts_taken_and_refused_lines():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, 240)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SUBJECTS[0], 1, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == {"kind", "flags", "largest"}
        assert isinstance(row["flags"], int) and not isinstance(row["flags"], bool)
        assert isinstance(row["largest"], int)
        assert row["flags"] >= 1
        assert row["largest"] >= 1
    assert [(row["kind"], row["flags"], row["largest"]) for row in rows] == [
        (row["kind"], row["flags"], row["largest"]) for row in reference_rows(reference, spec)
    ]
    order = [(-row["flags"], -row["largest"], row["kind"]) for row in rows]
    assert order == sorted(order)


def test_floor_narrows_the_row_list():
    lines = make_lines(13, 200)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(SUBJECTS[1], floor, 12)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["flags"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_table():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_buckets"], list)
    assert len(report["top_buckets"]) <= 3
    assert json.loads(pipeline.text(state)) == report
