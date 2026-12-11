"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated here, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The last line
repeats the readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from usq import FINDINGS, Tally, cache, index, pipeline, query  # noqa: E402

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



def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", 1412))
    report = pipeline.summary(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("summary keys", len(report), "==", len(EXPECTED_FIELDS)))
    data = index.serialize(state["index"])
    out.append(("payload bytes", len(data), "<=", 10226))
    out.append(("same payload", 1 if index.serialize(state["index"]) == data else 0, "==", 1))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["rows"], reference_rows(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", 0.95))
    out.append(("question units", asked["tally"].units, "<=", 1475))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    tight_scores = []
    for spec in make_specs(32, QUERIES, take=1):
        tight_scores.append(f1(pipeline.ask(tight, spec)["rows"], reference_rows(reference, spec)))
    out.append(("take1 units", tight["tally"].units, "<=", 1291))
    out.append(("take1 overlap", round(sum(tight_scores) / len(tight_scores), 4), ">=", 0.95))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(SUBJECTS[i % 3], FLOORS[i % len(FLOORS)], 5) for i in range(max(1, CAPACITY - 1))]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", 0.05))
    wrong = sum(
        1 for spec, rows in zip(warm_specs, second)
        if rows != reference_rows(reference, spec)
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["rows"], reference_rows(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4), ">=", 0.95))
    out.append(("tenfold units", large["tally"].units, "<=", 111722))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", 1299148))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", BAD))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))

    restored = index.deserialize(data)
    mismatch = 0
    for spec in make_specs(33, 6):
        if query.run(restored, cache.Memo(4), spec) != reference_rows(reference, spec):
            mismatch += 1
    out.append(("roundtrip mismatch", mismatch, "==", 0))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - a shipped build may raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
