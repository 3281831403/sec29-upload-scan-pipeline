"""Intake for the scanner export.

One object is four colon separated facts: bucket, media type, size in kilobytes
and finding.  The bucket is a short name, the media type is ``lower/rest``, the
size is one to four thousand and ninety six kilobytes and the finding is
``clear`` or ``flagged``.

An object is taken whole or refused under the first rule it broke; a refused
object never reaches the table.  The five refusal codes are, in order:
``bad_shape``, ``bad_bucket``, ``bad_media``, ``bad_size`` and ``bad_verdict``.
"""

from __future__ import annotations

import re

from . import Tally, FINDINGS

_SUBJECT = re.compile(r"^bkt-[a-z]{3,8}$")
_ITEM = re.compile(r"^[a-z]{2,11}/[a-z0-9.+-]{2,20}$")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        if not isinstance(line, str):
            refuse("bad_shape")
            continue
        parts = line.strip().split(":")
        if len(parts) != 4:
            refuse("bad_shape")
            continue
        subject, item, metric_text, verdict = parts
        if not _SUBJECT.match(subject):
            refuse("bad_bucket")
            continue
        if not _ITEM.match(item):
            refuse("bad_media")
            continue
        if not metric_text.isdigit():
            refuse("bad_size")
            continue
        metric = int(metric_text)
        if metric < 1 or metric > 4096:
            refuse("bad_size")
            continue
        if verdict not in FINDINGS:
            refuse("bad_verdict")
            continue
        tally.charge(3)
        records.append(
            {
                "id": len(records),
                "bucket": subject,
                "kind": item,
                "size_kb": metric,
                "verdict": verdict,
            }
        )
    return records, refused
