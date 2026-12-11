"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
The last line repeats the readings in machine readable form.
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from frameboard import Tally, index, pipeline  # noqa: E402

import random

CORPUS = 340
BAD = 19
QUERIES = 32
CAPACITY = 8
LARGE_CORPUS = 3400
LARGE_BAD = 190
LARGE_QUERIES = 320
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD
CAPACITIES = (0, 1, 4, 7)
SUBJECTS = ('console.acme-net', 'docs.partner-net', 'mail.shop-example', 'pay.checkout-net', 'report.data-lab', 'status.host-net')
FLOORS = (0, 25, 50, 75)
SUBJECT_KEY = 'page'
VALUE_KEY = 'exposure'
FLOOR_KEY = 'min_exposure'
TAKE_KEY = 'limit'
HIT_KEYS = set(('id', 'stamp', 'browser', 'page', 'exposure', 'decision'))
REPORT_KEYS = set(('accepted', 'rejected', 'reject_reasons', 'records', 'pages', 'requests', 'hits', 'cache_hits', 'cache_misses', 'version'))
BUCKET_KEY = 'pages'
CODES = ('bad_fields', 'bad_stamp', 'bad_browser', 'bad_page', 'bad_origin', 'bad_policy')
ACC_MIN = 0.95
QOPS_MAX = 264
QOPS_ONE_MAX = 86
WARM_RATIO_MAX = 0.05
BYTES_MAX = 20220
BUILD_MAX = 1369
LARGE_QOPS_MAX = 2895
MEM_MAX = 1835877
BROWSERS = ("chrome", "edge", "firefox", "safari")
FAMILIES = ("*", "none", "self")
XFO = ("allow-from", "deny", "sameorigin")


def exposure_of(origin, ancestors, xfo):
    exposure = 0
    if ancestors is None:
        exposure += 20
    else:
        if "*" in ancestors:
            exposure += 45
        if any(item.startswith("http://") for item in ancestors):
            exposure += 30
        if any(item not in FAMILIES and not item.startswith(("http://", "https://"))
               for item in ancestors):
            exposure += 10
    if xfo == "-":
        exposure += 30
    elif xfo == "allow-from":
        exposure += 20
    if origin != "-" and origin.startswith("http://"):
        exposure += 10
    if ancestors and all(item.startswith("http://") for item in ancestors):
        exposure += 5
    return min(120, exposure)


def decision_of(ancestors, xfo):
    if ancestors is not None and "*" in ancestors:
        return "allow"
    if ancestors is not None and any(item.startswith("http://") for item in ancestors):
        return "allow"
    if xfo == "allow-from":
        return "allow"
    if (ancestors is not None and "none" in ancestors) or xfo == "deny":
        return "deny"
    if (ancestors is not None and "self" in ancestors) or xfo == "sameorigin":
        return "same-origin"
    return "review"


def make_records(seed, n):
    rng = random.Random(seed)
    stamp = 1652000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 10)
        browser = rng.choice(BROWSERS)
        page = rng.choice(SUBJECTS)
        origin = "-" if rng.random() < 0.7 else rng.choice((
            "https://app.example", "http://legacy.example",
        ))
        roll = rng.random()
        if roll < 0.30:
            ancestors = None
        elif roll < 0.48:
            ancestors = ["none"]
        elif roll < 0.66:
            ancestors = ["self"]
        elif roll < 0.78:
            ancestors = ["*"]
        elif roll < 0.88:
            ancestors = ["http://legacy.example"]
        else:
            ancestors = ["https://trusted.example"]
        roll = rng.random()
        if roll < 0.30:
            xfo = "-"
        elif roll < 0.55:
            xfo = "deny"
        elif roll < 0.80:
            xfo = "sameorigin"
        else:
            xfo = "allow-from"
        out.append({
            "id": len(out),
            "stamp": stamp,
            "browser": browser,
            "page": page,
            "exposure": exposure_of(origin, ancestors, xfo),
            "decision": decision_of(ancestors, xfo),
            "origin": origin,
            "ancestors": ancestors,
            "xfo": xfo,
        })
    return out


def render(record):
    ancestors = "-" if record["ancestors"] is None else ",".join(record["ancestors"])
    return "%d;%s;%s;%s;%s;%s" % (
        record["stamp"], record["browser"], record["page"], record["origin"],
        ancestors, record["xfo"],
    )


def hit_of(record):
    return {key: record[key] for key in HIT_KEYS}


def reference_hits(records, spec):
    hits = [hit_of(row) for row in records
            if row[SUBJECT_KEY] == spec[SUBJECT_KEY].lower()
            and row[VALUE_KEY] >= spec[FLOOR_KEY]]
    hits.sort(key=lambda hit: (-hit[VALUE_KEY], hit["stamp"], hit["id"]))
    return hits[:spec[TAKE_KEY]]


def bad_lines():
    s = "1652000000"
    return [
        "",
        "%s;chrome;pay.checkout-net;-;none" % s,
        "%s;chrome;pay.checkout-net;-;none;deny;extra" % s,
        "16520000;chrome;pay.checkout-net;-;none;deny",
        "1652000x00;chrome;pay.checkout-net;-;none;deny",
        "1500000000;chrome;pay.checkout-net;-;none;deny",
        "%s;opera;pay.checkout-net;-;none;deny" % s,
        "%s;chrome x;pay.checkout-net;-;none;deny" % s,
        "%s;;pay.checkout-net;-;none;deny" % s,
        "%s;chrome;example;-;none;deny" % s,
        "%s;chrome;.example;-;none;deny" % s,
        "%s;chrome;pay.checkout-net;ftp://x.example;none;deny" % s,
        "%s;chrome;pay.checkout-net;https://;none;deny" % s,
        "%s;chrome;pay.checkout-net;-;none,,self;deny" % s,
        "%s;chrome;pay.checkout-net;-;https://;deny" % s,
        "%s;chrome;pay.checkout-net;-;none;allow" % s,
        "%s;chrome;pay.checkout-net;-;none;deny x" % s,
        "%s;chrome;pay.checkout-net;-;none;" % s,
        "%s;chrome;pay.checkout-net;-;a.example,b.example,c.example,d.example;deny" % s,
    ]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"page": "pay.checkout-net", "min_exposure": 0},
    {"page": "pay.checkout-net", "min_exposure": 0, "limit": 5, "extra": 1},
    {"page": "pay checkout net", "min_exposure": 0, "limit": 5},
    {"page": "", "min_exposure": 0, "limit": 5},
    {"page": "pay.checkout-net", "min_exposure": 0, "limit": 0},
    {"page": "pay.checkout-net", "min_exposure": 0, "limit": 41},
    {"page": "pay.checkout-net", "min_exposure": -1, "limit": 5},
    {"page": "pay.checkout-net", "min_exposure": 121, "limit": 5},
    {"page": "pay.checkout-net", "min_exposure": True, "limit": 5},
    {"page": "pay.checkout-net", "min_exposure": 0, "limit": True},
    {"page": 7, "min_exposure": 0, "limit": 5},
]

def spec_at(label, floor, take):
    return {SUBJECT_KEY: label, FLOOR_KEY: floor, TAKE_KEY: take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        width = take if take is not None else rng.choice((2, 3, 4, 5, 6))
        out.append(spec_at(rng.choice(SUBJECTS), rng.choice(FLOORS), width))
    return out


def make_lines(seed, n):
    return [render(record) for record in make_records(seed, n)]


def upper_lines(seed, n):
    return [line.upper() for line in make_lines(seed, n)]


def batch_with_rejects(seed, total, bad):
    records = make_records(seed, total - bad)
    good = [render(record) for record in records]
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


def order_key(hit):
    return (-hit[VALUE_KEY], hit["stamp"], hit["id"])



def rows():
    out = []
    base = batch_with_rejects(21, CORPUS, BAD)
    records = make_records(21, CORPUS - BAD)
    tally = Tally()
    state = pipeline.build(base, capacity=CAPACITY, tally=tally)
    out.append(("intake+build units", tally.units, "<=", BUILD_MAX))
    report = pipeline.summarize(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("payload bytes", len(index.serialize(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.build(base, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.search(asked, spec)["hits"], reference_hits(records, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["tally"].units, "<=", QOPS_MAX))

    tight = pipeline.build(base, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.search(tight, spec)
    out.append(("take1 units", tight["tally"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.build(base, capacity=CAPACITY)
    warm_specs = [spec_at(SUBJECTS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["tally"].units
    first = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(records, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_records = make_records(71, LARGE_CORPUS - LARGE_BAD)
    large = pipeline.build(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.search(large, spec)["hits"], reference_hits(large_records, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["tally"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.search(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", MEM_MAX))
    out.append(("tenfold accepted", pipeline.summarize(memory_state)["accepted"],
                "==", LARGE_ACCEPTED))

    faulty = pipeline.build(bad_lines())
    out.append(("faulty refused", pipeline.summarize(faulty)["rejected"], "==", BAD))

    probe = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            if pipeline.search(probe, spec).get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload",
                1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))
    out.append(("summary keys", len(pipeline.summarize(one)), "==", len(REPORT_KEYS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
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
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
