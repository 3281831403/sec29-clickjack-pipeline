"""Public checks for sec29-clickjack-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here counts work units; it pins the contract the counted targets rest
on: what a batch reports about itself, what an answer row looks like, how the
floor narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json

from frameboard import pipeline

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


def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["rejected"] == len(bad_lines())
    spec = spec_at(SUBJECTS[0], FLOORS[0], 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert hit[SUBJECT_KEY] == spec[SUBJECT_KEY].lower()
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    records = make_records(13, 152)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 152
    assert report["records"] == 152
    spec = spec_at(SUBJECTS[1], FLOORS[1], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(records, spec)]
    assert got
    assert got == want
    assert all(hit[VALUE_KEY] >= FLOORS[1] for hit in pipeline.search(state, spec)["hits"])


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
