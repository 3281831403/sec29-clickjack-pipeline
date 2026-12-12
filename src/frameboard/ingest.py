"""Intake for a browser-facing embedding board.

One observation is six semicolon separated facts::

    stamp;browser;page;origin;ancestors;xfo

The line is taken whole or refused under the first rule it breaks.  The six
refusal codes, in field/rule order, are ``bad_fields`` (arity),
``bad_stamp`` (epoch seconds inside the accepted window), ``bad_browser``
(known browser token), ``bad_page`` (dotted lower-case host label),
``bad_origin`` (``-`` or an http(s) origin with a host) and ``bad_policy``
(malformed ancestor list or unknown X-Frame-Options token).

Every accepted record carries exactly the six columns the answer rows expose;
the raw policy fields are folded into the deterministic ``exposure`` score and
``decision`` at intake and never reach the table.

Accounting mirrors the rest of the pipeline: one unit per offered line and
two more for every line that passes every check (three units per accepted
line on top of the per-line attempt charge).
"""

from __future__ import annotations

import re
import sys

from . import Tally

STAMP_LO = 1_600_000_000
STAMP_HI = 1_900_000_000
EXPOSURE_MAX = 120
BROWSERS = ("chrome", "edge", "firefox", "safari")
XFO_VALUES = ("-", "allow-from", "deny", "sameorigin")
FAMILIES = ("*", "none", "self")

REASON_CODES = (
    "bad_fields",
    "bad_stamp",
    "bad_browser",
    "bad_page",
    "bad_origin",
    "bad_policy",
)

_STAMP = re.compile(r"^[0-9]+$")
#: A dotted lower-case host: at least two labels, each made of lower-case
#: letters/digits/hyphens with at least one character.  This is the same
#: grammar the question side uses for a page label.
_PAGE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_QUAD = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")


def _valid_host(host):
    """True for a DNS host or a dotted IPv4 quad with sane octets."""
    if not host or len(host) > 253:
        return False
    if _QUAD.match(host):
        return all(0 <= int(part) <= 255 for part in host.split("."))
    labels = host.split(".")
    return all(1 <= len(label) <= 63 and _LABEL.match(label) for label in labels)


def valid_http_token(text):
    """True for ``http(s)://host`` with an optional numeric port."""
    scheme = None
    for candidate in ("https://", "http://"):
        if text.startswith(candidate):
            scheme = candidate
            rest = text[len(candidate):]
            break
    if scheme is None or not rest:
        return False
    if any(ch in rest for ch in ("/", "?", "#", "@", " ")):
        return False
    if rest.count(":") > 1:
        return False
    if ":" in rest:
        host, port = rest.rsplit(":", 1)
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
    else:
        host = rest
    return _valid_host(host)


def exposure_of(origin, ancestors, xfo):
    """Deterministic clickjack exposure score on the 0..120 scale.

    This is the single scoring rule shared with the batch generator's ground
    truth, so an accepted line scores exactly the value the reference replay
    assigns to the record it was rendered from.
    """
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
    return min(EXPOSURE_MAX, exposure)


def decision_of(ancestors, xfo):
    """Deterministic framing decision for one observation."""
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


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, reasons)``.

    ``reasons`` is a sparse mapping of refusal code to count, populated in the
    order the first broken rule is encountered.
    """
    tally = Tally() if tally is None else tally
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        if not isinstance(line, str):
            refuse("bad_fields")
            continue
        parts = line.strip().split(";")
        if len(parts) != 6:
            refuse("bad_fields")
            continue
        stamp_text, browser, page, origin, ancestors_text, xfo = parts

        if not _STAMP.match(stamp_text):
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if not STAMP_LO <= stamp < STAMP_HI:
            refuse("bad_stamp")
            continue

        if browser not in BROWSERS:
            refuse("bad_browser")
            continue

        if not _PAGE.match(page):
            refuse("bad_page")
            continue

        if origin != "-" and not valid_http_token(origin):
            refuse("bad_origin")
            continue

        if ancestors_text == "-":
            ancestors = None
        else:
            tokens = ancestors_text.split(",")
            policy_ok = True
            for token in tokens:
                if token in FAMILIES:
                    continue
                if not valid_http_token(token):
                    policy_ok = False
                    break
            if not policy_ok:
                refuse("bad_policy")
                continue
            ancestors = tokens

        if xfo not in XFO_VALUES:
            refuse("bad_policy")
            continue

        tally.charge(2)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "browser": sys.intern(browser),
            "page": sys.intern(page),
            "exposure": exposure_of(origin, ancestors, xfo),
            "decision": decision_of(ancestors, xfo),
        })
    return records, reasons
