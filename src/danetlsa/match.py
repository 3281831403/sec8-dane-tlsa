"""DANE TLSA record parsing, association matching and usage selection.

One TLSA record is three one byte fields (usage, selector, matching type)
followed by the certificate association data.  Usage 0 is PKIX-TA, 1 PKIX-EE,
2 DANE-TA and 3 DANE-EE; selector 0 means the full certificate and 1 the
subject public key info; matching 0 is exact data, 1 is SHA-256 and 2 is
SHA-512.  Records are tried in preference order DANE-EE, DANE-TA, PKIX-EE,
PKIX-TA and only records whose usage the policy allows are considered.
"""

from __future__ import annotations

import hashlib

USAGE_NAMES = ("pkix-ta", "pkix-ee", "dane-ta", "dane-ee")
PREFERENCE = (3, 2, 1, 0)
SHA256_LEN = 32
SHA512_LEN = 64
_ERROR = "invalid tlsa record"


def parse_tlsa(raw):
    """Parse one TLSA record; field ranges and digest sizes are enforced."""
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError(_ERROR)
    usage = data[0]
    selector = data[1]
    matching = data[2]
    association = data[3:]
    if usage > 3:
        raise ValueError(_ERROR)
    if selector > 1:
        raise ValueError(_ERROR)
    if matching > 2:
        raise ValueError(_ERROR)
    if not association:
        raise ValueError(_ERROR)
    if matching == 1 and len(association) != SHA256_LEN:
        raise ValueError(_ERROR)
    if matching == 2 and len(association) != SHA512_LEN:
        raise ValueError(_ERROR)
    return {
        "usage": usage,
        "selector": selector,
        "matching": matching,
        "data": association,
    }


def encode_tlsa(record):
    """Encode one TLSA record from its fields."""
    usage = int(record["usage"])
    selector = int(record["selector"])
    matching = int(record["matching"])
    data = bytes(record["data"])
    if not 0 <= usage <= 3 or not 0 <= selector <= 1 or not 0 <= matching <= 2:
        raise ValueError(_ERROR)
    if not data:
        raise ValueError(_ERROR)
    return bytes([usage, selector, matching]) + data


def parse_rrset(blobs):
    """Parse a whole RRset; duplicate records make the set unusable."""
    records = []
    seen = set()
    for blob in blobs:
        record = parse_tlsa(blob)
        key = (record["usage"], record["selector"], record["matching"], record["data"])
        if key in seen:
            raise ValueError(_ERROR)
        seen.add(key)
        records.append(record)
    if not records:
        raise ValueError(_ERROR)
    return records


def presented(selector, cert_der, spki_der):
    """Return the bytes the selector points at."""
    if selector == 0:
        return bytes(cert_der)
    if selector == 1:
        return bytes(spki_der)
    raise ValueError(_ERROR)


def match_association(matching, presented_data, association):
    """Compare one association against the presented data."""
    left = bytes(presented_data)
    right = bytes(association)
    if matching == 0:
        return left == right
    if matching == 1:
        return hashlib.sha256(left).digest() == right
    if matching == 2:
        return hashlib.sha512(left).digest() == right
    raise ValueError(_ERROR)


def select_record(records, cert_der, spki_der):
    """Return the first matching record in preference order."""
    for usage in PREFERENCE:
        for record in records:
            if int(record["usage"]) != usage:
                continue
            data = presented(int(record["selector"]), cert_der, spki_der)
            if match_association(int(record["matching"]), data, record["data"]):
                return dict(record)
    raise ValueError(_ERROR)


def evaluate(blobs, cert_der, spki_der, policy=None):
    """Run parse, usage policy, match and settle in that order."""
    settings = dict(policy or {})
    result = {
        "state": "fail",
        "stage": "parse",
        "reason": "malformed",
        "usage": None,
        "selector": None,
        "matching": None,
    }
    try:
        records = parse_rrset(blobs)
    except (ValueError, TypeError):
        return result
    result["stage"] = "policy"
    result["reason"] = "usage"
    allowed = {int(item) for item in settings.get("usages", (0, 1, 2, 3))}
    # The policy filter takes effect before any matching is attempted:
    # an empty allowance or no overlap fails the policy stage outright.
    usable = [record for record in records if int(record["usage"]) in allowed]
    if not usable:
        return result
    result["stage"] = "match"
    result["reason"] = "no_match"
    try:
        chosen = select_record(usable, cert_der, spki_der)
    except (ValueError, TypeError):
        return result
    result["state"] = "pass"
    result["stage"] = "settle"
    result["reason"] = ""
    result["usage"] = int(chosen["usage"])
    result["selector"] = int(chosen["selector"])
    result["matching"] = int(chosen["matching"])
    return result
