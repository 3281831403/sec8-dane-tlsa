"""Public smoke tests for DANE TLSA handling."""

from __future__ import annotations

import hashlib

import pytest

from danetlsa import (
    encode_tlsa,
    evaluate,
    match_association,
    parse_rrset,
    parse_tlsa,
    presented,
    select_record,
)

CERT = b"\x30\x82" + b"certificate-body" * 4
SPKI = b"\x30\x82" + b"subject-public-key" * 4


def tlsa(usage=3, selector=1, matching=1, data=None):
    if data is None:
        source = SPKI if selector == 1 else CERT
        if matching == 1:
            data = hashlib.sha256(source).digest()
        elif matching == 2:
            data = hashlib.sha512(source).digest()
        else:
            data = source
    return bytes([usage, selector, matching]) + data


def test_record_framing_and_ranges() -> None:
    record = parse_tlsa(tlsa())
    assert record["usage"] == 3
    assert record["selector"] == 1
    assert record["matching"] == 1
    assert record["data"] == hashlib.sha256(SPKI).digest()
    assert encode_tlsa(record) == tlsa()
    with pytest.raises(ValueError):
        parse_tlsa(bytes([4, 1, 1]) + b"\x00" * 32)
    with pytest.raises(ValueError):
        parse_tlsa(bytes([3, 2, 1]) + b"\x00" * 32)
    with pytest.raises(ValueError):
        parse_tlsa(bytes([3, 1, 3]) + b"\x00" * 32)
    with pytest.raises(ValueError):
        parse_tlsa(tlsa(matching=1, data=b"\x00" * 31))
    with pytest.raises(ValueError):
        parse_tlsa(tlsa(matching=2, data=b"\x00" * 32))
    with pytest.raises(ValueError):
        parse_tlsa(b"\x03\x01\x01")


def test_rrset_rejects_duplicates() -> None:
    blob = tlsa()
    assert len(parse_rrset([blob, tlsa(usage=2)])) == 2
    with pytest.raises(ValueError):
        parse_rrset([blob, blob])
    with pytest.raises(ValueError):
        parse_rrset([])


def test_selector_and_digest_matching() -> None:
    assert presented(0, CERT, SPKI) == CERT
    assert presented(1, CERT, SPKI) == SPKI
    assert match_association(0, CERT, CERT) is True
    assert match_association(0, CERT, SPKI) is False
    assert match_association(1, SPKI, hashlib.sha256(SPKI).digest()) is True
    assert match_association(1, SPKI, hashlib.sha384(SPKI).digest()) is False
    assert match_association(2, SPKI, hashlib.sha512(SPKI).digest()) is True
    assert match_association(2, SPKI, hashlib.sha256(SPKI).digest()) is False


def test_selection_prefers_dane_ee() -> None:
    rrset = parse_rrset([tlsa(usage=0), tlsa(usage=2), tlsa(usage=3)])
    assert select_record(rrset, CERT, SPKI)["usage"] == 3
    only_ta = parse_rrset([tlsa(usage=2), tlsa(usage=1)])
    assert select_record(only_ta, CERT, SPKI)["usage"] == 2
    with pytest.raises(ValueError):
        select_record(parse_rrset([tlsa(usage=3, data=b"\x00" * 32)]), CERT, SPKI)


def test_evaluate_policy_and_settle() -> None:
    blob = tlsa()
    assert evaluate([blob], CERT, SPKI) == {
        "state": "pass",
        "stage": "settle",
        "reason": "",
        "usage": 3,
        "selector": 1,
        "matching": 1,
    }
    blocked = evaluate([blob], CERT, SPKI, policy={"usages": (0, 1)})
    assert blocked["state"] == "fail"
    assert blocked["stage"] == "policy"
    assert blocked["reason"] == "usage"
    wrong = evaluate([tlsa(usage=3, data=b"\x11" * 32)], CERT, SPKI)
    assert wrong["state"] == "fail"
    assert wrong["stage"] == "match"
    assert wrong["reason"] == "no_match"
    assert wrong["usage"] is None