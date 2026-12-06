"""Public smoke tests for TLS 1.3 early data admission."""

from __future__ import annotations

import calendar
import hashlib
import hmac
import time

import pytest

from earlydataanti import (
    STAGES,
    build_transcript,
    check_ticket_age,
    parse_early_data,
    parse_ticket,
    process_early_data,
    verify_binder,
)

NOW = "2026-06-01T00:10:00Z"
TICKET = (
    "id=aa11bb22cc33dd44ee55ff6600112233;issued=2026-06-01T00:00:00Z"
    ";lifetime=86400;age=600;max_early=1024;alpn=h2;group=x25519"
)
EARLY = "0:aabb;1:ccddee"
SECRET = "ab" * 32
POLICY = {
    "max_age": 7200,
    "max_bytes": 64,
    "clock_skew": 5,
    "allowed_alpn": ("h2", "http/1.1"),
    "allowed_groups": ("x25519", "secp256r1"),
}


def framing(*messages: str) -> str:
    buffer = bytearray()
    for message in messages:
        raw = message.encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def binder_for(transcript: str, alg: str = "resumption_sha256") -> str:
    digest = hashlib.sha384 if alg.endswith("384") else hashlib.sha256
    expected = hmac.new(bytes.fromhex(SECRET), bytes.fromhex(transcript), digest).digest()
    return "%s|%s" % (alg, expected.hex())


def test_ticket_table_is_closed_and_lowercase() -> None:
    ticket = parse_ticket(TICKET)
    assert ticket["id"] == "aa11bb22cc33dd44ee55ff6600112233"
    assert ticket["lifetime"] == 86400
    assert ticket["max_early"] == 1024
    assert ticket["alpn"] == "h2"
    assert ticket["group"] == "x25519"
    assert ticket["issued"] == calendar.timegm(
        time.strptime("2026-06-01T00:00:00Z", "%Y-%m-%dT%H:%M:%SZ")
    )
    for broken in (
        TICKET.replace("id=aa11", "id=AA11"),
        TICKET.replace("id=aa11", "id=0xaa11"),
        TICKET.replace(";age=600", ""),
        TICKET + ";age=1",
        TICKET.replace("lifetime=86400", "lifetime=086400"),
        TICKET.replace("group=x25519", "group=x999"),
        TICKET.replace("2026-06-01T00:00:00Z", "2026-06-01 00:00:00"),
    ):
        with pytest.raises(ValueError):
            parse_ticket(broken)


def test_early_records_keep_order_and_hex_case() -> None:
    records = parse_early_data(EARLY)
    assert records == (
        {"seq": 0, "data": "aabb", "bytes": 2},
        {"seq": 1, "data": "ccddee", "bytes": 3},
    )
    assert build_transcript([TICKET, EARLY]) == framing(TICKET, EARLY)
    assert build_transcript([TICKET, EARLY]) != build_transcript([EARLY, TICKET])
    for broken in (
        "0:AABB",
        "0:aab",
        "0:",
        "00:aabb",
        "0:aabb;1",
        ";".join(["0:aabb"] * 9),
    ):
        with pytest.raises(ValueError):
            parse_early_data(broken)


def test_binder_checks_width_before_the_whole_digest() -> None:
    transcript = framing(TICKET, EARLY)
    good = binder_for(transcript)
    assert verify_binder(good, transcript, SECRET)["state"] == "ok"
    assert verify_binder(good, transcript, SECRET)["alg"] == "resumption_sha256"
    expected = bytes.fromhex(good.split("|")[1])
    tampered = (expected[:-1] + bytes([expected[-1] ^ 0x80])).hex()
    long_body = binder_for(transcript, alg="resumption_sha384").split("|")[1]
    for broken in (
        "resumption_sha256|" + tampered,
        "resumption_sha384|" + long_body[:64],
        "resumption_sha256|" + expected.hex() + "00" * 16,
        "resumption_sha256|" + expected.hex().upper(),
        "resumption_sha256|" + expected[:24].hex(),
        "hmac_sha256|" + expected.hex(),
    ):
        with pytest.raises(ValueError):
            verify_binder(broken, transcript, SECRET)


def test_age_edges_are_half_open_and_tolerance_is_inclusive() -> None:
    ticket = parse_ticket(TICKET)
    assert check_ticket_age(ticket, NOW, POLICY)["age"] == 600
    expired = TICKET.replace("2026-06-01T00:00:00Z", "2026-05-31T00:10:00Z")
    assert check_ticket_age(parse_ticket(expired), NOW, dict(POLICY, max_age=100000))["reason"] == (
        "ticket_expired"
    )
    late = parse_ticket(TICKET.replace("age=600", "age=606"))
    assert check_ticket_age(late, NOW, POLICY)["reason"] == "age_skew"
    edge = parse_ticket(TICKET.replace("age=600", "age=605"))
    assert check_ticket_age(edge, NOW, POLICY)["state"] == "ok"
    capped = parse_ticket(TICKET.replace("age=600", "age=600"))
    assert check_ticket_age(capped, NOW, dict(POLICY, max_age=600))["reason"] == "ticket_too_old"
    future = parse_ticket(TICKET.replace("2026-06-01T00:00:00Z", "2026-06-01T00:20:00Z"))
    assert check_ticket_age(future, NOW, POLICY)["reason"] == "ticket_from_future"


def test_admission_walks_every_stage_and_rolls_back() -> None:
    binder = binder_for(framing(TICKET, EARLY))
    accepted = process_early_data(TICKET, EARLY, binder, SECRET, POLICY, {}, NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["ticket"] == "aa11bb22cc33dd44ee55ff6600112233"
    assert accepted["bytes"] == 5
    assert accepted["records"] == 2
    assert accepted["alpn"] == "h2"
    assert accepted["next_state"] == {"aa11bb22cc33dd44ee55ff6600112233": 1}
    assert process_early_data(TICKET, EARLY, binder, SECRET, POLICY, {}, NOW) == accepted
    replay = process_early_data(
        TICKET, EARLY, binder, SECRET, POLICY, {accepted["ticket"]: 1}, NOW
    )
    assert replay["stage"] == "replay"
    assert replay["stages"] == ["parse", "binder", "age", "replay"]
    denied = process_early_data(
        TICKET, EARLY, binder, SECRET, dict(POLICY, allowed_alpn=("h3",)), {"ffff": 3}, NOW
    )
    assert denied["stage"] == "policy"
    assert denied["stages"] == ["parse", "binder", "age", "replay", "policy"]
    assert denied["next_state"] == {"ffff": 3}
    assert denied["alpn"] == ""
    assert denied["records"] == 0