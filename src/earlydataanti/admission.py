"""TLS 1.3 0-RTT early data admission with a per-ticket anti-replay window.

A resumption ticket is a semicolon separated field table carrying its id, issue
time, lifetime, the age the client reports, the byte budget for early data, the
negotiated protocol name and the key group.  Early data is a short ordered list
of records, each written as a sequence number and a hex payload.  The binder is
an algorithm name plus a digest over the handshake transcript, and the
transcript frames every message with a four byte big endian length.  Admission
walks parse, binder, age, replay, policy and emit; a refusal stops at its own
stage, keeps the stages already walked, leaves the caller's replay window
untouched and publishes nothing.
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import hmac
import re

ERROR = "invalid early data offer"
STAGES = ("parse", "binder", "age", "replay", "policy", "emit")
TICKET_FIELDS = ("id", "issued", "lifetime", "age", "max_early", "alpn", "group")
GROUPS = ("x25519", "secp256r1", "x448")
BINDER_ALGS = {"resumption_sha256": 64, "resumption_sha384": 96}
HEX_PATTERN = re.compile(r"[0-9a-f]+")
DIGITS = re.compile(r"[0-9]+")
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9./-]{0,31}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
MAX_RECORD = 8192


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    # Protocol hex fields are strictly lowercase, pair-aligned and must not
    # carry an ``0x`` prefix; folding case here would accept forbidden input.
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _uint(value, limit):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if number > limit:
        raise ValueError(ERROR)
    return number


def _utc(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    return calendar.timegm(parsed.timetuple())


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def parse_ticket(record):
    """Decode one resumption ticket into its admission inputs."""
    body = _text(record, MAX_RECORD)
    fields = {}
    for chunk in body.split(";"):
        if not chunk or "=" not in chunk:
            raise ValueError(ERROR)
        name, _, value = chunk.partition("=")
        if name not in TICKET_FIELDS or name in fields or not value:
            raise ValueError(ERROR)
        fields[name] = value
    for name in TICKET_FIELDS:
        if name not in fields:
            raise ValueError(ERROR)
    ident = _hex(fields["id"], 64)
    if not 32 <= len(ident) <= 64:
        raise ValueError(ERROR)
    lifetime = _uint(fields["lifetime"], 604800)
    if lifetime < 1:
        raise ValueError(ERROR)
    max_early = _uint(fields["max_early"], 1048576)
    if max_early < 1:
        raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(fields["alpn"]):
        raise ValueError(ERROR)
    if fields["group"] not in GROUPS:
        raise ValueError(ERROR)
    return {
        "id": ident,
        "issued": _utc(fields["issued"]),
        "lifetime": lifetime,
        "age": _uint(fields["age"], 604800),
        "max_early": max_early,
        "alpn": fields["alpn"],
        "group": fields["group"],
    }


def parse_early_data(records):
    """Decode the early data records, keeping them in the order given."""
    body = _text(records, MAX_RECORD)
    decoded = []
    for chunk in body.split(";"):
        seq_text, sep, data = chunk.partition(":")
        if not sep:
            raise ValueError(ERROR)
        seq = _uint(seq_text, 7)
        payload = _hex(data, 4096)
        if len(payload) < 2:
            raise ValueError(ERROR)
        decoded.append({"seq": seq, "data": payload, "bytes": len(payload) // 2})
    if not 1 <= len(decoded) <= 8:
        raise ValueError(ERROR)
    # Sequence numbers start at zero and advance by exactly one in message
    # order; gaps, reordering and duplicates are all malformed.
    for index, item in enumerate(decoded):
        if item["seq"] != index:
            raise ValueError(ERROR)
    return tuple(decoded)


def build_transcript(messages):
    """Hash the handshake transcript with a four byte length per message."""
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError(ERROR)
    buffer = bytearray()
    for message in messages:
        raw = _text(message, MAX_RECORD).encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def verify_binder(record, transcript, secret):
    """Check the binder algorithm, its full width and the whole digest."""
    body = _text(record, 512)
    alg, sep, signature = body.partition("|")
    if not sep or alg not in BINDER_ALGS:
        raise ValueError(ERROR)
    signature = _hex(signature, 512)
    if len(signature) != BINDER_ALGS[alg]:
        raise ValueError(ERROR)
    key = bytes.fromhex(_hex(secret, 512))
    transcript_bytes = bytes.fromhex(_hex(transcript, 128))
    digest_factory = hashlib.sha384 if alg == "resumption_sha384" else hashlib.sha256
    expected = hmac.new(key, transcript_bytes, digest_factory).digest()
    provided = bytes.fromhex(signature)
    if len(provided) != len(expected) or not hmac.compare_digest(provided, expected):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "alg": alg, "binder": signature}


def check_ticket_age(ticket, now, policy):
    """Compare the real ticket age with its lifetime and the policy bounds."""
    moment = _utc(now)
    age = moment - ticket["issued"]
    if age < 0:
        return {"state": "rejected", "reason": "ticket_from_future"}
    # Reaching the lifetime exactly means the ticket has expired.
    if age >= ticket["lifetime"]:
        return {"state": "rejected", "reason": "ticket_expired"}
    max_age = int(policy.get("max_age", ticket["lifetime"]))
    if age >= max_age:
        return {"state": "rejected", "reason": "ticket_too_old"}
    skew = int(policy.get("clock_skew", 0))
    # A difference equal to the tolerance is still acceptable.
    if abs(ticket["age"] - age) > skew:
        return {"state": "rejected", "reason": "age_skew"}
    return {"state": "ok", "reason": "", "age": age}


def check_replay(ticket, records, state, policy):
    """Advance the per-ticket window only when every record is fresh."""
    seen = _summary(state)
    seqs = [item["seq"] for item in records]
    if len(set(seqs)) != len(seqs):
        return {"state": "rejected", "reason": "record_order", "next_state": _summary(state)}
    highest = seen.get(ticket["id"], -1)
    if any(seq <= highest for seq in seqs):
        return {"state": "rejected", "reason": "replayed_record", "next_state": _summary(state)}
    total = sum(item["bytes"] for item in records)
    policy_max_bytes = policy.get("max_bytes", ticket["max_early"])
    try:
        policy_max_bytes = int(policy_max_bytes)
    except (TypeError, ValueError):
        policy_max_bytes = ticket["max_early"]
    # The policy ceiling must not be silently overridden by the ticket budget.
    limit = min(ticket["max_early"], policy_max_bytes)
    if total > limit:
        return {"state": "rejected", "reason": "early_bytes_exceeded", "next_state": _summary(state)}
    advance = dict(seen)
    advance[ticket["id"]] = seqs[-1]
    return {"state": "ok", "reason": "", "bytes": total, "next_state": advance}


def evaluate_early_policy(ticket, records, policy):
    """Bind the ticket protocol and key group to the configured policy."""
    result = {"state": "rejected", "reason": "", "alpn": "", "records": 0}
    allowed = tuple(policy.get("allowed_alpn") or ())
    if ticket["alpn"] not in allowed:
        result["reason"] = "alpn_not_permitted"
        return result
    groups = tuple(policy.get("allowed_groups") or ())
    if ticket["group"] not in groups:
        result["reason"] = "group_not_permitted"
        return result
    if not records:
        result["reason"] = "empty_early_data"
        return result
    result.update(state="ok", alpn=ticket["alpn"], records=len(records))
    return result


def _reject(result, stage, reason):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        ticket="",
        bytes=0,
        records=0,
        alpn="",
    )
    return result


def process_early_data(ticket, early, binder, secret, policy, state, now):
    """Walk parse, binder, age, replay, policy and emit for one offer."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "ticket": "",
        "bytes": 0,
        "records": 0,
        "alpn": "",
        "next_state": _summary(state),
    }
    try:
        parsed = parse_ticket(ticket)
        records = parse_early_data(early)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_offer")
    try:
        transcript = build_transcript([ticket, early])
        verify_binder(binder, transcript, secret)
    except (TypeError, ValueError):
        return _reject(result, "binder", "bad_binder")
    aged = check_ticket_age(parsed, now, policy)
    if aged["state"] != "ok":
        return _reject(result, "age", aged["reason"])
    replay = check_replay(parsed, records, state, policy)
    if replay["state"] != "ok":
        return _reject(result, "replay", replay["reason"])
    verdict = evaluate_early_policy(parsed, records, policy)
    if verdict["state"] != "ok":
        # The replay window was computed but never published: result keeps
        # the untouched copy of the caller's window.
        return _reject(result, "policy", verdict["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        ticket=parsed["id"],
        bytes=replay["bytes"],
        records=verdict["records"],
        alpn=verdict["alpn"],
        next_state=replay["next_state"],
    )
    return result