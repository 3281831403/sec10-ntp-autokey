"""Public smoke tests for the autokey request gate."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from ntpautokey import (
    COOKIE_LEN,
    KEY_LEN,
    MAGIC,
    MAX_CHAIN,
    NONCE_LEN,
    PACKET_LEN,
    PROOF_LEN,
    STAGES,
    VERSION,
    build_packet,
    chain_value,
    handle_request,
    key_id,
    make_cookie,
    make_proof,
    new_state,
    parameters,
)

GROUP = bytes(range(KEY_LEN))
NONCE = bytes(range(0x40, 0x48))


def test_header_and_length_checks() -> None:
    assert parameters()["packet_len"] == PACKET_LEN == 84
    assert parameters()["stages"] == STAGES
    packet = build_packet("alpha", GROUP, NONCE, 1)
    assert isinstance(packet, bytes) and len(packet) == PACKET_LEN
    assert packet[:4] == MAGIC

    version_three = packet[:4] + b"\x03" + packet[5:]
    refused = handle_request(new_state(), version_three, GROUP)
    assert (refused["stage"], refused["reason"]) == ("parse", "bad_packet")
    assert refused["stages"] == ["parse"]

    mode_four = packet[:5] + b"\x04" + packet[6:]
    refused = handle_request(new_state(), mode_four, GROUP)
    assert (refused["stage"], refused["reason"]) == ("parse", "bad_packet")

    assert handle_request(new_state(), packet + b"\x00", GROUP)["stage"] == "parse"
    assert handle_request(new_state(), b"", GROUP)["reason"] == "bad_packet"


def test_cookie_binding() -> None:
    kid = key_id("alpha")
    other = key_id("beta")
    first = make_cookie(GROUP, kid, NONCE)
    assert len(first) == COOKIE_LEN == 16
    assert make_cookie(GROUP, kid, NONCE) == first
    assert make_cookie(GROUP, kid, bytes(8)) != first
    assert make_cookie(GROUP, other, NONCE) != first
    assert make_cookie(bytes(16), kid, NONCE) != first

    packet = build_packet("alpha", GROUP, NONCE, 1)
    forged = packet[:20] + first[:8] + bytes(8) + packet[36:]
    refused = handle_request(new_state(), forged, GROUP)
    assert (refused["stage"], refused["reason"]) == ("cookie", "bad_cookie")
    assert refused["stages"] == ["parse", "cookie"]


def test_chain_derivation_and_window() -> None:
    kid = key_id("alpha")
    with pytest.raises(ValueError):
        chain_value(GROUP, kid, 0)
    with pytest.raises(ValueError):
        chain_value(GROUP, kid, MAX_CHAIN + 1)
    seed = hmac.new(GROUP, b"chain|" + kid, hashlib.sha256).digest()
    for index in (1, 3, MAX_CHAIN):
        expected = hmac.new(seed, index.to_bytes(4, "big"), hashlib.sha256).digest()[:COOKIE_LEN]
        assert chain_value(GROUP, kid, index) == expected

    packet = build_packet("alpha", GROUP, NONCE, 5)
    zero = packet[:18] + b"\x00\x00" + packet[20:]
    refused = handle_request(new_state(), zero, GROUP)
    assert (refused["stage"], refused["reason"]) == ("parse", "bad_packet")


def test_signature_binding_and_accept() -> None:
    assert parameters()["proof_len"] == PROOF_LEN == 32
    kid = key_id("alpha")
    cookie = make_cookie(GROUP, kid, NONCE)
    chain = chain_value(GROUP, kid, 2)
    base = make_proof(GROUP, kid, NONCE, 2, cookie, chain)
    assert len(base) == PROOF_LEN
    assert base != make_proof(GROUP, kid, NONCE, 3, cookie, chain)
    assert base != make_proof(GROUP, kid, NONCE, 2, cookie, chain, version=3)
    assert base != make_proof(GROUP, kid, NONCE, 2, cookie, chain, mode=4)

    state = new_state()
    packet = build_packet("alpha", GROUP, NONCE, 2)
    verdict = handle_request(state, packet, GROUP)
    assert verdict["state"] == "accepted"
    assert verdict["stage"] == "verdict" and verdict["stages"] == STAGES
    assert verdict["index"] == 2 and len(verdict["digest"]) == 32
    assert state["last"] == {kid: 2} and state["count"] == 1

    broken = packet[:52] + bytes([packet[52] ^ 0x01]) + packet[53:]
    assert handle_request(new_state(), broken, GROUP)["reason"] == "bad_proof"


def test_replay_and_rollback() -> None:
    kid = key_id("alpha")
    state = new_state()
    first = build_packet("alpha", GROUP, NONCE, 2)
    assert handle_request(state, first, GROUP)["state"] == "accepted"
    same = handle_request(state, first, GROUP)
    assert (same["stage"], same["reason"]) == ("chain", "stale_index")
    assert same["stages"] == STAGES[:3]
    assert state["count"] == 1 and state["last"] == {kid: 2}

    stale = build_packet("alpha", GROUP, NONCE, 1)
    assert handle_request(state, stale, GROUP)["reason"] == "stale_index"

    bad = build_packet("alpha", GROUP, NONCE, 5)
    bad = bad[:52] + b"\x00" * PROOF_LEN
    assert handle_request(state, bad, GROUP)["reason"] == "bad_proof"
    assert state["last"] == {kid: 2} and state["count"] == 1

    assert handle_request(state, build_packet("alpha", GROUP, NONCE, 3), GROUP)["state"] == "accepted"
    assert state["last"] == {kid: 3} and state["count"] == 2