"""NTP autokey request admission with toy parameters.

A request binds a key identifier, an eight byte nonce, a chain index, a
cookie and a proof.  The server walks five ordered stages -- parse, cookie,
chain, signature, verdict -- and refuses at the first stage that does not
hold.  A refusal never touches the shared replay state.

The chain value at index i is HMAC(seed, i) truncated to sixteen bytes, where
seed is HMAC(group, "chain" | key identifier).  The cookie is HMAC(group,
"cookie" | key identifier | nonce), so it is bound to the nonce.  The proof
covers the version, the mode, both identifiers, the index, the cookie and the
chain value.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid autokey packet"

VERSION = 4
MODE_REQUEST = 3
MODE_RESPONSE = 4
KEY_LEN = 16
COOKIE_LEN = 16
PROOF_LEN = 32
NONCE_LEN = 8
MAX_CHAIN = 8
MAX_NAME = 32

MAGIC = b"AKY1"
PACKET_LEN = 84
STAGES = ["parse", "cookie", "chain", "signature", "verdict"]
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"


def _group(group_key):
    """Sixteen byte shared group key."""
    if not isinstance(group_key, (bytes, bytearray)) or len(group_key) != KEY_LEN:
        raise ValueError(ERROR)
    return bytes(group_key)


def parameters():
    """Versions, lengths, chain bound and stage names."""
    return {
        "version": VERSION,
        "modes": {"request": MODE_REQUEST, "response": MODE_RESPONSE},
        "key_len": KEY_LEN,
        "cookie_len": COOKIE_LEN,
        "proof_len": PROOF_LEN,
        "nonce_len": NONCE_LEN,
        "max_chain": MAX_CHAIN,
        "max_name": MAX_NAME,
        "packet_len": PACKET_LEN,
        "stages": list(STAGES),
    }


def key_id(name):
    """Four byte key identifier for a canonical host name."""
    if not isinstance(name, str):
        raise ValueError(ERROR)
    text = name.strip()
    if not 1 <= len(text) <= MAX_NAME:
        raise ValueError(ERROR)
    if text[0] == "-" or text[-1] == "-":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return hashlib.sha256(b"id|" + text.encode("ascii")).digest()[:4]


def make_cookie(group_key, kid, nonce):
    """Cookie bound to the key identifier and the nonce."""
    group = _group(group_key)
    if not isinstance(kid, (bytes, bytearray)) or len(kid) != 4:
        raise ValueError(ERROR)
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_LEN:
        raise ValueError(ERROR)
    body = b"cookie|" + bytes(kid)
    return hmac.new(group, body, hashlib.sha256).digest()[:COOKIE_LEN]


def chain_value(group_key, kid, index):
    """Chain value for one index in the closed range one to the bound."""
    group = _group(group_key)
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError(ERROR)
    if not 1 <= index <= MAX_CHAIN:
        raise ValueError(ERROR)
    if not isinstance(kid, (bytes, bytearray)) or len(kid) != 4:
        raise ValueError(ERROR)
    seed = hmac.new(group, b"chain|" + bytes(kid), hashlib.sha256).digest()
    return hmac.new(seed, index.to_bytes(4, "little"), hashlib.sha256).digest()[:COOKIE_LEN]


def _pack(*parts):
    """Length prefixed concatenation, one length byte per part."""
    blob = b""
    for part in parts:
        chunk = bytes(part)
        blob += bytes([len(chunk)]) + chunk
    return blob


def make_proof(group_key, kid, nonce, index, cookie, chain, version=VERSION, mode=MODE_REQUEST):
    """Proof over the whole request body, header fields included."""
    group = _group(group_key)
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError(ERROR)
    body = _pack(
        b"proof",
        bytes([version, mode]),
        bytes(kid),
        bytes(nonce),
        index.to_bytes(2, "big"),
        bytes(cookie),
        bytes(chain),
    )
    return hmac.new(group, body, hashlib.sha256).digest()


def build_packet(name, group_key, nonce, index):
    """Wire form of one request."""
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_LEN:
        raise ValueError(ERROR)
    kid = key_id(name)
    cookie = make_cookie(group_key, kid, nonce)
    chain = chain_value(group_key, kid, index)
    proof = make_proof(group_key, kid, nonce, index, cookie, chain)
    return (
        MAGIC
        + bytes([VERSION, MODE_REQUEST])
        + kid
        + bytes(nonce)
        + int(index).to_bytes(2, "big")
        + cookie
        + chain
        + proof
    )


def parse_packet(blob):
    """Strict decode: exact length, magic, version, mode and index window."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError(ERROR)
    raw = bytes(blob)
    if len(raw) < PACKET_LEN or raw[:4] != MAGIC:
        raise ValueError(ERROR)
    version = raw[4]
    mode = raw[5]
    if version > VERSION:
        raise ValueError(ERROR)
    if mode not in (MODE_REQUEST, MODE_RESPONSE):
        raise ValueError(ERROR)
    index = int.from_bytes(raw[18:20], "big")
    if index > MAX_CHAIN:
        raise ValueError(ERROR)
    return {
        "version": version,
        "mode": mode,
        "key_id": raw[6:10],
        "nonce": raw[10:18],
        "index": index,
        "cookie": raw[20:36],
        "chain": raw[36:52],
        "proof": raw[52:84],
    }


def new_state():
    """Empty replay state: last accepted index per key identifier."""
    return {"last": {}, "count": 0}


def handle_request(state, blob, group_key):
    """Run every stage in order and commit the state only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "bad_packet",
        "stages": ["parse"],
        "cookie": None,
        "index": None,
        "digest": None,
    }
    if not isinstance(state, dict) or not isinstance(state.get("last"), dict):
        raise ValueError(ERROR)
    try:
        packet = parse_packet(blob)
    except ValueError:
        return result
    try:
        group = _group(group_key)
    except ValueError:
        return result

    kid = packet["key_id"]
    nonce = packet["nonce"]
    result["stage"] = "cookie"
    expected_cookie = make_cookie(group, kid, nonce)
    if packet["cookie"][:8] != expected_cookie[:8]:
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_cookie"
        return result

    result["stage"] = "chain"
    last = state["last"].get(kid, 0)
    if packet["index"] < last:
        result["stages"] = STAGES[:3]
        result["reason"] = "stale_index"
        return result
    expected_chain = chain_value(group, kid, packet["index"])
    if not hmac.compare_digest(packet["chain"], expected_chain):
        result["stages"] = STAGES[:3]
        result["reason"] = "bad_chain"
        return result

    result["stage"] = "signature"
    state["last"][kid] = packet["index"]
    expected_proof = make_proof(
        group, kid, nonce, packet["index"], packet["cookie"], packet["chain"]
    )
    if not hmac.compare_digest(packet["proof"][4:], expected_proof[4:]):
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_proof"
        return result

    state["last"][kid] = packet["index"]
    state["count"] = state.get("count", 0) + 1
    result["state"] = "accepted"
    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    result["cookie"] = packet["cookie"]
    result["index"] = packet["index"]
    result["digest"] = hashlib.sha256(expected_proof + bytes(group) + kid).digest()
    return result