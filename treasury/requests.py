"""Milestone 1: signed requests with sequence numbers.

After login, every request is {"op", "seq", "body"} plus the member's ECDSA
signature on ["request", GROUP, name, seq, op, body]. The server accepts a
request only if the signature verifies and seq is larger than the member's
last accepted seq (so a recorded request cannot be replayed).
"""
from .config import GROUP
from .keys import sign, verify


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, name: str, seq: int, op: str, body: dict) -> dict:
    return {"type": "request", "op": op, "seq": seq, "body": body,
            "sig": sign(private_key, request_transcript(GROUP, name, seq, op, body))}


def check_request(public_key, name: str, request: dict, last_sequence: int) -> tuple[bool, str]:
    """Returns (ok, reason). The member name comes from the channel's certificate."""
    op, seq, body = request.get("op"), request.get("seq"), request.get("body")
    if not isinstance(op, str) or not isinstance(seq, int) or isinstance(seq, bool) \
            or not isinstance(body, dict):
        return False, "malformed request"
    if not verify(public_key, request_transcript(GROUP, name, seq, op, body), request.get("sig")):
        return False, "signature FAILED"
    if seq <= last_sequence:
        return False, f"seq {seq} is not larger than last seq {last_sequence} (replay)"
    return True, "signature OK"


def verify_request(public_key, name: str, request: dict, last_sequence: int) -> bool:
    return check_request(public_key, name, request, last_sequence)[0]
