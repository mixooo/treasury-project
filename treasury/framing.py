"""Length-prefixed frames over TCP: a 4-byte big-endian length, then the bytes.

The handshake frames carry JSON. After the handshake every frame carries
raw bytes: the 12-byte nonce followed by the AES-GCM ciphertext.
"""
import json
import socket
import struct
from typing import Any, Optional

from .config import MAX_FRAME_BYTES


class ProtocolError(Exception):
    pass


def recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            if not chunks:
                return b""
            raise ProtocolError("Connection closed in the middle of a frame")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """Send one frame: 4-byte big-endian length + payload bytes."""
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError(f"Frame too large: {len(payload)} bytes")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_frame(sock: socket.socket) -> Optional[bytes]:
    """Receive one frame. Returns None if the peer closed the connection cleanly."""
    header = recv_exact(sock, 4)
    if not header:
        return None
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {length}")
    payload = recv_exact(sock, length)
    if not payload:
        raise ProtocolError("Connection closed before frame payload")
    return payload


def encode_json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def decode_json(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Frame does not contain valid UTF-8 JSON") from exc


def send_json(sock: socket.socket, value: Any) -> None:
    send_frame(sock, encode_json(value))


def recv_json(sock: socket.socket) -> Any:
    payload = recv_frame(sock)
    if payload is None:
        return None
    return decode_json(payload)
