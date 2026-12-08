"""Milestone 1: the signed handshake and the encrypted channel.

Handshake (every connection, fresh x and y each time):
  1. member -> server: {"cert": member certificate, "X": X}
  2. server -> member: {"cert": server certificate, "Y": Y,
                        "sig": server signature on ["hs-server", GROUP, member name, X, Y]}
  3. member -> server: {"sig": member signature on ["hs-member", GROUP, member name, X, Y]}

X = xP and Y = yP are hex of the uncompressed P-256 point. ECDH(x, Y) = ECDH(y, X)
is the shared secret; HKDF-SHA256 turns it into two 32-byte AES keys, one per
direction. Every later frame is AES-256-GCM: 12-byte nonce || ciphertext, and
the nonce is a big-endian counter starting at 0 in each direction.

The signatures bind X and Y to the certificates. Without them (A1,
--weak unsigned-handshake) Mallory can swap in her own X and Y and sit in the middle.
"""
import socket
from typing import Callable, Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .certificates import certificate_public_key, check_certificate
from .config import GROUP, is_member_name
from .encoding import canonical_json, sha256
from .framing import ProtocolError, decode_json, encode_json, recv_frame, recv_json, send_frame, send_json
from .group import short
from .keys import generate_keypair, sign, verify

NONCE_BYTES = 12


class ChannelError(Exception):
    """Any failure that must close the connection."""


# ---------------------------------------------------------------- key material

def generate_p256_keypair() -> ec.EllipticCurvePrivateKey:
    return generate_keypair()


def point_hex(public_key: ec.EllipticCurvePublicKey) -> str:
    """Hex of the uncompressed point (04 || x || y)."""
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint).hex()


def load_point(hex_text) -> ec.EllipticCurvePublicKey:
    """Parse a received point. from_encoded_point rejects points not on P-256."""
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(hex_text))
    except (TypeError, ValueError) as exc:
        raise ChannelError(f"invalid P-256 point {str(hex_text)[:16]!r}") from exc


def new_ephemeral() -> tuple[ec.EllipticCurvePrivateKey, str]:
    """A fresh ephemeral secret (x or y) and its public point as hex (X or Y)."""
    secret = generate_keypair()
    return secret, point_hex(secret.public_key())


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    """Return the exact transcript list specified in the project handout."""
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                            X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """HKDF-SHA256, no salt, info = "ICS505|" + GROUP + "|channel|" || SHA-256(transcript).
    Returns (member->server key, server->member key), 32 bytes each."""
    info = ("ICS505|" + GROUP + "|channel|").encode("utf-8") + \
        sha256(canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex)))
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared_secret)
    return okm[:32], okm[32:]


# ---------------------------------------------------------------- encrypted frames

class SecureChannel:
    """AES-256-GCM frames with strict per-direction counters.

    Frame = 12-byte nonce || ciphertext+tag. The nonce is the 96-bit big-endian
    message counter, starting at 0. A frame whose counter is not exactly the
    next expected one (replayed, dropped or reordered) or whose tag fails
    (changed) raises ChannelError, and the caller closes the connection.
    """

    def __init__(self, send_key: bytes, receive_key: bytes):
        self.send_key = send_key
        self.receive_key = receive_key
        self.send_counter = 0
        self.receive_counter = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = self.send_counter.to_bytes(NONCE_BYTES, "big")
        self.send_counter += 1
        return nonce + AESGCM(self.send_key).encrypt(nonce, plaintext, None)

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < NONCE_BYTES + 16:
            raise ChannelError("encrypted frame too short")
        counter = int.from_bytes(frame[:NONCE_BYTES], "big")
        if counter != self.receive_counter:
            raise ChannelError(f"nonce counter {counter} but expected {self.receive_counter}: "
                               "replayed or reordered frame")
        try:
            plaintext = AESGCM(self.receive_key).decrypt(frame[:NONCE_BYTES], frame[NONCE_BYTES:], None)
        except InvalidTag as exc:
            raise ChannelError(f"AES-GCM authentication FAILED on frame {counter}: frame was changed") from exc
        self.receive_counter += 1
        return plaintext


class Link:
    """A connection after the handshake: send and receive JSON objects.

    With a SecureChannel every object is encrypted. With channel=None the
    objects travel in clear (only for --weak no-encryption, capture 1).
    """

    def __init__(self, sock: socket.socket, channel: Optional[SecureChannel], peer: str):
        self.sock = sock
        self.channel = channel
        self.peer = peer

    def send(self, obj) -> None:
        data = encode_json(obj)
        send_frame(self.sock, self.channel.encrypt(data) if self.channel else data)

    def recv(self):
        try:
            frame = recv_frame(self.sock)
        except (ProtocolError, OSError) as exc:
            raise ChannelError(f"connection broken: {exc}") from exc
        if frame is None:
            raise ChannelError("connection closed by peer")
        data = self.channel.decrypt(frame) if self.channel else frame
        try:
            return decode_json(data)
        except ProtocolError as exc:
            raise ChannelError(str(exc)) from exc

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- the handshake

def _recv_handshake(sock: socket.socket, what: str) -> dict:
    try:
        msg = recv_json(sock)
    except (ProtocolError, OSError) as exc:
        raise ChannelError(f"{what}: {exc}") from exc
    if msg is None:
        raise ChannelError(f"{what}: the other side closed the connection")
    if not isinstance(msg, dict):
        raise ChannelError(f"{what}: not a JSON object")
    return msg


def member_handshake(sock: socket.socket, my_cert: dict, my_key, founder_pub,
                     log, weak: set) -> Link:
    """Run the handshake from the member's side. Raises ChannelError on any failure."""
    name = my_cert["name"]
    x, X_hex = new_ephemeral()
    send_json(sock, {"cert": my_cert, "X": X_hex})
    log.info("handshake: sent certificate %s and X=%s", name, short(X_hex[2:]))

    msg2 = _recv_handshake(sock, "handshake message 2")
    ok, reason = check_certificate(msg2.get("cert"), founder_pub, "server")
    if not ok:
        log.info("handshake: server %s -> closing", reason)
        raise ChannelError(reason)
    Y_hex = msg2.get("Y")
    Y = load_point(Y_hex)
    hs_server = ["hs-server", GROUP, name, X_hex, Y_hex]
    if "unsigned-handshake" in weak:
        log.info("handshake: WEAK unsigned-handshake: server %s, Y=%s, signature NOT checked",
                 reason, short(Y_hex[2:]))
        my_sig = None
    else:
        if not verify(certificate_public_key(msg2["cert"]), hs_server, msg2.get("sig")):
            log.info("handshake: server %s, Y=%s, but server signature on [hs-server, X, Y] "
                     "MISSING or INVALID -> closing", reason, short(Y_hex[2:]))
            raise ChannelError("server handshake signature missing or invalid")
        log.info("handshake: server %s, Y=%s, signature OK", reason, short(Y_hex[2:]))
        my_sig = sign(my_key, ["hs-member", GROUP, name, X_hex, Y_hex])
    send_json(sock, {"sig": my_sig})

    shared = x.exchange(ec.ECDH(), Y)
    del x  # erase the ephemeral secret: old sessions stay safe (forward secrecy)
    k_ms, k_sm = derive_directional_keys(shared, name, X_hex, Y_hex)
    if "no-encryption" in weak:
        log.info("handshake: WEAK no-encryption: frames will be sent in clear")
        return Link(sock, None, "server")
    log.info("handshake: session keys derived (member->server %s.., server->member %s..)",
             short(k_ms), short(k_sm))
    return Link(sock, SecureChannel(k_ms, k_sm), "server")


def server_handshake(sock: socket.socket, my_cert: dict, my_key, founder_pub, log,
                     weak: set, expected: Union[str, Callable[[str], bool]] = is_member_name
                     ) -> tuple[Link, str, ec.EllipticCurvePublicKey]:
    """Run the handshake from the server's side. Returns (link, member name, member key)."""
    msg1 = _recv_handshake(sock, "handshake message 1")
    cert = msg1.get("cert")
    ok, reason = check_certificate(cert, founder_pub, expected)
    shown = cert.get("name") if isinstance(cert, dict) else "?"
    if not ok:
        log.info("handshake from %s: %s -> closing", shown, reason)
        raise ChannelError(reason)
    name = cert["name"]
    X_hex = msg1.get("X")
    X = load_point(X_hex)
    y, Y_hex = new_ephemeral()
    if "unsigned-handshake" in weak:
        sig = None
    else:
        sig = sign(my_key, ["hs-server", GROUP, name, X_hex, Y_hex])
    send_json(sock, {"cert": my_cert, "Y": Y_hex, "sig": sig})

    msg3 = _recv_handshake(sock, f"handshake from {name}: message 3 (member rejected our handshake?)")
    member_pub = certificate_public_key(cert)
    if "unsigned-handshake" in weak:
        log.info("handshake from %s: %s, X=%s, WEAK unsigned-handshake: signature NOT checked",
                 name, reason, short(X_hex[2:]))
    else:
        if not verify(member_pub, ["hs-member", GROUP, name, X_hex, Y_hex], msg3.get("sig")):
            log.info("handshake from %s: %s, X=%s, but member signature MISSING or INVALID -> closing",
                     name, reason, short(X_hex[2:]))
            raise ChannelError("member handshake signature missing or invalid")
        log.info("handshake from %s: %s, X=%s, signature OK", name, reason, short(X_hex[2:]))

    shared = y.exchange(ec.ECDH(), X)
    del y
    k_ms, k_sm = derive_directional_keys(shared, name, X_hex, Y_hex)
    if "no-encryption" in weak:
        return Link(sock, None, name), name, member_pub
    return Link(sock, SecureChannel(k_sm, k_ms), name), name, member_pub
