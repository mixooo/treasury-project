"""Milestone 2: the vault, an encrypted file whose key nobody holds.

The founder picks a random u and sets m = g^u mod p. With a fresh r:
    c_1 = g^r,  c_2 = m * h^r mod p          (ElGamal under h = g^s)
The file is encrypted with AES-256-GCM under a key derived from m with HKDF.
To open the vault the server needs m, which it can only get from t members'
decryption shares (see opening.py).
"""
import secrets
from typing import NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP
from .group import G, P, random_exponent

ELEMENT_BYTES = (P.bit_length() + 7) // 8  # 256 bytes for a 2048-bit p


class Ciphertext(NamedTuple):
    c1: int
    c2: int


def elgamal_encrypt(m: int, h: int) -> Ciphertext:
    r = random_exponent()
    return Ciphertext(pow(G, r, P), m * pow(h, r, P) % P)


def file_key_from_element(m: int) -> bytes:
    """HKDF-SHA256 of the group element m -> 32-byte AES key for the vault file."""
    info = ("ICS505|" + GROUP + "|vault").encode("utf-8")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(
        m.to_bytes(ELEMENT_BYTES, "big"))


def lock_vault(plaintext: bytes, h: int) -> tuple[Ciphertext, bytes, bytes]:
    """Returns (c1, c2), nonce, AES-GCM ciphertext. u, m and r stay local and are discarded."""
    u = random_exponent()
    m = pow(G, u, P)
    ct = elgamal_encrypt(m, h)
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(file_key_from_element(m)).encrypt(nonce, plaintext, GROUP.encode("utf-8"))
    del u, m
    return ct, nonce, encrypted


def unlock_vault(m: int, nonce: bytes, encrypted: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if m is wrong."""
    return AESGCM(file_key_from_element(m)).decrypt(nonce, encrypted, GROUP.encode("utf-8"))
