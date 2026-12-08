"""P-256 keys and ECDSA signatures (all from the `cryptography` package).

Every signature in the project is ECDSA-SHA256 over the canonical JSON bytes of
a value (Overview, "Encoding and hashing"), sent as the hex of its DER encoding.
"""
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json


def generate_keypair() -> ec.EllipticCurvePrivateKey:
    """A fresh P-256 private key; its public key is .public_key()."""
    return ec.generate_private_key(ec.SECP256R1())


def private_key_to_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def public_key_to_pem(key: ec.EllipticCurvePublicKey) -> str:
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def public_key_from_pem(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("not a P-256 public key")
    return key


def save_private_key(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(private_key_to_pem(key))


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    return public_key_from_pem(Path(path).read_text(encoding="ascii"))


def sign(private_key: ec.EllipticCurvePrivateKey, value) -> str:
    """ECDSA signature on canonical_json(value), as hex. A fresh random nonce every time."""
    return private_key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def verify(public_key: ec.EllipticCurvePublicKey, value, signature_hex) -> bool:
    """True only if signature_hex is a valid ECDSA signature on canonical_json(value)."""
    if not isinstance(signature_hex, str) or not signature_hex:
        return False
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_json(value),
                          ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False
