"""The 2048-bit group used by the login (M1), the treasury key (M2) and the vote (M3).

p is the 2048-bit MODP prime of RFC 3526, group 14. q = (p - 1) / 2 is also
prime, and g = 4 generates the subgroup of order q.

* Secret exponents (x_M, k, s, s_i, r, w, ...) are numbers modulo q.
* Public group elements (X_M, R, h, d_i, c_1, ...) are numbers modulo p.
* Security rests on the discrete logarithm problem: computing g^x mod p is
  fast, but finding x from g^x is practically impossible.
"""
import secrets

from .encoding import H as _project_hash

# RFC 3526, section 3: "2048-bit MODP Group" (group 14).
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 4


def random_exponent() -> int:
    """A fresh secret exponent in 1..q-1, from the secrets module (never random)."""
    return secrets.randbelow(Q - 1) + 1


def is_group_element(u) -> bool:
    """Overview rule: accept a received element u only if 1 < u < p and u^q mod p = 1."""
    return isinstance(u, int) and 1 < u < P and pow(u, Q, P) == 1


def require_element(u: int, what: str) -> int:
    if not is_group_element(u):
        raise ValueError(f"{what} is not a valid group element")
    return u


def require_exponent(z: int, what: str) -> int:
    if not isinstance(z, int) or not 0 <= z < Q:
        raise ValueError(f"{what} is not a number modulo q")
    return z


def hx(value: int) -> str:
    """Large numbers are sent as lowercase hex strings."""
    return format(value, "x")


def unhx(text) -> int:
    if not isinstance(text, str) or not text or any(c not in "0123456789abcdef" for c in text):
        raise ValueError(f"expected a lowercase hex string, got {str(text)[:20]!r}")
    return int(text, 16)


def short(value) -> str:
    """First 8 hex digits, for the logs (enough for the examiner to follow the maths)."""
    if isinstance(value, int):
        return format(value, "x")[:8]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()[:8]
    return str(value)[:8]


def Hq(label: str, *values) -> int:
    """The project's proof-challenge hash H(label, *values) mod q (see encoding.H)."""
    return _project_hash(label, *values, q=Q)
