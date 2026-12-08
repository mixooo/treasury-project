"""Milestone 1: zero-knowledge login (a Schnorr proof of knowledge of x_M).

Registration: the member picks a login secret x_M in Z_q (separate from its
ECDSA key) and sends X_M = g^x_M mod p to the server once.

Interactive login:
  member: fresh k, R = g^k            -> R
  server: random 128-bit challenge e  -> e
  member: z = k + e*x_M mod q         -> z
  server: accept if g^z = R * X_M^e mod p

Why it works: g^z = g^(k + e*x_M) = g^k * (g^x_M)^e = R * X_M^e.
Why it is zero-knowledge: z is masked by the random k, which the server never sees.

Non-interactive login (Fiat-Shamir): the server sends a fresh 128-bit N; the
member computes e = H("login", name, X_M, R, N) itself and sends (R, z). The
server recomputes e and accepts each N only once. With --weak no-nonce, N is
left out of the hash, so a recorded (R, z) can be replayed (attack A4).
"""
import secrets

from .group import G, P, Q, Hq, is_group_element, random_exponent

CHALLENGE_BITS = 128


def register_login_secret() -> tuple[int, int]:
    """Return (secret x_M, public X_M = g^x_M mod p)."""
    x_M = random_exponent()
    return x_M, pow(G, x_M, P)


def new_commitment() -> tuple[int, int]:
    """Fresh k and R = g^k mod p. A new k for every login, never reused."""
    k = random_exponent()
    return k, pow(G, k, P)


def new_challenge() -> int:
    """The server's random 128-bit challenge e (or nonce N)."""
    return secrets.randbits(CHALLENGE_BITS)


def respond(k: int, e: int, x_M: int) -> int:
    """z = k + e * x_M mod q."""
    return (k + e * x_M) % Q


def verify_schnorr(R: int, z: int, e: int, X_M: int) -> bool:
    """Check R is a group element and g^z = R * X_M^e mod p."""
    if not is_group_element(R) or not is_group_element(X_M):
        return False
    if not isinstance(z, int) or not 0 <= z < Q:
        return False
    return pow(G, z, P) == (R * pow(X_M, e, P)) % P


def login_hash(name: str, X_M: int, R: int, N: int, weak_no_nonce: bool = False) -> int:
    """e = H("login", name, X_M, R, N). The weakened A4 version leaves N out."""
    if weak_no_nonce:
        return Hq("login", name, X_M, R)
    return Hq("login", name, X_M, R, N)


def make_noninteractive_proof(name: str, x_M: int, X_M: int, N: int,
                              weak_no_nonce: bool = False) -> tuple[int, int, int]:
    """Return (R, e, z) for the non-interactive login."""
    k, R = new_commitment()
    e = login_hash(name, X_M, R, N, weak_no_nonce)
    return R, e, respond(k, e, x_M)
