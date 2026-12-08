"""Milestone 2: verifiable decryption shares and threshold ElGamal decryption.

The vault (and, in Milestone 3, the vote total) is an ElGamal ciphertext
(c_1, c_2) = (g^r, m * h^r) under h = g^s. Nobody knows s, so:

* Member i sends d_i = c_1^{s_i}: a partial decryption, never its share.
* With it, a Chaum-Pedersen proof that d_i and h_i = g^{s_i} use the same
  exponent s_i: random w, T_1 = g^w, T_2 = c_1^w,
  e = H("dec", i, c_1, h_i, d_i, T_1, T_2), z = w + e*s_i mod q.
* The server accepts d_i only if g^z = T_1 * h_i^e and c_1^z = T_2 * d_i^e.
* With t accepted shares it computes D = prod d_i^{lambda_i} = c_1^s = h^r
  (Lagrange interpolation in the exponent) and m = c_2 * D^{-1} mod p.

Without the proof (A5, --weak no-proof) a member can send d_i * g, the result
is wrong, and nobody can tell which member cheated.
"""
from .group import G, P, Q, Hq, is_group_element, random_exponent
from .sharing import lagrange_coefficient


def decryption_proof_hash(i: int, c1: int, h_i: int, d_i: int, T1: int, T2: int) -> int:
    return Hq("dec", i, c1, h_i, d_i, T1, T2)


def make_decryption_share(share: int, member_index: int, c1: int, h_i: int) -> dict:
    """d_i = c1^{s_i} plus the Chaum-Pedersen proof (T1, T2, z)."""
    d_i = pow(c1, share, P)
    w = random_exponent()
    T1, T2 = pow(G, w, P), pow(c1, w, P)
    e = decryption_proof_hash(member_index, c1, h_i, d_i, T1, T2)
    z = (w + e * share) % Q
    return {"i": member_index, "d": d_i, "T1": T1, "T2": T2, "z": z, "e": e}


def verify_decryption_share(i: int, c1: int, h_i: int, d_i: int,
                            T1: int, T2: int, z: int) -> tuple[bool, int]:
    """Check both proof equations. Returns (ok, e)."""
    if not all(is_group_element(v) for v in (d_i, T1, T2)):
        return False, 0
    if not isinstance(z, int) or not 0 <= z < Q:
        return False, 0
    e = decryption_proof_hash(i, c1, h_i, d_i, T1, T2)
    ok1 = pow(G, z, P) == T1 * pow(h_i, e, P) % P
    ok2 = pow(c1, z, P) == T2 * pow(d_i, e, P) % P
    return ok1 and ok2, e


def combine_decryption_shares(shares: dict[int, int]) -> tuple[int, dict[int, int]]:
    """D = product of d_i^{lambda_i} mod p over the selected set S. Returns (D, lambdas)."""
    S = sorted(shares)
    lambdas = {i: lagrange_coefficient(i, S, Q) for i in S}
    D = 1
    for i in S:
        D = D * pow(shares[i], lambdas[i], P) % P
    return D, lambdas


def elgamal_decrypt(c2: int, D: int) -> int:
    """m = c2 * D^{-1} mod p."""
    return c2 * pow(D, -1, P) % P
