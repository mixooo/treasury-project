"""Milestone 2: Shamir secret sharing with Feldman commitments.

The founder hides the secret s as f(0) of a random polynomial of degree t-1:
    f(x) = s + a_1 x + ... + a_{t-1} x^{t-1}  mod q
Member i gets the share s_i = f(i). Any t points fix the polynomial (so t
shares determine s); t-1 points fit every possible s equally well (so they
reveal nothing).

Commitments C_j = g^{a_j} (with a_0 = s) let everyone check a share without
learning it:  h_i = prod_j C_j^(i^j) = g^f(i), so a share is good iff g^s_i = h_i.
The vault's public key is h = C_0 = g^s.
"""
from .group import G, P, Q, random_exponent


def evaluate_polynomial(coefficients: list[int], x: int, q: int = Q) -> int:
    """f(x) = a0 + a1*x + ... mod q, by Horner's method."""
    result = 0
    for a in reversed(coefficients):
        result = (result * x + a) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int = Q) -> tuple[list[int], dict[int, int]]:
    """Random degree-(t-1) polynomial with f(0) = secret. Returns (coefficients, {i: s_i})."""
    if not 1 <= t <= n:
        raise ValueError("require 1 <= t <= n")
    coefficients = [secret % q] + [random_exponent() for _ in range(t - 1)]
    shares = {i: evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)}
    return coefficients, shares


def make_commitments(coefficients: list[int]) -> list[int]:
    """C_j = g^{a_j} mod p. C_0 = g^s is the vault's public key h."""
    return [pow(G, a, P) for a in coefficients]


def verification_key(member_index: int, commitments: list[int]) -> int:
    """h_i = C_0 * C_1^i * C_2^(i^2) * ... mod p  (= g^{s_i} for an honest share)."""
    h_i = 1
    for j, C_j in enumerate(commitments):
        h_i = h_i * pow(C_j, pow(member_index, j, Q), P) % P
    return h_i


def verify_share(share: int, member_index: int, commitments: list[int]) -> bool:
    """The member's share check: g^{s_i} == h_i."""
    return pow(G, share, P) == verification_key(member_index, commitments)


def lagrange_coefficient(i: int, selected_indices: list[int], q: int = Q) -> int:
    """lambda_i = product over j in S, j != i, of j * (j - i)^(-1) mod q.
    With these, sum_i lambda_i * f(i) = f(0) for any polynomial of degree < |S|."""
    result = 1
    for j in selected_indices:
        if j != i:
            result = result * j * pow(j - i, -1, q) % q
    return result


def reconstruct_secret(points: dict[int, int], q: int = Q) -> int:
    """Only used in the tests, to show t shares really determine s.
    The real system never does this: it combines in the exponent instead."""
    S = list(points)
    return sum(points[i] * lagrange_coefficient(i, S, q) for i in S) % q
