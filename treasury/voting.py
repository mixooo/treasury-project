"""Milestone 3: encrypted yes/no ballots that are added up without being opened.

A ballot encrypts v (1 = yes, 0 = no) under the vault key h, "in the exponent":
    c_1 = g^r,  c_2 = g^v * h^r  mod p      (fresh r for every ballot)
Multiplying ballots adds the votes, because exponents add:
    C_1 = prod c_1 = g^(sum r),  C_2 = prod c_2 = g^(sum v) * h^(sum r)
So (C_1, C_2) encrypts g^T with T = number of yes votes. Three members decrypt
only that total (exactly like opening the vault), and the server finds T by
trying 0, 1, ..., n.
"""
from .config import GROUP
from .group import G, P, hx, random_exponent
from .keys import sign, verify
from .vault import Ciphertext


def encrypt_vote(vote: int, h: int) -> tuple[int, int]:
    if vote not in (0, 1):
        raise ValueError("a vote is 0 (no) or 1 (yes)")
    r = random_exponent()
    return pow(G, r, P), pow(G, vote, P) * pow(h, r, P) % P


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: str, c2: str) -> list:
    """What the member signs: ["ballot", GROUP, name, vote number, c_1, c_2] (hex)."""
    return ["ballot", group, member_name, vote_number, c1, c2]


def sign_ballot(private_key, name: str, vote_number: int, c1: int, c2: int) -> str:
    return sign(private_key, ballot_transcript(GROUP, name, vote_number, hx(c1), hx(c2)))


def verify_ballot(public_key, name: str, vote_number: int, c1: int, c2: int, signature: str) -> bool:
    return verify(public_key, ballot_transcript(GROUP, name, vote_number, hx(c1), hx(c2)), signature)


def multiply_ballots(ballots: list[tuple[int, int]]) -> Ciphertext:
    C1, C2 = 1, 1
    for c1, c2 in ballots:
        C1, C2 = C1 * c1 % P, C2 * c2 % P
    return Ciphertext(C1, C2)


def find_total(g_T: int, n: int):
    """Find T in 0..n with g^T = g_T, or None if no T fits (a wrong decryption)."""
    for T in range(n + 1):
        if pow(G, T, P) == g_T:
            return T
    return None
