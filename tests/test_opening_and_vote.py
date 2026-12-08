"""Milestone 2 threshold decryption and Milestone 3 homomorphic tally."""
import unittest

from treasury.group import G, P, Q, random_exponent
from treasury.opening import (combine_decryption_shares, elgamal_decrypt, make_decryption_share,
                              verify_decryption_share)
from treasury.sharing import make_commitments, make_shares, verification_key
from treasury.vault import elgamal_encrypt, file_key_from_element, lock_vault, unlock_vault
from treasury.voting import encrypt_vote, find_total, multiply_ballots


def _setup(t=3, n=5):
    s = random_exponent()
    coeffs, shares = make_shares(s, t, n)
    commitments = make_commitments(coeffs)
    return s, shares, commitments, commitments[0]  # h = C0 = g^s


class ThresholdDecryptionTests(unittest.TestCase):
    def test_threshold_decrypt_recovers_message(self):
        s, shares, commitments, h = _setup()
        m = pow(G, random_exponent(), P)
        ct = elgamal_encrypt(m, h)
        collected = {}
        for i in (1, 3, 5):
            h_i = verification_key(i, commitments)
            share = make_decryption_share(shares[i], i, ct.c1, h_i)
            ok, _ = verify_decryption_share(i, ct.c1, h_i, share["d"], share["T1"], share["T2"], share["z"])
            self.assertTrue(ok)
            collected[i] = share["d"]
        D, _ = combine_decryption_shares(collected)
        self.assertEqual(elgamal_decrypt(ct.c2, D), m)

    def test_cheating_share_fails_proof(self):
        # A5: a member sends d_i * g instead of d_i. The proof must reject it.
        _, shares, commitments, h = _setup()
        ct = elgamal_encrypt(pow(G, 7, P), h)
        i = 3
        h_i = verification_key(i, commitments)
        share = make_decryption_share(shares[i], i, ct.c1, h_i)
        cheated = share["d"] * G % P
        ok, _ = verify_decryption_share(i, ct.c1, h_i, cheated, share["T1"], share["T2"], share["z"])
        self.assertFalse(ok)

    def test_vault_round_trip(self):
        _, shares, commitments, h = _setup()
        ct, nonce, encrypted = lock_vault(b"top secret treasure", h)
        collected = {i: make_decryption_share(shares[i], i, ct.c1, verification_key(i, commitments))["d"]
                     for i in (2, 4, 5)}
        D, _ = combine_decryption_shares(collected)
        m = elgamal_decrypt(ct.c2, D)
        self.assertEqual(unlock_vault(m, nonce, encrypted), b"top secret treasure")


class VoteTests(unittest.TestCase):
    def test_multiplying_ballots_adds_votes(self):
        _, shares, commitments, h = _setup()
        votes = [1, 1, 0, 1, 0]  # 3 yes
        ballots = [encrypt_vote(v, h) for v in votes]
        C = multiply_ballots(ballots)
        collected = {i: make_decryption_share(shares[i], i, C.c1, verification_key(i, commitments))["d"]
                     for i in (1, 3, 5)}
        D, _ = combine_decryption_shares(collected)
        g_T = elgamal_decrypt(C.c2, D)
        self.assertEqual(find_total(g_T, 5), sum(votes))

    def test_all_no_votes_total_zero(self):
        _, shares, commitments, h = _setup()
        ballots = [encrypt_vote(0, h) for _ in range(5)]
        C = multiply_ballots(ballots)
        collected = {i: make_decryption_share(shares[i], i, C.c1, verification_key(i, commitments))["d"]
                     for i in (1, 2, 3)}
        D, _ = combine_decryption_shares(collected)
        self.assertEqual(find_total(elgamal_decrypt(C.c2, D), 5), 0)


if __name__ == "__main__":
    unittest.main()
