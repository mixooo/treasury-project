"""Milestone 1: the Schnorr zero-knowledge login."""
import unittest

from treasury.group import G, P, Q
from treasury.login import (login_hash, make_noninteractive_proof, new_challenge, new_commitment,
                            register_login_secret, respond, verify_schnorr)


class LoginTests(unittest.TestCase):
    def test_interactive_login_accepts_the_real_secret(self):
        x_M, X_M = register_login_secret()
        k, R = new_commitment()
        e = new_challenge()
        z = respond(k, e, x_M)
        self.assertTrue(verify_schnorr(R, z, e, X_M))

    def test_interactive_login_rejects_the_wrong_secret(self):
        _, X_M = register_login_secret()
        k, R = new_commitment()
        e = new_challenge()
        z = respond(k, e, (register_login_secret()[0]))  # someone else's secret
        self.assertFalse(verify_schnorr(R, z, e, X_M))

    def test_noninteractive_login_round_trip(self):
        x_M, X_M = register_login_secret()
        N = new_challenge()
        R, e, z = make_noninteractive_proof("M1", x_M, X_M, N)
        self.assertEqual(e, login_hash("M1", X_M, R, N))
        self.assertTrue(verify_schnorr(R, z, e, X_M))

    def test_challenge_is_128_bits(self):
        self.assertLess(new_challenge(), 1 << 128)

    def test_transcript_leaks_nothing_simulation(self):
        # Anyone can forge a valid-looking transcript without x_M by choosing z
        # and e first and solving for R, which is why a real transcript reveals
        # nothing about x_M (the zero-knowledge / honest-verifier property).
        _, X_M = register_login_secret()
        e = new_challenge()
        z = new_challenge() % Q
        R = pow(G, z, P) * pow(X_M, (-e) % Q, P) % P
        self.assertTrue(verify_schnorr(R, z, e, X_M))


if __name__ == "__main__":
    unittest.main()
