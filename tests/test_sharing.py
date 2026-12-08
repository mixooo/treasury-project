"""Milestone 2: Shamir sharing, commitments and Lagrange reconstruction."""
import unittest

from treasury.group import G, P, Q, random_exponent
from treasury.sharing import (evaluate_polynomial, lagrange_coefficient, make_commitments,
                              make_shares, reconstruct_secret, verify_share)


class SharingTests(unittest.TestCase):
    def test_any_t_shares_recover_the_secret(self):
        s = random_exponent()
        _, shares = make_shares(s, t=3, n=5)
        for subset in [(1, 2, 3), (2, 4, 5), (1, 3, 5)]:
            points = {i: shares[i] for i in subset}
            self.assertEqual(reconstruct_secret(points), s % Q)

    def test_t_minus_one_shares_do_not_fix_the_secret(self):
        s = random_exponent()
        _, shares = make_shares(s, t=3, n=5)
        # Two shares "reconstructed" as if t=2 give some value, almost never s.
        guess = reconstruct_secret({1: shares[1], 2: shares[2]})
        self.assertNotEqual(guess, s % Q)

    def test_share_check_accepts_good_and_rejects_tampered(self):
        s = random_exponent()
        coeffs, shares = make_shares(s, t=3, n=5)
        commitments = make_commitments(coeffs)
        for i in range(1, 6):
            self.assertTrue(verify_share(shares[i], i, commitments))
        self.assertFalse(verify_share((shares[3] + 1) % Q, 3, commitments))

    def test_commitment_zero_is_public_key(self):
        s = random_exponent()
        coeffs, _ = make_shares(s, t=3, n=5)
        self.assertEqual(make_commitments(coeffs)[0], pow(G, s % Q, P))

    def test_lagrange_interpolates_f_at_zero(self):
        coeffs = [random_exponent() for _ in range(3)]
        S = [2, 3, 5]
        total = sum(evaluate_polynomial(coeffs, i) * lagrange_coefficient(i, S) for i in S) % Q
        self.assertEqual(total, coeffs[0])

    def test_arbitrary_t_and_n(self):
        s = random_exponent()
        _, shares = make_shares(s, t=4, n=6)
        self.assertEqual(reconstruct_secret({i: shares[i] for i in (1, 2, 4, 6)}), s % Q)


if __name__ == "__main__":
    unittest.main()
