"""The 2048-bit group: p and q prime, g of order q, element validation."""
import secrets
import unittest

from treasury.group import G, P, Q, is_group_element


def _miller_rabin(n: int, rounds: int = 20) -> bool:
    if n < 2:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


class GroupTests(unittest.TestCase):
    def test_p_is_2048_bit_prime(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertTrue(_miller_rabin(P))

    def test_q_is_prime_and_safe(self):
        self.assertEqual(Q, (P - 1) // 2)
        self.assertTrue(_miller_rabin(Q))

    def test_g_generates_order_q_subgroup(self):
        self.assertEqual(pow(G, Q, P), 1)
        self.assertTrue(is_group_element(pow(G, 12345, P)))

    def test_element_validation_rejects_bad_values(self):
        self.assertFalse(is_group_element(1))
        self.assertFalse(is_group_element(P))
        self.assertFalse(is_group_element(P - 1))  # order 2, not in the q-subgroup
        self.assertFalse(is_group_element("deadbeef"))


if __name__ == "__main__":
    unittest.main()
