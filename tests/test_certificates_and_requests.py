"""Milestone 1: certificates, the channel counters, and signed requests."""
import unittest

from treasury.certificates import check_certificate, create_certificate
from treasury.channel import ChannelError, SecureChannel
from treasury.config import CERT_EXPIRES, GROUP
from treasury.keys import generate_keypair, public_key_to_pem
from treasury.requests import check_request, sign_request


def _cert(founder, name, key=None, group=GROUP, expires=CERT_EXPIRES):
    key = key or generate_keypair()
    return create_certificate(founder, name, public_key_to_pem(key.public_key()), expires, group).to_dict()


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_keypair()

    def test_good_certificate_accepts(self):
        ok, _ = check_certificate(_cert(self.founder, "M1"), self.founder.public_key(), "M1")
        self.assertTrue(ok)

    def test_other_signer_rejected(self):
        cert = _cert(generate_keypair(), "M1")  # signed by someone else
        ok, reason = check_certificate(cert, self.founder.public_key(), "M1")
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_other_group_rejected(self):
        cert = _cert(self.founder, "M1", group="99-88-77")
        ok, reason = check_certificate(cert, self.founder.public_key(), "M1")
        self.assertFalse(ok)
        self.assertIn("group", reason)

    def test_wrong_name_rejected(self):
        cert = _cert(self.founder, "M2")
        ok, reason = check_certificate(cert, self.founder.public_key(), "M1")
        self.assertFalse(ok)
        self.assertIn("name", reason)

    def test_expired_rejected(self):
        cert = _cert(self.founder, "M1", expires="2000-01-01")
        ok, reason = check_certificate(cert, self.founder.public_key(), "M1")
        self.assertFalse(ok)
        self.assertIn("expired", reason)


class ChannelCounterTests(unittest.TestCase):
    def _pair(self):
        k1, k2 = b"\x01" * 32, b"\x02" * 32
        return SecureChannel(k1, k2), SecureChannel(k2, k1)

    def test_round_trip(self):
        a, b = self._pair()
        frame = a.encrypt(b"hello")
        self.assertEqual(b.decrypt(frame), b"hello")

    def test_replayed_frame_rejected(self):
        a, b = self._pair()
        frame = a.encrypt(b"first")
        b.decrypt(frame)
        with self.assertRaises(ChannelError):
            b.decrypt(frame)  # same counter again

    def test_tampered_frame_rejected(self):
        a, b = self._pair()
        frame = bytearray(a.encrypt(b"money"))
        frame[-1] ^= 0x01
        with self.assertRaises(ChannelError):
            b.decrypt(bytes(frame))

    def test_counter_increments_each_direction(self):
        a, b = self._pair()
        for i in range(3):
            self.assertEqual(b.decrypt(a.encrypt(bytes([i]))), bytes([i]))
        self.assertEqual(a.send_counter, 3)


class RequestTests(unittest.TestCase):
    def test_signed_request_accepts_and_increments(self):
        key = generate_keypair()
        req = sign_request(key, "M1", 5, "spend", {"amount": 50, "reason": "pizza"})
        ok, _ = check_request(key.public_key(), "M1", req, last_sequence=4)
        self.assertTrue(ok)

    def test_lower_seq_rejected_as_replay(self):
        key = generate_keypair()
        req = sign_request(key, "M1", 3, "spend", {"amount": 50, "reason": "pizza"})
        ok, reason = check_request(key.public_key(), "M1", req, last_sequence=3)
        self.assertFalse(ok)
        self.assertIn("replay", reason)

    def test_tampered_body_rejected(self):
        key = generate_keypair()
        req = sign_request(key, "M1", 1, "spend", {"amount": 50, "reason": "pizza"})
        req["body"]["amount"] = 5000
        ok, reason = check_request(key.public_key(), "M1", req, last_sequence=0)
        self.assertFalse(ok)
        self.assertIn("signature", reason)


if __name__ == "__main__":
    unittest.main()
