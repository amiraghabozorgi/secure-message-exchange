import math
import random
import unittest
from dataclasses import replace
from itertools import combinations
from unittest.mock import Mock, patch

from crypto_lab import SecureCryptoSystem
from crypto_lab.dh import (
    DH_G,
    DH_ORDER,
    DH_P,
    diffie_hellman_exchange,
    encode_share,
    verify_share,
)
from crypto_lab.pki import CertificateAuthority, User
from crypto_lab.rsa import is_prime, sign


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.system = SecureCryptoSystem(random.Random(20260704))
        self.system.initialize_system()
        self.a, self.b, self.ca = self.system.user_a, self.system.user_b, self.system.ca

    def test_certificate_issuance_and_identity(self):
        cert = self.a.certificate
        self.assertEqual(cert.payload(), "A|9727|257")
        self.assertEqual(cert.signature_ca, 21024)
        self.assertTrue(self.ca.verify_certificate(cert, "A"))
        self.assertFalse(self.ca.verify_certificate(cert, "B"))
        self.assertFalse(self.ca.verify_certificate(None, "A"))
        for changes in (dict(user_id="B"), dict(n=cert.n + 1), dict(n=1), dict(n=True),
                        dict(e=3), dict(e=257.0), dict(signature_ca=-1),
                        dict(signature_ca=cert.signature_ca + 1)):
            self.assertFalse(self.ca.verify_certificate(replace(cert, **changes), "A"))

    def test_bad_names_and_missing_keys(self):
        for name in ("", "A|B", "A B", "é", "B\n", None):
            with self.assertRaises(ValueError):
                User(name)
        with self.assertRaises(RuntimeError):
            CertificateAuthority().issue_certificate(self.a)
        with self.assertRaises(RuntimeError):
            CertificateAuthority().verify_certificate(self.a.certificate, "A")
        with self.assertRaises(RuntimeError):
            self.ca.issue_certificate(User("C"))
        self.a.public_key = self.ca.public_key
        with self.assertRaises(ValueError):
            self.ca.issue_certificate(self.a)

    def test_stale_identity_and_substituted_local_key(self):
        self.a.public_key = self.b.public_key
        with self.assertRaisesRegex(RuntimeError, "match"):
            self.system.establish_shared_key()
        self.a.generate_keys(random.Random(4))
        self.assertIsNone(self.a.certificate)
        with self.assertRaises(RuntimeError):
            self.system.establish_shared_key()

    def test_reject_same_peer(self):
        with self.assertRaises(RuntimeError):
            diffie_hellman_exchange(self.a, self.a, self.ca)

    def test_group_order(self):
        self.assertTrue(is_prime(DH_P))
        self.assertEqual(DH_ORDER, 2**3 * 3**2 * 5 * 7 * 13)
        self.assertEqual(pow(DH_G, DH_ORDER, DH_P), 1)
        self.assertEqual(
            [pow(DH_G, DH_ORDER // q, DH_P) for q in (2, 3, 5, 7, 13)],
            [65520, 16673, 50520, 39553, 2145],
        )

    def test_share_domain_and_encoding(self):
        self.assertEqual(encode_share(11), b"\x00\x0b")
        self.assertEqual(encode_share(43931), b"\xab\x9b")
        for value in (0, 1, -1, 17, DH_P - 1, DH_P, DH_P + 11, 11.0, False):
            with self.assertRaises(ValueError):
                encode_share(value)

    def test_invalid_share_signature_stops_exchange(self):
        with patch("crypto_lab.dh.sign", return_value=-1):
            with self.assertRaisesRegex(RuntimeError, "signature"):
                self.system.establish_shared_key()
        self.assertIsNone(self.system.master_key)
        with self.assertRaises(RuntimeError):
            verify_share(121, sign(encode_share(11), self.a.private_key), self.a.public_key)

    def test_retry_trivial_shares_and_secrets(self):
        # The third pair has a*b = 16380, giving the group element -1.
        rng = Mock()
        rng.randrange.side_effect = (32760, 2, 16380, 3, 90, 182, 2, 3)
        exchange = diffie_hellman_exchange(self.a, self.b, self.ca, rng)
        self.assertEqual(rng.randrange.call_count, 8)
        self.assertEqual(exchange.master_key, pow(11, 6, 65521))
        self.assertEqual(exchange.a_public, 121)
        self.assertEqual(exchange.b_public, 1331)
        self.assertNotIn("master_key", repr(exchange))

    def test_bounded_retry(self):
        rng = Mock()
        rng.randrange.return_value = DH_ORDER
        with self.assertRaisesRegex(RuntimeError, "64 attempts"):
            diffie_hellman_exchange(self.a, self.b, self.ca, rng)
        self.assertEqual(rng.randrange.call_count, 128)

    def test_reference_exchange(self):
        self.assertEqual(self.system.establish_shared_key(), 0xD455)
        exchange = self.system.dh_result
        self.assertEqual((exchange.a_public, exchange.b_public), (43931, 10213))
        self.assertEqual((exchange.a_signature, exchange.b_signature), (3879, 15564))
        self.assertEqual(pow(3879, 257, 9727), 48)
        self.assertEqual(pow(15564, 257, 30049), 194)
        for value, order in ((43931, 8190), (10213, 260), (54357, 65)):
            self.assertEqual(pow(value, order, DH_P), 1)
            for q in (2, 3, 5, 7, 13):
                if order % q == 0:
                    self.assertNotEqual(pow(value, order // q, DH_P), 1)
        blocks = self.system.encrypt_from_a("HELLO B")
        self.assertEqual(blocks, (58560, 21463, 44115, 33842))
        self.assertEqual(self.system.decrypt_at_b(blocks), "HELLO B")

    def test_100_sessions_and_six_messages_each(self):
        for seed in range(100):
            system = SecureCryptoSystem(random.Random(seed))
            system.initialize_system()
            moduli = [obj.public_key[0] for obj in (system.ca, system.user_a, system.user_b)]
            for a, b in combinations(moduli, 2):
                self.assertEqual(math.gcd(a, b), 1)
            key = system.establish_shared_key()
            self.assertIn(key, range(2, DH_P - 1))
            self.assertEqual(pow(key, DH_ORDER, DH_P), 1)
            for text in ("", "A", "Hi", "HELLO B", "A\x00B\x00", bytes(range(128)).decode()):
                ciphertext = system.encrypt_from_a(text)
                self.assertEqual(system.decrypt_at_b(ciphertext), text)
                self.assertEqual(system.last_ciphertext, ciphertext)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.system = SecureCryptoSystem(random.Random(42))

    def start(self):
        self.system.initialize_system()
        self.system.establish_shared_key()
        self.system.encrypt_from_a("stored")

    def check_empty_session(self):
        self.assertIsNone(self.system.dh_result)
        self.assertIsNone(self.system.master_key)
        self.assertIsNone(self.system.last_ciphertext)
        with self.assertRaises(RuntimeError):
            self.system.encrypt_from_a("hello")
        with self.assertRaises(RuntimeError):
            self.system.decrypt_at_b((1,))

    def test_order_of_operations(self):
        with self.assertRaises(RuntimeError):
            self.system.establish_shared_key()
        self.check_empty_session()
        self.system.initialize_system()
        self.check_empty_session()

    def test_rekey_and_reinitialization(self):
        self.start()
        self.system.establish_shared_key()
        self.assertIsNone(self.system.last_ciphertext)
        self.assertIsNotNone(self.system.master_key)
        self.system.initialize_system()
        self.check_empty_session()

    def test_failed_exchange_clears_previous_session(self):
        self.start()
        self.system.user_b.certificate = self.system.user_a.certificate
        with self.assertRaises(RuntimeError):
            self.system.establish_shared_key()
        self.check_empty_session()

    def test_failed_initialization_disables_exchange(self):
        self.start()
        with patch.object(CertificateAuthority, "issue_certificate", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.system.initialize_system()
        self.assertFalse(self.system.initialized)
        with self.assertRaises(RuntimeError):
            self.system.establish_shared_key()
        self.check_empty_session()
