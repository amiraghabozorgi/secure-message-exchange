import math
import random
import unittest
from itertools import combinations

from crypto_lab.rsa import (
    MODULI,
    PRIMES,
    PUBLIC_EXPONENT,
    extended_gcd,
    generate_rsa_keys,
    is_prime,
    modular_inverse,
    rsa_decrypt_integer,
    rsa_encrypt_integer,
    sign,
    simple_hash,
    verify,
)


class ArithmeticTests(unittest.TestCase):
    def test_trial_division(self):
        for n in range(-4, 201):
            self.assertEqual(is_prime(n), n >= 2 and all(n % i for i in range(2, n)))
        self.assertEqual(len(PRIMES), 31)
        self.assertEqual((len(MODULI), min(MODULI), max(MODULI)), (465, 3127, 39203))
        with self.assertRaises(TypeError):
            is_prime(17.0)

    def test_bezout_with_signs_and_zero(self):
        for a in range(-15, 16):
            for b in range(-15, 16):
                g, x, y = extended_gcd(a, b)
                self.assertEqual((g, a * x + b * y), (math.gcd(a, b), g))

    def test_invalid_inverses(self):
        for a, modulus in ((6, 9), (0, 3), (2, 1), (2, -3), (3, 0), (3, True)):
            with self.assertRaises(ValueError):
                modular_inverse(a, modulus)
        self.assertEqual(modular_inverse(-3, 11), 7)

    def test_all_prime_pairs_and_digest_representatives(self):
        for p, q in combinations(PRIMES, 2):
            phi = (p - 1) * (q - 1)
            n = p * q
            e = PUBLIC_EXPONENT
            d = modular_inverse(e, phi)
            self.assertEqual(d, pow(e, -1, phi))
            for m in (0, 1, p, q, n - 1):
                self.assertEqual(rsa_decrypt_integer(rsa_encrypt_integer(m, (n, e)), (n, d)), m)
            for digest in range(256):
                data = bytes([digest])
                self.assertTrue(verify(data, sign(data, (n, d)), (n, e)))

    def test_key_generation_and_integer_round_trips(self):
        for seed in range(50):
            public, private = generate_rsa_keys(random.Random(seed))
            n, e = public
            self.assertIn(n, MODULI)
            self.assertEqual(e, 257)
            self.assertEqual(private[0], n)
            for m in (0, 1, 42, 255, n // 2, n - 1):
                self.assertEqual(rsa_decrypt_integer(rsa_encrypt_integer(m, public), private), m)
            self.assertTrue(verify(b"course", sign(b"course", private), public))
        with self.assertRaises(ValueError):
            generate_rsa_keys(avoid=PRIMES)

    def test_rsa_ranges_and_types(self):
        public, private = generate_rsa_keys(random.Random(4))
        for bad in (-1, public[0], 1.0, False, "7", None):
            with self.assertRaises(ValueError):
                rsa_encrypt_integer(bad, public)
            with self.assertRaises(ValueError):
                rsa_decrypt_integer(bad, private)
            self.assertFalse(verify(b"a", bad, public))
        for bad in ((0, 257), (13, 1), (5, 6), (7,), ("7", 3), None):
            self.assertFalse(verify("a", 0, bad))

    def test_hash_encodings(self):
        self.assertEqual(simple_hash("A|9727|257"), 122)
        self.assertEqual(simple_hash("é"), 0xC3 ^ 0xA9)
        self.assertEqual(simple_hash(43931), 0xAB ^ 0x9B)
        self.assertEqual(simple_hash(bytearray([1, 2, 4])), 7)
        self.assertEqual(simple_hash(b""), simple_hash(0))
        with self.assertRaises(ValueError):
            simple_hash(-1)
        for bad in (True, [], 1.5, None):
            with self.assertRaises(TypeError):
                simple_hash(bad)

    def test_xor_collision_is_a_limitation(self):
        public, private = generate_rsa_keys(random.Random(11))
        signature = sign(b"AB", private)
        self.assertTrue(verify(b"BA", signature, public))
        self.assertFalse(verify(b"AC", signature, public))
