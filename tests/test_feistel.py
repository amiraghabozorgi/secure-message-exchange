import unittest
from collections import Counter
from unittest.mock import patch

from crypto_lab.feistel import (
    add_iso7816_padding,
    decrypt_message,
    derive_round_keys,
    encrypt_message,
    feistel_decrypt,
    feistel_encrypt,
    feistel_function,
    message_to_plain_blocks,
    parse_ciphertext_blocks,
    permute_byte,
    remove_iso7816_padding,
)


class FeistelTests(unittest.TestCase):
    def test_round_function_against_bit_strings(self):
        substitution = "c56b90ad3ef84712"
        for value in range(256):
            hi, lo = f"{value:02x}"
            pair = substitution[int(hi, 16)] + substitution[int(lo, 16)]
            bits = f"{int(pair, 16):08b}"
            expected = int("".join(bits[i] for i in (0, 4, 2, 6, 1, 5, 3, 7)), 2)
            for key in range(256):
                self.assertEqual(feistel_function(value ^ key, key), expected)

    def test_first_block_trace(self):
        keys = derive_round_keys(0xD455)
        self.assertEqual(keys, (0x88, 0x44, 0x22, 0x91))
        left, right = 0x48, 0x45
        for key, state in zip(keys, (0x4555, 0x554A, 0x4AE4, 0xE4C0)):
            left, right = right, left ^ feistel_function(right, key)
            self.assertEqual(left * 256 + right, state)
        self.assertEqual(feistel_encrypt(0x4845, 0xD455), 0xE4C0)
        self.assertEqual(feistel_decrypt(0xE4C0, 0xD455), 0x4845)

    def test_schedule_multiplicities(self):
        counts = Counter(derive_round_keys(k) for k in range(65536))
        self.assertEqual(len(counts), 2048)
        self.assertEqual(set(counts.values()), {32})
        for key in (0, 1, 0xFFFF):
            self.assertEqual(derive_round_keys(key), (0, 0, 0, 0))

    def test_all_blocks_under_seven_keys(self):
        keys = (0, 1, 0x1234, 0xD455, 0xFFFF, 0x8000, 0xBEEF)
        self.assertEqual(len(set(map(derive_round_keys, keys))), 5)
        for key in keys:
            with self.subTest(key=hex(key)):
                for block in range(65536):
                    self.assertEqual(feistel_decrypt(feistel_encrypt(block, key), key), block)

    def test_limits(self):
        for value in (-1, 65536, 1.0, True, "0"):
            for fn in (feistel_encrypt, feistel_decrypt):
                with self.assertRaises(ValueError):
                    fn(value, 0)
                with self.assertRaises(ValueError):
                    fn(0, value)
        for value in (-1, 256, False):
            with self.assertRaises(ValueError):
                permute_byte(value)
            with self.assertRaises(ValueError):
                feistel_function(value, 0)
            with self.assertRaises(ValueError):
                feistel_function(0, value)

    def test_key_expansion_once_per_message_per_direction(self):
        with patch("crypto_lab.feistel.derive_round_keys", wraps=derive_round_keys) as derive:
            blocks = encrypt_message("AB" * 1000, 42)
            self.assertEqual(derive.call_count, 1)
            self.assertEqual(decrypt_message(blocks, 42), "AB" * 1000)
            self.assertEqual(derive.call_count, 2)

    def test_independent_blocks_do_not_detect_reordering(self):
        a, b, c, pad = encrypt_message("ABCDAB", 123)
        self.assertEqual(a, c)
        self.assertEqual(decrypt_message((b, a, c, pad), 123), "CDABAB")


class FramingTests(unittest.TestCase):
    def test_padding_examples(self):
        self.assertEqual(message_to_plain_blocks(""), (b"\x80\x00", (32768,)))
        self.assertEqual(message_to_plain_blocks("H"), (b"H\x80", (0x4880,)))
        self.assertEqual(message_to_plain_blocks("Hi"), (b"Hi\x80\x00", (0x4869, 0x8000)))
        self.assertEqual(message_to_plain_blocks("HELLO B")[1], (18501, 19532, 20256, 17024))

    def test_padding_round_trip_for_binary_tails(self):
        for size in (1, 2, 8, 16):
            for length in range(33):
                for byte in (0, 128, 255):
                    data = bytes([byte]) * length
                    padded = add_iso7816_padding(data, size)
                    self.assertEqual(len(padded), (length // size + 1) * size)
                    self.assertEqual(remove_iso7816_padding(padded, size), data)

    def test_malformed_padding(self):
        for bad in (b"", b"\x80", b"AA", b"\0\0", b"A\x80\0\0", b"\x80\x01"):
            with self.assertRaises(ValueError):
                remove_iso7816_padding(bad)
        for fn in (add_iso7816_padding, remove_iso7816_padding):
            for size in (0, -1, False, 2.5):
                with self.assertRaises(ValueError):
                    fn(b"AA", size)
            with self.assertRaises(TypeError):
                fn("AB")

    def test_message_rejections(self):
        for bad in ("ß", "سلام", None, b"abc"):
            with self.assertRaises(ValueError):
                encrypt_message(bad, 0)
        for blocks in ([], (False,), (-1,), (65536,), b"12", "23", None):
            with self.assertRaises(ValueError):
                decrypt_message(blocks, 0)
        with self.assertRaisesRegex(ValueError, "ASCII"):
            decrypt_message([feistel_encrypt(0xFF80, 42)], 42)
        with self.assertRaisesRegex(ValueError, "marker"):
            decrypt_message([feistel_encrypt(b, 42) for b in (0x4180, 0)], 42)

    def test_ciphertext_parser(self):
        self.assertEqual(parse_ciphertext_blocks(" 0, 00042,65535 "), (0, 42, 65535))
        for bad in ("", " ", ",1", "1,", "1,,2", "+2", "-1", "۶", "1.0", "0x0",
                    "65536", "000000", "9" * 10000, None):
            with self.assertRaises(ValueError):
                parse_ciphertext_blocks(bad)
