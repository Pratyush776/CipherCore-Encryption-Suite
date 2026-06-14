"""
test_encryptor.py — Unit tests for all encryption algorithms
Run: python -m pytest test_encryptor.py -v
  or: python test_encryptor.py
"""

import unittest
import json

from encryptor import (
    aes_encrypt, aes_decrypt,
    des_encrypt, des_decrypt,
    rsa_generate_keys, rsa_encrypt, rsa_decrypt,
    hybrid_encrypt, hybrid_decrypt,
)


class TestAES(unittest.TestCase):
    """AES-256-CBC encrypt / decrypt round-trip tests."""

    def setUp(self):
        self.password  = "StrongPass@2024"
        self.plaintext = "Hello, AES-256! This is a secret message."

    def test_encrypt_returns_dict_with_required_keys(self):
        result = aes_encrypt(self.plaintext, self.password)
        self.assertIn("algorithm",   result)
        self.assertIn("iv",          result)
        self.assertIn("ciphertext",  result)

    def test_algorithm_label(self):
        result = aes_encrypt(self.plaintext, self.password)
        self.assertEqual(result["algorithm"], "AES-256-CBC")

    def test_round_trip(self):
        payload    = aes_encrypt(self.plaintext, self.password)
        decrypted  = aes_decrypt(payload, self.password)
        self.assertEqual(decrypted, self.plaintext)

    def test_wrong_password_fails(self):
        payload = aes_encrypt(self.plaintext, self.password)
        with self.assertRaises(Exception):
            aes_decrypt(payload, "WrongPassword!")

    def test_different_iv_each_time(self):
        p1 = aes_encrypt(self.plaintext, self.password)
        p2 = aes_encrypt(self.plaintext, self.password)
        self.assertNotEqual(p1["iv"], p2["iv"])          # IV must be random
        self.assertNotEqual(p1["ciphertext"], p2["ciphertext"])

    def test_empty_string(self):
        payload   = aes_encrypt("", self.password)
        decrypted = aes_decrypt(payload, self.password)
        self.assertEqual(decrypted, "")

    def test_unicode_text(self):
        text      = "Héllo wörld — 中文 — مرحبا 🔐"
        payload   = aes_encrypt(text, self.password)
        decrypted = aes_decrypt(payload, self.password)
        self.assertEqual(decrypted, text)

    def test_long_text(self):
        text      = "A" * 10_000
        payload   = aes_encrypt(text, self.password)
        decrypted = aes_decrypt(payload, self.password)
        self.assertEqual(decrypted, text)


class TestDES(unittest.TestCase):
    """DES-CBC encrypt / decrypt round-trip tests."""

    def setUp(self):
        self.password  = "legacy99"
        self.plaintext = "DES test message"

    def test_encrypt_returns_required_keys(self):
        result = des_encrypt(self.plaintext, self.password)
        self.assertIn("algorithm",  result)
        self.assertIn("iv",         result)
        self.assertIn("ciphertext", result)

    def test_algorithm_label(self):
        result = des_encrypt(self.plaintext, self.password)
        self.assertEqual(result["algorithm"], "DES-CBC")

    def test_round_trip(self):
        payload   = des_encrypt(self.plaintext, self.password)
        decrypted = des_decrypt(payload, self.password)
        self.assertEqual(decrypted, self.plaintext)

    def test_wrong_password_fails(self):
        payload = des_encrypt(self.plaintext, self.password)
        with self.assertRaises(Exception):
            des_decrypt(payload, "wrong")

    def test_random_iv(self):
        p1 = des_encrypt(self.plaintext, self.password)
        p2 = des_encrypt(self.plaintext, self.password)
        self.assertNotEqual(p1["iv"], p2["iv"])


class TestRSA(unittest.TestCase):
    """RSA-2048 key generation, encrypt/decrypt tests."""

    @classmethod
    def setUpClass(cls):
        """Generate RSA keys once for all tests in this class."""
        cls.pub, cls.priv = rsa_generate_keys(1024)   # 1024 for speed in tests

    def test_key_generation_returns_two_keys(self):
        self.assertIsNotNone(self.pub)
        self.assertIsNotNone(self.priv)

    def test_encrypt_returns_dict(self):
        result = rsa_encrypt("secret", self.pub)
        self.assertIn("algorithm",  result)
        self.assertIn("ciphertext", result)

    def test_algorithm_label(self):
        result = rsa_encrypt("test", self.pub)
        self.assertEqual(result["algorithm"], "RSA-2048-OAEP")

    def test_round_trip(self):
        text      = "RSA round-trip test"
        payload   = rsa_encrypt(text, self.pub)
        decrypted = rsa_decrypt(payload, self.priv)
        self.assertEqual(decrypted, text)

    def test_wrong_key_fails(self):
        _, other_priv = rsa_generate_keys(1024)
        payload = rsa_encrypt("secret", self.pub)
        with self.assertRaises(Exception):
            rsa_decrypt(payload, other_priv)

    def test_different_ciphertexts_same_plaintext(self):
        # RSA-OAEP uses random padding — same plaintext gives different ciphertexts
        p1 = rsa_encrypt("hello", self.pub)
        p2 = rsa_encrypt("hello", self.pub)
        self.assertNotEqual(p1["ciphertext"], p2["ciphertext"])


class TestHybrid(unittest.TestCase):
    """Hybrid RSA+AES encrypt/decrypt tests."""

    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = rsa_generate_keys(1024)

    def test_encrypt_returns_required_keys(self):
        result = hybrid_encrypt("test", self.pub)
        self.assertIn("enc_session_key", result)
        self.assertIn("iv",              result)
        self.assertIn("ciphertext",      result)

    def test_algorithm_label(self):
        result = hybrid_encrypt("test", self.pub)
        self.assertEqual(result["algorithm"], "RSA+AES Hybrid")

    def test_round_trip_short(self):
        text      = "Short hybrid message."
        payload   = hybrid_encrypt(text, self.pub)
        decrypted = hybrid_decrypt(payload, self.priv)
        self.assertEqual(decrypted, text)

    def test_round_trip_long(self):
        text      = "B" * 50_000        # 50 KB — RSA alone can't handle this
        payload   = hybrid_encrypt(text, self.pub)
        decrypted = hybrid_decrypt(payload, self.priv)
        self.assertEqual(decrypted, text)

    def test_wrong_key_fails(self):
        _, other_priv = rsa_generate_keys(1024)
        payload = hybrid_encrypt("secret", self.pub)
        with self.assertRaises(Exception):
            hybrid_decrypt(payload, other_priv)


class TestJSONSerializable(unittest.TestCase):
    """Ensure all payloads are JSON-serializable (important for real use)."""

    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = rsa_generate_keys(1024)

    def test_aes_payload_json(self):
        p = aes_encrypt("test", "pw")
        self.assertIsInstance(json.dumps(p), str)

    def test_des_payload_json(self):
        p = des_encrypt("test", "pw")
        self.assertIsInstance(json.dumps(p), str)

    def test_rsa_payload_json(self):
        p = rsa_encrypt("test", self.pub)
        self.assertIsInstance(json.dumps(p), str)

    def test_hybrid_payload_json(self):
        p = hybrid_encrypt("test", self.pub)
        self.assertIsInstance(json.dumps(p), str)


if __name__ == "__main__":
    unittest.main(verbosity=2)
