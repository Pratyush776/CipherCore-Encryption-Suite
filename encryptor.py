"""
encryptor.py — Core encryption/decryption engine
Supports: AES-256-CBC, DES-CBC, RSA-2048
Author : Pinnacle Labs Cybersecurity Internship
"""

import os
import base64
import hashlib

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad
import rsa


# ─────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────

def _derive_key(password: str, length: int) -> bytes:
    """Derive a fixed-length key from a password using SHA-256."""
    return hashlib.sha256(password.encode()).digest()[:length]


def _b64enc(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _b64dec(data: str) -> bytes:
    return base64.b64decode(data.encode())


# ─────────────────────────────────────────────
#  AES-256-CBC
# ─────────────────────────────────────────────

def aes_encrypt(plaintext: str, password: str) -> dict:
    """
    Encrypt plaintext using AES-256 in CBC mode.
    Returns a dict with iv and ciphertext (both base64-encoded).
    """
    key = _derive_key(password, 32)           # 256-bit key
    iv  = os.urandom(16)                       # random 128-bit IV
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct_bytes = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    return {
        "algorithm"  : "AES-256-CBC",
        "iv"         : _b64enc(iv),
        "ciphertext" : _b64enc(ct_bytes),
    }


def aes_decrypt(payload: dict, password: str) -> str:
    """Decrypt an AES-256-CBC payload dict back to plaintext."""
    key = _derive_key(password, 32)
    iv  = _b64dec(payload["iv"])
    ct  = _b64dec(payload["ciphertext"])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size).decode()


# ─────────────────────────────────────────────
#  DES-CBC  (56-bit — educational / legacy demo)
# ─────────────────────────────────────────────

def des_encrypt(plaintext: str, password: str) -> dict:
    """
    Encrypt plaintext using DES in CBC mode.
    NOTE: DES is considered insecure today; included for educational comparison.
    """
    key = _derive_key(password, 8)            # 56-bit key (8 bytes)
    iv  = os.urandom(8)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    ct_bytes = cipher.encrypt(pad(plaintext.encode(), DES.block_size))
    return {
        "algorithm"  : "DES-CBC",
        "iv"         : _b64enc(iv),
        "ciphertext" : _b64enc(ct_bytes),
    }


def des_decrypt(payload: dict, password: str) -> str:
    """Decrypt a DES-CBC payload dict back to plaintext."""
    key = _derive_key(password, 8)
    iv  = _b64dec(payload["iv"])
    ct  = _b64dec(payload["ciphertext"])
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), DES.block_size).decode()


# ─────────────────────────────────────────────
#  RSA-2048  (asymmetric)
# ─────────────────────────────────────────────

def rsa_generate_keys(bits: int = 2048):
    """Generate an RSA public/private key pair."""
    public_key, private_key = rsa.newkeys(bits)
    return public_key, private_key


def rsa_encrypt(plaintext: str, public_key) -> dict:
    """
    Encrypt plaintext using RSA-OAEP with the given public key.
    RSA can only encrypt small messages (≤245 bytes for 2048-bit keys).
    For longer messages, use AES and encrypt the AES key with RSA (hybrid).
    """
    ct_bytes = rsa.encrypt(plaintext.encode(), public_key)
    return {
        "algorithm"  : "RSA-2048-OAEP",
        "ciphertext" : _b64enc(ct_bytes),
    }


def rsa_decrypt(payload: dict, private_key) -> str:
    """Decrypt an RSA-OAEP payload dict using the private key."""
    ct = _b64dec(payload["ciphertext"])
    return rsa.decrypt(ct, private_key).decode()


# ─────────────────────────────────────────────
#  Hybrid RSA+AES  (real-world pattern)
# ─────────────────────────────────────────────

def hybrid_encrypt(plaintext: str, public_key) -> dict:
    """
    Hybrid encryption: encrypt data with AES, encrypt the AES key with RSA.
    This is how TLS and PGP work under the hood.
    """
    # 1. Generate a random 32-byte AES session key
    session_key = os.urandom(32)
    iv          = os.urandom(16)

    # 2. Encrypt plaintext with AES using the session key
    cipher_aes = AES.new(session_key, AES.MODE_CBC, iv)
    ct_bytes   = cipher_aes.encrypt(pad(plaintext.encode(), AES.block_size))

    # 3. Encrypt the session key with RSA
    enc_session_key = rsa.encrypt(session_key, public_key)

    return {
        "algorithm"         : "RSA+AES Hybrid",
        "enc_session_key"   : _b64enc(enc_session_key),
        "iv"                : _b64enc(iv),
        "ciphertext"        : _b64enc(ct_bytes),
    }


def hybrid_decrypt(payload: dict, private_key) -> str:
    """Decrypt a hybrid RSA+AES payload using the RSA private key."""
    session_key = rsa.decrypt(_b64dec(payload["enc_session_key"]), private_key)
    iv          = _b64dec(payload["iv"])
    ct          = _b64dec(payload["ciphertext"])
    cipher_aes  = AES.new(session_key, AES.MODE_CBC, iv)
    return unpad(cipher_aes.decrypt(ct), AES.block_size).decode()
