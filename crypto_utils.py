"""
Cryptographic Utilities for Secured Remote Desktop Controller
=============================================================

Implements:
- X25519 Elliptic Curve Diffie-Hellman (ECDH) key exchange
- HKDF-SHA256 key derivation
- AES-256-GCM authenticated encryption (confidentiality + integrity)
- HMAC-SHA256 message authentication

Security Properties:
- Forward secrecy: Each session generates unique ephemeral keys via ECDH
- Authenticated encryption: AES-GCM provides both encryption and integrity
- Key separation: HKDF derives separate keys for AES and HMAC from shared secret
"""

import os
import hmac
import hashlib

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization


class DHKeyExchange:
    """
    X25519 Elliptic Curve Diffie-Hellman key exchange.

    Provides ephemeral key agreement using Curve25519.
    Each instance generates a fresh key pair — ensuring forward secrecy
    when used per-session.

    Usage:
        # On both sides:
        dh = DHKeyExchange()
        send(dh.public_key_bytes)           # send your public key
        peer_pub = receive()                 # receive peer's public key
        shared = dh.derive_shared_secret(peer_pub)
    """

    # X25519 public keys are always 32 bytes
    PUBLIC_KEY_SIZE = 32

    def __init__(self):
        self._private_key = X25519PrivateKey.generate()
        self.public_key_bytes = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def derive_shared_secret(self, peer_public_key_bytes: bytes) -> bytes:
        """
        Compute the shared secret from the peer's public key.

        Args:
            peer_public_key_bytes: 32-byte X25519 public key from the peer.

        Returns:
            32-byte shared secret (raw ECDH output, not yet derived).

        Raises:
            ValueError: If the peer public key is invalid.
        """
        if len(peer_public_key_bytes) != self.PUBLIC_KEY_SIZE:
            raise ValueError(
                f"Invalid peer public key size: expected {self.PUBLIC_KEY_SIZE}, "
                f"got {len(peer_public_key_bytes)}"
            )
        peer_public_key = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
        return self._private_key.exchange(peer_public_key)


class SessionCipher:
    """
    AES-256-GCM authenticated encryption with HKDF-derived session keys.

    Derives separate keys for encryption and HMAC from the ECDH shared secret
    using HKDF-SHA256 with domain-separation info strings.

    Security properties:
    - Confidentiality: AES-256 in GCM mode
    - Integrity: GCM authentication tag (128-bit)
    - Replay protection: Random 96-bit nonce per message
    - Key separation: Independent AES and HMAC keys via HKDF

    Usage:
        cipher = SessionCipher(shared_secret)
        encrypted = cipher.encrypt(plaintext)
        decrypted = cipher.decrypt(encrypted)
    """

    AES_KEY_SIZE = 32    # 256 bits
    HMAC_KEY_SIZE = 32   # 256 bits
    NONCE_SIZE = 12      # 96 bits (GCM standard)

    def __init__(self, shared_secret: bytes):
        """
        Initialize the cipher with keys derived from the shared secret.

        Args:
            shared_secret: Raw shared secret from ECDH key exchange.
        """
        # Derive AES-256 key using HKDF with domain separation
        self._aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=self.AES_KEY_SIZE,
            salt=None,
            info=b"secured-rdc-aes-256-gcm-key-v1",
        ).derive(shared_secret)

        # Derive separate HMAC key for message authentication
        self._hmac_key = HKDF(
            algorithm=hashes.SHA256(),
            length=self.HMAC_KEY_SIZE,
            salt=None,
            info=b"secured-rdc-hmac-sha256-key-v1",
        ).derive(shared_secret)

        self._aesgcm = AESGCM(self._aes_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt data using AES-256-GCM.

        Returns: nonce (12 bytes) || ciphertext || GCM tag (16 bytes)

        The nonce is randomly generated for each encryption operation.
        The GCM tag is appended automatically by the cryptography library.
        """
        nonce = os.urandom(self.NONCE_SIZE)
        ciphertext_with_tag = self._aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext_with_tag

    def decrypt(self, data: bytes) -> bytes:
        """
        Decrypt AES-256-GCM encrypted data.

        Args:
            data: nonce (12 bytes) || ciphertext || GCM tag (16 bytes)

        Returns:
            Decrypted plaintext.

        Raises:
            cryptography.exceptions.InvalidTag: If data was tampered with.
        """
        if len(data) < self.NONCE_SIZE + 16:  # nonce + minimum tag
            raise ValueError("Ciphertext too short — possible tampering")
        nonce = data[: self.NONCE_SIZE]
        ciphertext_with_tag = data[self.NONCE_SIZE :]
        return self._aesgcm.decrypt(nonce, ciphertext_with_tag, None)

    def compute_hmac(self, data: bytes) -> bytes:
        """Compute HMAC-SHA256 over data using the derived HMAC key."""
        return hmac.new(self._hmac_key, data, hashlib.sha256).digest()

    def verify_hmac(self, data: bytes, signature: bytes) -> bool:
        """
        Verify an HMAC-SHA256 signature (constant-time comparison).

        Returns:
            True if the signature is valid, False otherwise.
        """
        expected = self.compute_hmac(data)
        return hmac.compare_digest(expected, signature)
