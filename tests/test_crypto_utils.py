from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from common.crypto_utils import (
    CryptoError,
    KeyAlgorithm,
    create_key_pair,
    load_private_key_from_pem,
    load_public_key_from_pem,
    save_key_pair,
    sign_data,
    verify_signature,
)


class CryptoUtilsTestCase(unittest.TestCase):
    def test_ed25519_round_trip_signature(self) -> None:
        key_pair = create_key_pair(KeyAlgorithm.ED25519)

        signature = sign_data(key_pair.private_key, "ls -la")

        self.assertTrue(verify_signature(key_pair.public_key, "ls -la", signature))
        self.assertFalse(verify_signature(key_pair.public_key, "pwd", signature))

    def test_rsa_round_trip_signature(self) -> None:
        key_pair = create_key_pair(KeyAlgorithm.RSA)

        signature = sign_data(key_pair.private_key, b"echo hello")

        self.assertTrue(verify_signature(key_pair.public_key, b"echo hello", signature))
        self.assertFalse(verify_signature(key_pair.public_key, b"echo bye", signature))

    def test_pem_loading_round_trip(self) -> None:
        key_pair = create_key_pair(KeyAlgorithm.ED25519)

        private_key = load_private_key_from_pem(key_pair.private_key_pem)
        public_key = load_public_key_from_pem(key_pair.public_key_pem)
        signature = sign_data(private_key, "whoami")

        self.assertTrue(verify_signature(public_key, "whoami", signature))

    def test_save_key_pair_reuses_existing_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            first = save_key_pair(tmp_dir, KeyAlgorithm.ED25519)
            second = save_key_pair(tmp_dir, KeyAlgorithm.RSA)

            self.assertEqual(first.public_key_pem, second.public_key_pem)
            self.assertEqual(second.algorithm, KeyAlgorithm.ED25519)

    def test_partial_key_pair_requires_explicit_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            key_dir = Path(tmp_dir)
            (key_dir / "private_key.pem").write_text("incomplete", encoding="ascii")

            with self.assertRaises(CryptoError):
                save_key_pair(key_dir, KeyAlgorithm.ED25519)


if __name__ == "__main__":
    unittest.main()
