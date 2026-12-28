"""Basic automated tests for Ed25519 document signature behavior."""
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class SignatureVerificationTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.document = b"Sample certificate for testing."
        self.signature = self.private_key.sign(self.document)

    def test_original_document_verifies(self):
        self.public_key.verify(self.signature, self.document)

    def test_modified_document_is_rejected(self):
        with self.assertRaises(InvalidSignature):
            self.public_key.verify(self.signature, self.document + b" changed")

    def test_wrong_public_key_is_rejected(self):
        other_key = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(InvalidSignature):
            other_key.verify(self.signature, self.document)

    def test_modified_signature_is_rejected(self):
        altered = bytearray(self.signature)
        altered[0] ^= 1
        with self.assertRaises(InvalidSignature):
            self.public_key.verify(bytes(altered), self.document)


if __name__ == "__main__":
    unittest.main()
