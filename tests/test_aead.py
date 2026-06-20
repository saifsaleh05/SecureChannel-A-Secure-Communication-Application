import unittest

from securechannel.aead import (
    AEAD_IMPLEMENTED,
    AeadError,
    build_mac_data,
    constant_time_equal,
    decrypt,
    encrypt,
    make_poly1305_key,
    pad16,
    validate_key,
    validate_nonce,
    validate_tag,
)


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


RFC8439_KEY = from_hex(
    "808182838485868788898a8b8c8d8e8f"
    "909192939495969798999a9b9c9d9e9f"
)

RFC8439_NONCE = from_hex("070000004041424344454647")

RFC8439_AAD = from_hex("50515253c0c1c2c3c4c5c6c7")

RFC8439_PLAINTEXT = (
    b"Ladies and Gentlemen of the class of '99: If I could offer you only "
    b"one tip for the future, sunscreen would be it."
)

RFC8439_CIPHERTEXT = from_hex(
    "d31a8d34648e60db7b86afbc53ef7ec2"
    "a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b"
    "1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58"
    "fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b"
    "6116"
)

RFC8439_TAG = from_hex("1ae10b594f09e26a7e902ecbd0600691")

RFC8439_POLY1305_KEY = from_hex(
    "7bac2b252db447af09b67a55a4e95584"
    "0ae1d6731075d9eb2a9375783ed553ff"
)


class AeadScaffoldTests(unittest.TestCase):
    def test_validation_rejects_wrong_shapes(self):
        with self.assertRaises(AeadError):
            validate_key(b"short")
        with self.assertRaises(AeadError):
            validate_nonce(b"short")
        with self.assertRaises(AeadError):
            validate_tag(b"short")

    def test_constant_time_equal(self):
        self.assertTrue(constant_time_equal(b"abc", b"abc"))
        self.assertFalse(constant_time_equal(b"abc", b"abd"))
        self.assertFalse(constant_time_equal(b"abc", b"abcd"))

    def test_aead_is_marked_unfinished_until_student_implementation(self):
        if AEAD_IMPLEMENTED:
            self.skipTest("AEAD implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            encrypt(RFC8439_KEY, RFC8439_NONCE, RFC8439_PLAINTEXT, RFC8439_AAD)


@unittest.skipUnless(
    AEAD_IMPLEMENTED,
    "Enable after implementing ChaCha20-Poly1305 AEAD from RFC 8439.",
)
class AeadOfficialVectorTests(unittest.TestCase):
    def test_pad16(self):
        self.assertEqual(pad16(b""), b"")
        self.assertEqual(pad16(b"a" * 16), b"")
        self.assertEqual(pad16(b"a" * 15), b"\x00")
        self.assertEqual(pad16(b"a"), b"\x00" * 15)

    def test_poly1305_key_generation_vector(self):
        self.assertEqual(make_poly1305_key(RFC8439_KEY, RFC8439_NONCE), RFC8439_POLY1305_KEY)

    def test_mac_data_contains_lengths_as_64_bit_little_endian(self):
        mac_data = build_mac_data(RFC8439_AAD, RFC8439_CIPHERTEXT)

        self.assertTrue(mac_data.startswith(RFC8439_AAD))
        self.assertIn(RFC8439_CIPHERTEXT, mac_data)
        self.assertEqual(mac_data[-16:-8], len(RFC8439_AAD).to_bytes(8, "little"))
        self.assertEqual(mac_data[-8:], len(RFC8439_CIPHERTEXT).to_bytes(8, "little"))

    def test_encrypt_vector(self):
        ciphertext, tag = encrypt(RFC8439_KEY, RFC8439_NONCE, RFC8439_PLAINTEXT, RFC8439_AAD)

        self.assertEqual(ciphertext, RFC8439_CIPHERTEXT)
        self.assertEqual(tag, RFC8439_TAG)

    def test_decrypt_vector(self):
        plaintext = decrypt(
            RFC8439_KEY,
            RFC8439_NONCE,
            RFC8439_CIPHERTEXT,
            RFC8439_AAD,
            RFC8439_TAG,
        )

        self.assertEqual(plaintext, RFC8439_PLAINTEXT)

    def test_rejects_tampered_ciphertext(self):
        tampered = bytearray(RFC8439_CIPHERTEXT)
        tampered[0] ^= 1

        with self.assertRaises(AeadError):
            decrypt(RFC8439_KEY, RFC8439_NONCE, bytes(tampered), RFC8439_AAD, RFC8439_TAG)

    def test_rejects_tampered_aad(self):
        tampered_aad = bytearray(RFC8439_AAD)
        tampered_aad[-1] ^= 1

        with self.assertRaises(AeadError):
            decrypt(RFC8439_KEY, RFC8439_NONCE, RFC8439_CIPHERTEXT, bytes(tampered_aad), RFC8439_TAG)

    def test_rejects_tampered_tag(self):
        tampered_tag = bytearray(RFC8439_TAG)
        tampered_tag[-1] ^= 1

        with self.assertRaises(AeadError):
            decrypt(RFC8439_KEY, RFC8439_NONCE, RFC8439_CIPHERTEXT, RFC8439_AAD, bytes(tampered_tag))


if __name__ == "__main__":
    unittest.main()
