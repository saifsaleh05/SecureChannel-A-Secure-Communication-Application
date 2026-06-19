import unittest

from securechannel.sha256 import (
    BLOCK_SIZE,
    DIGEST_SIZE,
    SHA256_IMPLEMENTED,
    Sha256Error,
    right_rotate,
    sha256,
    sha256_hex,
)


OFFICIAL_SHA256_VECTORS = [
    (
        b"",
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855",
    ),
    (
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039"
        "a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        b"a" * 1000000,
        "cdc76e5c9914fb9281a1c7e284d73e67"
        "f1809a48a497200e046d39ccc7112cd0",
    ),
]


class Sha256ScaffoldTests(unittest.TestCase):
    def test_constants_match_sha256_sizes(self):
        self.assertEqual(DIGEST_SIZE, 32)
        self.assertEqual(BLOCK_SIZE, 64)

    def test_right_rotate_handles_32_bit_words(self):
        self.assertEqual(right_rotate(0x12345678, 4), 0x81234567)
        self.assertEqual(right_rotate(0x80000000, 1), 0x40000000)
        self.assertEqual(right_rotate(0x00000001, 1), 0x80000000)

    def test_right_rotate_rejects_invalid_input(self):
        with self.assertRaises(Sha256Error):
            right_rotate(-1, 1)
        with self.assertRaises(Sha256Error):
            right_rotate(0, 32)

    def test_sha256_rejects_non_bytes(self):
        with self.assertRaises(Sha256Error):
            sha256("abc")

    def test_sha256_is_marked_unfinished_until_student_implementation(self):
        if SHA256_IMPLEMENTED:
            self.skipTest("SHA-256 implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            sha256(b"abc")


@unittest.skipUnless(
    SHA256_IMPLEMENTED,
    "Enable after implementing SHA-256 from FIPS 180-4.",
)
class Sha256OfficialVectorTests(unittest.TestCase):
    def test_official_fips_vectors(self):
        for message, expected_hex in OFFICIAL_SHA256_VECTORS:
            with self.subTest(message_size=len(message)):
                digest = sha256(message)

                self.assertIsInstance(digest, bytes)
                self.assertEqual(len(digest), DIGEST_SIZE)
                self.assertEqual(digest.hex(), expected_hex)

    def test_hex_helper(self):
        self.assertEqual(sha256_hex(b"abc"), OFFICIAL_SHA256_VECTORS[1][1])


if __name__ == "__main__":
    unittest.main()
