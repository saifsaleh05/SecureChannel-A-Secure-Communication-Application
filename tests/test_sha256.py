import unittest

from securechannel.sha256 import (
    BLOCK_SIZE,
    DIGEST_SIZE,
    SHA256_HELPERS_IMPLEMENTED,
    SHA256_IMPLEMENTED,
    Sha256Error,
    compress_block,
    message_bit_length,
    message_schedule,
    pad_message,
    right_rotate,
    sha256,
    sha256_hex,
    split_blocks,
    words_from_block,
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

    def test_message_bit_length(self):
        self.assertEqual(message_bit_length(b""), 0)
        self.assertEqual(message_bit_length(b"abc"), 24)

    def test_message_bit_length_rejects_non_bytes(self):
        with self.assertRaises(Sha256Error):
            message_bit_length("abc")

    def test_block_helpers_reject_invalid_shapes(self):
        with self.assertRaises(Sha256Error):
            split_blocks(b"not a full block")
        with self.assertRaises(Sha256Error):
            words_from_block(b"short")
        with self.assertRaises(Sha256Error):
            message_schedule(b"short")
        with self.assertRaises(Sha256Error):
            compress_block((0,) * 7, b"\x00" * BLOCK_SIZE)

    def test_sha256_rejects_non_bytes(self):
        with self.assertRaises(Sha256Error):
            sha256("abc")

    def test_sha256_is_marked_unfinished_until_student_implementation(self):
        if SHA256_IMPLEMENTED:
            self.skipTest("SHA-256 implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            sha256(b"abc")


@unittest.skipUnless(
    SHA256_HELPERS_IMPLEMENTED,
    "Enable after implementing SHA-256 helper functions from FIPS 180-4.",
)
class Sha256HelperCheckpointTests(unittest.TestCase):
    def test_padding_for_short_message(self):
        padded = pad_message(b"abc")

        self.assertEqual(len(padded), BLOCK_SIZE)
        self.assertEqual(padded[:3], b"abc")
        self.assertEqual(padded[3], 0x80)
        self.assertEqual(padded[-8:], (24).to_bytes(8, "big"))

    def test_padding_for_one_full_block_message_adds_second_block(self):
        padded = pad_message(b"a" * BLOCK_SIZE)

        self.assertEqual(len(padded), BLOCK_SIZE * 2)
        self.assertEqual(padded[:BLOCK_SIZE], b"a" * BLOCK_SIZE)
        self.assertEqual(padded[BLOCK_SIZE], 0x80)
        self.assertEqual(padded[-8:], (BLOCK_SIZE * 8).to_bytes(8, "big"))

    def test_split_blocks_returns_64_byte_blocks(self):
        blocks = split_blocks(b"\x00" * (BLOCK_SIZE * 2))

        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0], b"\x00" * BLOCK_SIZE)
        self.assertEqual(blocks[1], b"\x00" * BLOCK_SIZE)

    def test_words_from_block_uses_big_endian_order(self):
        block = bytes(range(BLOCK_SIZE))
        words = words_from_block(block)

        self.assertEqual(len(words), 16)
        self.assertEqual(words[0], 0x00010203)
        self.assertEqual(words[1], 0x04050607)
        self.assertEqual(words[-1], 0x3C3D3E3F)

    def test_message_schedule_has_64_words(self):
        schedule = message_schedule(pad_message(b"abc"))

        self.assertEqual(len(schedule), 64)
        for word in schedule:
            self.assertIsInstance(word, int)
            self.assertGreaterEqual(word, 0)
            self.assertLessEqual(word, 0xFFFFFFFF)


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
