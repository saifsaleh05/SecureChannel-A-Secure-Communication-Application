import unittest

from securechannel.poly1305 import (
    BLOCK_SIZE,
    KEY_SIZE,
    P,
    POLY1305_HELPERS_IMPLEMENTED,
    POLY1305_IMPLEMENTED,
    TAG_SIZE,
    Poly1305Error,
    clamp_r,
    encode_block,
    le_bytes_to_number,
    number_to_16_le_bytes,
    poly1305_blocks,
    poly1305_mac,
    validate_one_time_key,
)


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


RFC8439_MAIN_KEY = from_hex(
    "85d6be7857556d337f4452fe42d506a8"
    "0103808afb0db2fd4abff6af4149f51b"
)
RFC8439_MAIN_MESSAGE = b"Cryptographic Forum Research Group"
RFC8439_MAIN_TAG = from_hex("a8061dc1305136c6c22b8baf0c0127a9")

RFC8439_APPENDIX_TESTS = [
    (
        from_hex("00" * 32),
        from_hex("00" * 64),
        from_hex("00" * 16),
    ),
    (
        from_hex("02000000000000000000000000000000" + "00" * 16),
        from_hex("ff" * 16),
        from_hex("03000000000000000000000000000000"),
    ),
    (
        from_hex("02000000000000000000000000000000" + "ff" * 16),
        from_hex("02000000000000000000000000000000"),
        from_hex("03000000000000000000000000000000"),
    ),
    (
        from_hex("01000000000000000000000000000000" + "00" * 16),
        from_hex(
            "ff" * 16
            + "fbfefefefefefefefefefefefefefefe"
            + "01010101010101010101010101010101"
        ),
        from_hex("00" * 16),
    ),
]


class Poly1305ScaffoldTests(unittest.TestCase):
    def test_constants_match_rfc_sizes(self):
        self.assertEqual(KEY_SIZE, 32)
        self.assertEqual(TAG_SIZE, 16)
        self.assertEqual(BLOCK_SIZE, 16)
        self.assertEqual(P, (1 << 130) - 5)

    def test_key_validation_rejects_wrong_shapes(self):
        with self.assertRaises(Poly1305Error):
            validate_one_time_key(b"short")
        with self.assertRaises(Poly1305Error):
            validate_one_time_key("not bytes")

    def test_helpers_reject_invalid_input(self):
        with self.assertRaises(Poly1305Error):
            clamp_r(b"short")
        with self.assertRaises(Poly1305Error):
            le_bytes_to_number("not bytes")
        with self.assertRaises(Poly1305Error):
            number_to_16_le_bytes(-1)
        with self.assertRaises(Poly1305Error):
            number_to_16_le_bytes(1 << 128)
        with self.assertRaises(Poly1305Error):
            encode_block(b"")
        with self.assertRaises(Poly1305Error):
            encode_block(b"x" * 17)

    def test_poly1305_is_marked_unfinished_until_student_implementation(self):
        if POLY1305_IMPLEMENTED:
            self.skipTest("Poly1305 implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            poly1305_mac(RFC8439_MAIN_MESSAGE, RFC8439_MAIN_KEY)


@unittest.skipUnless(
    POLY1305_HELPERS_IMPLEMENTED,
    "Enable after implementing Poly1305 helper functions from RFC 8439.",
)
class Poly1305HelperCheckpointTests(unittest.TestCase):
    def test_little_endian_number_helpers(self):
        encoded = from_hex("0102030405060708090a0b0c0d0e0f10")

        self.assertEqual(le_bytes_to_number(encoded), 0x100F0E0D0C0B0A090807060504030201)
        self.assertEqual(number_to_16_le_bytes(0x100F0E0D0C0B0A090807060504030201), encoded)

    def test_clamp_r_vector(self):
        self.assertEqual(
            clamp_r(RFC8439_MAIN_KEY[:16]),
            0x0806D5400E52447C036D555408BED685,
        )

    def test_poly1305_blocks(self):
        self.assertEqual(poly1305_blocks(b""), [])
        self.assertEqual(poly1305_blocks(b"a" * 16), [b"a" * 16])
        self.assertEqual(poly1305_blocks(b"a" * 17), [b"a" * 16, b"a"])

    def test_encode_block_adds_high_order_one_byte(self):
        self.assertEqual(encode_block(b"\x01"), 0x0101)
        self.assertEqual(
            encode_block(from_hex("0102030405060708090a0b0c0d0e0f10")),
            0x01100F0E0D0C0B0A090807060504030201,
        )


@unittest.skipUnless(
    POLY1305_IMPLEMENTED,
    "Enable after implementing Poly1305 from RFC 8439.",
)
class Poly1305OfficialVectorTests(unittest.TestCase):
    def test_main_rfc8439_vector(self):
        self.assertEqual(poly1305_mac(RFC8439_MAIN_MESSAGE, RFC8439_MAIN_KEY), RFC8439_MAIN_TAG)

    def test_appendix_edge_vectors(self):
        for key, message, expected_tag in RFC8439_APPENDIX_TESTS:
            with self.subTest(message_size=len(message), expected_tag=expected_tag.hex()):
                self.assertEqual(poly1305_mac(message, key), expected_tag)


if __name__ == "__main__":
    unittest.main()
