import unittest

from securechannel.chacha20 import (
    BLOCK_SIZE,
    CHACHA20_HELPERS_IMPLEMENTED,
    CHACHA20_IMPLEMENTED,
    KEY_SIZE,
    NONCE_SIZE,
    ChaCha20Error,
    chacha20_block,
    chacha20_decrypt,
    chacha20_encrypt,
    initial_state,
    quarter_round,
    quarter_round_state,
    rotate_left,
    serialize_words,
    validate_counter,
    validate_key,
    validate_nonce,
    words_from_bytes,
)


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


RFC8439_KEY = from_hex(
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
)

RFC8439_BLOCK_NONCE = from_hex("000000090000004a00000000")
RFC8439_ENCRYPTION_NONCE = from_hex("000000000000004a00000000")

RFC8439_INITIAL_STATE = [
    0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
    0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C,
    0x13121110, 0x17161514, 0x1B1A1918, 0x1F1E1D1C,
    0x00000001, 0x09000000, 0x4A000000, 0x00000000,
]

RFC8439_BLOCK = from_hex(
    "10f1e7e4d13b5915500fdd1fa32071c4"
    "c7d1f4c733c068030422aa9ac3d46c4e"
    "d2826446079faa0914c2d705d98b02a2"
    "b5129cd1de164eb9cbd083e8a2503c4e"
)

RFC8439_PLAINTEXT = (
    b"Ladies and Gentlemen of the class of '99: If I could offer you only "
    b"one tip for the future, sunscreen would be it."
)

RFC8439_CIPHERTEXT = from_hex(
    "6e2e359a2568f98041ba0728dd0d6981"
    "e97e7aec1d4360c20a27afccfd9fae0b"
    "f91b65c5524733ab8f593dabcd62b357"
    "1639d624e65152ab8f530c359f0861d8"
    "07ca0dbf500d6a6156a38e088a22b65e"
    "52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42"
    "874d"
)


class ChaCha20ScaffoldTests(unittest.TestCase):
    def test_constants_match_rfc_sizes(self):
        self.assertEqual(KEY_SIZE, 32)
        self.assertEqual(NONCE_SIZE, 12)
        self.assertEqual(BLOCK_SIZE, 64)

    def test_rotate_left(self):
        self.assertEqual(rotate_left(0x7998BFDA, 7), 0xCC5FED3C)
        self.assertEqual(rotate_left(0x80000000, 1), 0x00000001)
        self.assertEqual(rotate_left(0x00000001, 1), 0x00000002)

    def test_validation_rejects_wrong_shapes(self):
        with self.assertRaises(ChaCha20Error):
            validate_key(b"short")
        with self.assertRaises(ChaCha20Error):
            validate_nonce(b"short")
        with self.assertRaises(ChaCha20Error):
            validate_counter(-1)
        with self.assertRaises(ChaCha20Error):
            validate_counter(2**32)

    def test_word_helpers_reject_invalid_input(self):
        with self.assertRaises(ChaCha20Error):
            words_from_bytes(b"abc")
        with self.assertRaises(ChaCha20Error):
            serialize_words([0, -1])

    def test_chacha20_is_marked_unfinished_until_student_implementation(self):
        if CHACHA20_IMPLEMENTED:
            self.skipTest("ChaCha20 implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            chacha20_block(RFC8439_KEY, 1, RFC8439_BLOCK_NONCE)


@unittest.skipUnless(
    CHACHA20_HELPERS_IMPLEMENTED,
    "Enable after implementing ChaCha20 helper functions from RFC 8439.",
)
class ChaCha20HelperCheckpointTests(unittest.TestCase):
    def test_little_endian_word_parsing(self):
        self.assertEqual(
            words_from_bytes(from_hex("0001020304050607")),
            [0x03020100, 0x07060504],
        )

    def test_little_endian_word_serialization(self):
        self.assertEqual(
            serialize_words([0x03020100, 0x07060504]),
            from_hex("0001020304050607"),
        )

    def test_quarter_round_vector(self):
        self.assertEqual(
            quarter_round(0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567),
            (0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB),
        )

    def test_quarter_round_state_vector(self):
        state = [
            0x879531E0, 0xC5ECF37D, 0x516461B1, 0xC9A62F8A,
            0x44C20EF3, 0x3390AF7F, 0xD9FC690B, 0x2A5F714C,
            0x53372767, 0xB00A5631, 0x974C541A, 0x359E9963,
            0x5C971061, 0x3D631689, 0x2098D9D6, 0x91DBD320,
        ]
        expected = [
            0x879531E0, 0xC5ECF37D, 0xBDB886DC, 0xC9A62F8A,
            0x44C20EF3, 0x3390AF7F, 0xD9FC690B, 0xCFACAFD2,
            0xE46BEA80, 0xB00A5631, 0x974C541A, 0x359E9963,
            0x5C971061, 0xCCC07C79, 0x2098D9D6, 0x91DBD320,
        ]

        self.assertEqual(quarter_round_state(state, 2, 7, 8, 13), expected)

    def test_initial_state_vector(self):
        self.assertEqual(initial_state(RFC8439_KEY, 1, RFC8439_BLOCK_NONCE), RFC8439_INITIAL_STATE)


@unittest.skipUnless(
    CHACHA20_IMPLEMENTED,
    "Enable after implementing ChaCha20 from RFC 8439.",
)
class ChaCha20OfficialVectorTests(unittest.TestCase):
    def test_block_function_vector(self):
        self.assertEqual(chacha20_block(RFC8439_KEY, 1, RFC8439_BLOCK_NONCE), RFC8439_BLOCK)

    def test_encryption_vector(self):
        self.assertEqual(
            chacha20_encrypt(RFC8439_KEY, 1, RFC8439_ENCRYPTION_NONCE, RFC8439_PLAINTEXT),
            RFC8439_CIPHERTEXT,
        )

    def test_decryption_uses_same_keystream(self):
        self.assertEqual(
            chacha20_decrypt(RFC8439_KEY, 1, RFC8439_ENCRYPTION_NONCE, RFC8439_CIPHERTEXT),
            RFC8439_PLAINTEXT,
        )


if __name__ == "__main__":
    unittest.main()
