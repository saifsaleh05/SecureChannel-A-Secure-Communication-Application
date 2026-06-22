import unittest

from securechannel.x25519 import (
    A24,
    BASE_POINT,
    BITS,
    KEY_SIZE,
    P,
    U_COORDINATE_SIZE,
    X25519_HELPERS_IMPLEMENTED,
    X25519_IMPLEMENTED,
    X25519Error,
    conditional_swap,
    decode_little_endian,
    decode_scalar_25519,
    decode_u_coordinate,
    encode_u_coordinate,
    validate_scalar,
    validate_u_coordinate,
    x25519,
)


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


RFC7748_DIRECT_VECTORS = [
    (
        from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        from_hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
    ),
    (
        from_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
        from_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        from_hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
    ),
]

RFC7748_ONE_ITERATION_RESULT = from_hex(
    "422c8e7a6227d7bca1350b3e2bb7279f"
    "7897b87bb6854b783c60e80311ae3079"
)

RFC7748_ALICE_PRIVATE = from_hex(
    "77076d0a7318a57d3c16c17251b26645"
    "df4c2f87ebc0992ab177fba51db92c2a"
)
RFC7748_ALICE_PUBLIC = from_hex(
    "8520f0098930a754748b7ddcb43ef75a"
    "0dbf3a0d26381af4eba4a98eaa9b4e6a"
)
RFC7748_BOB_PRIVATE = from_hex(
    "5dab087e624a8a4b79e17f8b83800ee6"
    "6f3bb1292618b6fd1c2f8b27ff88e0eb"
)
RFC7748_BOB_PUBLIC = from_hex(
    "de9edb7d7b7dc1b4d35b61c2ece43537"
    "3f8343c85b78674dadfc7e146f882b4f"
)
RFC7748_SHARED_SECRET = from_hex(
    "4a5d9d5ba4ce2de1728e3bf480350f25"
    "e07e21c947d19e3376f09b3c1e161742"
)


class X25519ScaffoldTests(unittest.TestCase):
    def test_constants_match_rfc7748(self):
        self.assertEqual(KEY_SIZE, 32)
        self.assertEqual(U_COORDINATE_SIZE, 32)
        self.assertEqual(BITS, 255)
        self.assertEqual(P, (1 << 255) - 19)
        self.assertEqual(A24, 121665)
        self.assertEqual(BASE_POINT, bytes([9]) + bytes(31))

    def test_validation_rejects_wrong_shapes(self):
        with self.assertRaises(X25519Error):
            validate_scalar(b"short")
        with self.assertRaises(X25519Error):
            validate_scalar("not bytes")
        with self.assertRaises(X25519Error):
            validate_u_coordinate(b"short")
        with self.assertRaises(X25519Error):
            validate_u_coordinate("not bytes")

    def test_helpers_reject_invalid_input(self):
        with self.assertRaises(X25519Error):
            encode_u_coordinate("not int")
        with self.assertRaises(X25519Error):
            conditional_swap(2, 1, 2)
        with self.assertRaises(X25519Error):
            conditional_swap(0, "left", 2)

    def test_x25519_is_marked_unfinished_until_student_implementation(self):
        if X25519_IMPLEMENTED:
            self.skipTest("X25519 implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            x25519(BASE_POINT, BASE_POINT)


@unittest.skipUnless(
    X25519_HELPERS_IMPLEMENTED,
    "Enable after implementing X25519 helper functions from RFC 7748.",
)
class X25519HelperCheckpointTests(unittest.TestCase):
    def test_decode_little_endian(self):
        self.assertEqual(decode_little_endian(from_hex("01020304")), 0x04030201)

    def test_encode_u_coordinate_reduces_mod_prime(self):
        self.assertEqual(encode_u_coordinate(P + 9), BASE_POINT)

    def test_decode_u_coordinate_masks_most_significant_bit(self):
        high_bit_set = bytearray(BASE_POINT)
        high_bit_set[-1] = 0x80

        self.assertEqual(decode_u_coordinate(bytes(high_bit_set)), 9)

    def test_decode_scalar_clamps_bits(self):
        decoded = decode_scalar_25519(b"\xff" * 32)

        self.assertEqual(decoded & 7, 0)
        self.assertEqual((decoded >> 255) & 1, 0)
        self.assertEqual((decoded >> 254) & 1, 1)

    def test_conditional_swap(self):
        self.assertEqual(conditional_swap(0, 11, 22), (11, 22))
        self.assertEqual(conditional_swap(1, 11, 22), (22, 11))


@unittest.skipUnless(
    X25519_IMPLEMENTED,
    "Enable after implementing X25519 from RFC 7748.",
)
class X25519OfficialVectorTests(unittest.TestCase):
    def test_direct_rfc7748_vectors(self):
        for scalar, u_coordinate, expected in RFC7748_DIRECT_VECTORS:
            with self.subTest(expected=expected.hex()):
                self.assertEqual(x25519(scalar, u_coordinate), expected)

    def test_one_iteration_vector(self):
        self.assertEqual(x25519(BASE_POINT, BASE_POINT), RFC7748_ONE_ITERATION_RESULT)

    def test_diffie_hellman_public_keys(self):
        self.assertEqual(x25519(RFC7748_ALICE_PRIVATE, BASE_POINT), RFC7748_ALICE_PUBLIC)
        self.assertEqual(x25519(RFC7748_BOB_PRIVATE, BASE_POINT), RFC7748_BOB_PUBLIC)

    def test_diffie_hellman_shared_secret(self):
        alice_secret = x25519(RFC7748_ALICE_PRIVATE, RFC7748_BOB_PUBLIC)
        bob_secret = x25519(RFC7748_BOB_PRIVATE, RFC7748_ALICE_PUBLIC)

        self.assertEqual(alice_secret, RFC7748_SHARED_SECRET)
        self.assertEqual(bob_secret, RFC7748_SHARED_SECRET)


if __name__ == "__main__":
    unittest.main()
