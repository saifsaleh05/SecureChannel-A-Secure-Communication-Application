import unittest

from securechannel.hmac_sha256 import (
    HMAC_SHA256_IMPLEMENTED,
    HmacSha256Error,
    hmac_sha256,
    hmac_sha256_hex,
)


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


OFFICIAL_HMAC_SHA256_VECTORS = [
    (
        from_hex("0b" * 20),
        b"Hi There",
        "b0344c61d8db38535ca8afceaf0bf12b"
        "881dc200c9833da726e9376c2e32cff7",
    ),
    (
        b"Jefe",
        b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c7"
        "5a003f089d2739839dec58b964ec3843",
    ),
    (
        from_hex("aa" * 20),
        from_hex("dd" * 50),
        "773ea91e36800e46854db8ebd09181a7"
        "2959098b3ef8c122d9635514ced565fe",
    ),
    (
        from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        from_hex("cd" * 50),
        "82558a389a443c0ea4cc819899f2083a"
        "85f0faa3e578f8077a2e3ff46729665b",
    ),
    (
        from_hex("aa" * 131),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f"
        "8e0bc6213728c5140546040f0ee37f54",
    ),
    (
        from_hex("aa" * 131),
        b"This is a test using a larger than block-size key and a larger than "
        b"block-size data. The key needs to be hashed before being used by "
        b"the HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944"
        "bfdc63644f0713938a7f51535c3a35e2",
    ),
]


class HmacSha256ScaffoldTests(unittest.TestCase):
    def test_hmac_rejects_non_bytes_key(self):
        with self.assertRaises(HmacSha256Error):
            hmac_sha256("key", b"message")

    def test_hmac_rejects_non_bytes_message(self):
        with self.assertRaises(HmacSha256Error):
            hmac_sha256(b"key", "message")

    def test_hmac_is_marked_unfinished_until_student_implementation(self):
        if HMAC_SHA256_IMPLEMENTED:
            self.skipTest("HMAC-SHA256 implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            hmac_sha256(b"key", b"message")


@unittest.skipUnless(
    HMAC_SHA256_IMPLEMENTED,
    "Enable after implementing HMAC-SHA256 from RFC 2104.",
)
class HmacSha256OfficialVectorTests(unittest.TestCase):
    def test_official_rfc4231_vectors(self):
        for key, message, expected_hex in OFFICIAL_HMAC_SHA256_VECTORS:
            with self.subTest(message_size=len(message), key_size=len(key)):
                tag = hmac_sha256(key, message)

                self.assertIsInstance(tag, bytes)
                self.assertEqual(len(tag), 32)
                self.assertEqual(tag.hex(), expected_hex)

    def test_hex_helper(self):
        key, message, expected_hex = OFFICIAL_HMAC_SHA256_VECTORS[0]
        self.assertEqual(hmac_sha256_hex(key, message), expected_hex)


if __name__ == "__main__":
    unittest.main()
