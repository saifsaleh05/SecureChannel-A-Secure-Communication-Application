import unittest

from securechannel.hkdf import (
    HKDF_IMPLEMENTED,
    MAX_HKDF_OUTPUT_SIZE,
    HkdfError,
    hkdf,
    hkdf_expand,
    hkdf_extract,
    validate_hkdf_length,
)


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


OFFICIAL_HKDF_SHA256_VECTORS = [
    {
        "ikm": from_hex("0b" * 22),
        "salt": from_hex("000102030405060708090a0b0c"),
        "info": from_hex("f0f1f2f3f4f5f6f7f8f9"),
        "length": 42,
        "prk": from_hex(
            "077709362c2e32df0ddc3f0dc47bba63"
            "90b6c73bb50f9c3122ec844ad7c2b3e5"
        ),
        "okm": from_hex(
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        ),
    },
    {
        "ikm": from_hex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f"
            "303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f"
        ),
        "salt": from_hex(
            "606162636465666768696a6b6c6d6e6f"
            "707172737475767778797a7b7c7d7e7f"
            "808182838485868788898a8b8c8d8e8f"
            "909192939495969798999a9b9c9d9e9f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        ),
        "info": from_hex(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
            "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        ),
        "length": 82,
        "prk": from_hex(
            "06a6b88c5853361a06104c9ceb35b45c"
            "ef760014904671014a193f40c15fc244"
        ),
        "okm": from_hex(
            "b11e398dc80327a1c8e7f78c596a4934"
            "4f012eda2d4efad8a050cc4c19afa97c"
            "59045a99cac7827271cb41c65e590e09"
            "da3275600c2f09b8367793a9aca3db71"
            "cc30c58179ec3e87c14c01d5c1f3434f"
            "1d87"
        ),
    },
    {
        "ikm": from_hex("0b" * 22),
        "salt": b"",
        "info": b"",
        "length": 42,
        "prk": from_hex(
            "19ef24a32c717b167f33a91d6f648bdf"
            "96596776afdb6377ac434c1c293ccb04"
        ),
        "okm": from_hex(
            "8da4e775a563c18f715f802a063c5a31"
            "b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8"
        ),
    },
]


class HkdfScaffoldTests(unittest.TestCase):
    def test_length_validation_accepts_spec_bounds(self):
        self.assertEqual(validate_hkdf_length(0), 0)
        self.assertEqual(validate_hkdf_length(MAX_HKDF_OUTPUT_SIZE), MAX_HKDF_OUTPUT_SIZE)

    def test_length_validation_rejects_invalid_values(self):
        for length in (-1, MAX_HKDF_OUTPUT_SIZE + 1, "42"):
            with self.subTest(length=length):
                with self.assertRaises(HkdfError):
                    validate_hkdf_length(length)

    def test_extract_rejects_non_bytes(self):
        with self.assertRaises(HkdfError):
            hkdf_extract("salt", b"ikm")
        with self.assertRaises(HkdfError):
            hkdf_extract(b"salt", "ikm")

    def test_expand_rejects_non_bytes(self):
        with self.assertRaises(HkdfError):
            hkdf_expand("prk", b"info", 42)
        with self.assertRaises(HkdfError):
            hkdf_expand(b"prk", "info", 42)

    def test_hkdf_is_marked_unfinished_until_student_implementation(self):
        if HKDF_IMPLEMENTED:
            self.skipTest("HKDF implementation has been enabled")

        with self.assertRaises(NotImplementedError):
            hkdf_extract(b"salt", b"ikm")
        with self.assertRaises(NotImplementedError):
            hkdf_expand(b"pseudorandom key", b"info", 42)


@unittest.skipUnless(
    HKDF_IMPLEMENTED,
    "Enable after implementing HKDF from RFC 5869.",
)
class HkdfOfficialVectorTests(unittest.TestCase):
    def test_official_rfc5869_extract_vectors(self):
        for vector in OFFICIAL_HKDF_SHA256_VECTORS:
            with self.subTest(length=vector["length"]):
                self.assertEqual(
                    hkdf_extract(vector["salt"], vector["ikm"]),
                    vector["prk"],
                )

    def test_official_rfc5869_expand_vectors(self):
        for vector in OFFICIAL_HKDF_SHA256_VECTORS:
            with self.subTest(length=vector["length"]):
                self.assertEqual(
                    hkdf_expand(vector["prk"], vector["info"], vector["length"]),
                    vector["okm"],
                )

    def test_official_rfc5869_full_hkdf_vectors(self):
        for vector in OFFICIAL_HKDF_SHA256_VECTORS:
            with self.subTest(length=vector["length"]):
                self.assertEqual(
                    hkdf(
                        vector["salt"],
                        vector["ikm"],
                        vector["info"],
                        vector["length"],
                    ),
                    vector["okm"],
                )


if __name__ == "__main__":
    unittest.main()
