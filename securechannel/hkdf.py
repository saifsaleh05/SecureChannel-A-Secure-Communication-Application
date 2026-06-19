from securechannel.sha256 import DIGEST_SIZE
from securechannel.hmac_sha256 import hmac_sha256


HKDF_IMPLEMENTED = True
MAX_HKDF_OUTPUT_SIZE = 255 * DIGEST_SIZE


class HkdfError(ValueError):
    pass


def validate_hkdf_length(length: int) -> int:
    if not isinstance(length, int):
        raise HkdfError("length must be an integer")
    if not 0 <= length <= MAX_HKDF_OUTPUT_SIZE:
        raise HkdfError("length must be between 0 and 255 hash-length blocks")
    return length


def hkdf_extract(salt: bytes, input_key_material: bytes) -> bytes:
    if not isinstance(salt, bytes):
        raise HkdfError("salt must be bytes")
    if not isinstance(input_key_material, bytes):
        raise HkdfError("input key material must be bytes")

    if salt == b"":
        salt = b"\x00" * DIGEST_SIZE

    return hmac_sha256(salt, input_key_material)


def hkdf_expand(pseudorandom_key: bytes, info: bytes, length: int) -> bytes:
    if not isinstance(pseudorandom_key, bytes):
        raise HkdfError("pseudorandom key must be bytes")
    if not isinstance(info, bytes):
        raise HkdfError("info must be bytes")

    validate_hkdf_length(length)

    output = b""
    previous_block = b""
    block_index = 1

    while len(output) < length:
        previous_block = hmac_sha256(
            pseudorandom_key,
            previous_block + info + bytes([block_index]),
        )
        output += previous_block
        block_index += 1

    return output[:length]


def hkdf(salt: bytes, input_key_material: bytes, info: bytes, length: int) -> bytes:
    pseudorandom_key = hkdf_extract(salt, input_key_material)
    return hkdf_expand(pseudorandom_key, info, length)
