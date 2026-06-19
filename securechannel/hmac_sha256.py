from securechannel.sha256 import BLOCK_SIZE, DIGEST_SIZE, sha256


IPAD_BYTE = 0x36
OPAD_BYTE = 0x5C
HMAC_SHA256_IMPLEMENTED = True


class HmacSha256Error(ValueError):
    pass


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    if not isinstance(key, bytes):
        raise HmacSha256Error("key must be bytes")
    if not isinstance(message, bytes):
        raise HmacSha256Error("message must be bytes")

    if len(key) > BLOCK_SIZE:
        key = sha256(key)

    key = key.ljust(BLOCK_SIZE, b"\x00")

    inner_pad = bytes(byte ^ IPAD_BYTE for byte in key)
    outer_pad = bytes(byte ^ OPAD_BYTE for byte in key)

    digest = sha256(outer_pad + sha256(inner_pad + message))

    if len(digest) != DIGEST_SIZE:
        raise HmacSha256Error("sha256 returned an invalid digest length")

    return digest


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    return hmac_sha256(key, message).hex()
