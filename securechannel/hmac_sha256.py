from securechannel.sha256 import BLOCK_SIZE, DIGEST_SIZE, sha256


IPAD_BYTE = 0x36
OPAD_BYTE = 0x5C
HMAC_SHA256_IMPLEMENTED = False


class HmacSha256Error(ValueError):
    pass


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    if not isinstance(key, bytes):
        raise HmacSha256Error("key must be bytes")
    if not isinstance(message, bytes):
        raise HmacSha256Error("message must be bytes")

    raise NotImplementedError("Implement HMAC-SHA256 from RFC 2104 using local SHA-256.")


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    return hmac_sha256(key, message).hex()
