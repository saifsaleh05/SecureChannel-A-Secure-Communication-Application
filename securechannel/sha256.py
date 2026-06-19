DIGEST_SIZE = 32
BLOCK_SIZE = 64
WORD_SIZE = 4
WORD_MASK = 0xFFFFFFFF
SHA256_IMPLEMENTED = False


class Sha256Error(ValueError):
    pass


def right_rotate(word: int, amount: int) -> int:
    if not 0 <= word <= WORD_MASK:
        raise Sha256Error("word must fit in 32 bits")
    if not 0 <= amount < 32:
        raise Sha256Error("rotation amount must be between 0 and 31")

    return ((word >> amount) | (word << (32 - amount))) & WORD_MASK


def sha256(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise Sha256Error("data must be bytes")

    raise NotImplementedError("Implement SHA-256 from FIPS 180-4 sections 5 and 6.")


def sha256_hex(data: bytes) -> str:
    return sha256(data).hex()
