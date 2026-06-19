KEY_SIZE = 32
R_SIZE = 16
S_SIZE = 16
TAG_SIZE = 16
BLOCK_SIZE = 16
P = (1 << 130) - 5
TAG_MODULUS = 1 << 128
POLY1305_IMPLEMENTED = True
POLY1305_HELPERS_IMPLEMENTED = True


class Poly1305Error(ValueError):
    pass


def require_bytes(name: str, value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise Poly1305Error(f"{name} must be bytes")
    return value


def validate_one_time_key(one_time_key: bytes) -> bytes:
    require_bytes("one_time_key", one_time_key)
    if len(one_time_key) != KEY_SIZE:
        raise Poly1305Error(f"one-time key must be {KEY_SIZE} bytes")
    return one_time_key


def clamp_r(r_bytes: bytes) -> int:
    require_bytes("r_bytes", r_bytes)
    if len(r_bytes) != R_SIZE:
        raise Poly1305Error(f"r must be {R_SIZE} bytes")

    r = bytearray(r_bytes)

    r[3] &= 15
    r[7] &= 15
    r[11] &= 15
    r[15] &= 15

    r[4] &= 252
    r[8] &= 252
    r[12] &= 252

    return le_bytes_to_number(bytes(r))


def le_bytes_to_number(data: bytes) -> int:
    require_bytes("data", data)

    return int.from_bytes(data, "little")


def number_to_16_le_bytes(number: int) -> bytes:
    if not isinstance(number, int):
        raise Poly1305Error("number must be an integer")
    if not 0 <= number < TAG_MODULUS:
        raise Poly1305Error("number must fit in 128 bits")

    return number.to_bytes(TAG_SIZE, "little")


def poly1305_blocks(message: bytes) -> list:
    require_bytes("message", message)

    return [
        message[index:index + BLOCK_SIZE]
        for index in range(0, len(message), BLOCK_SIZE)
    ]


def encode_block(block: bytes) -> int:
    require_bytes("block", block)
    if not 0 < len(block) <= BLOCK_SIZE:
        raise Poly1305Error("block must contain between 1 and 16 bytes")

    return le_bytes_to_number(block + b"\x01")


def poly1305_mac(message: bytes, one_time_key: bytes) -> bytes:
    require_bytes("message", message)
    validate_one_time_key(one_time_key)

    r = clamp_r(one_time_key[:R_SIZE])
    s = le_bytes_to_number(one_time_key[R_SIZE:])

    accumulator = 0

    for block in poly1305_blocks(message):
        accumulator += encode_block(block)
        accumulator = (accumulator * r) % P

    tag = (accumulator + s) % TAG_MODULUS

    return number_to_16_le_bytes(tag)
