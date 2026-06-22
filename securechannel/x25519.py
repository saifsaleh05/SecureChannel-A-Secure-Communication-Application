KEY_SIZE = 32
U_COORDINATE_SIZE = 32
BITS = 255
P = (1 << 255) - 19
A24 = 121665
BASE_POINT = bytes([9]) + bytes(31)
X25519_IMPLEMENTED = True
X25519_HELPERS_IMPLEMENTED = True


class X25519Error(ValueError):
    pass


def require_bytes(name: str, value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise X25519Error(f"{name} must be bytes")
    return value


def validate_scalar(scalar: bytes) -> bytes:
    require_bytes("scalar", scalar)
    if len(scalar) != KEY_SIZE:
        raise X25519Error(f"scalar must be {KEY_SIZE} bytes")
    return scalar


def validate_u_coordinate(u_coordinate: bytes) -> bytes:
    require_bytes("u_coordinate", u_coordinate)
    if len(u_coordinate) != U_COORDINATE_SIZE:
        raise X25519Error(f"u-coordinate must be {U_COORDINATE_SIZE} bytes")
    return u_coordinate


def decode_little_endian(data: bytes) -> int:
    require_bytes("data", data)

    return int.from_bytes(data, "little")


def encode_u_coordinate(u_coordinate: int) -> bytes:
    if not isinstance(u_coordinate, int):
        raise X25519Error("u-coordinate must be an integer")

    return (u_coordinate % P).to_bytes(U_COORDINATE_SIZE, "little")


def decode_u_coordinate(u_coordinate: bytes) -> int:
    validate_u_coordinate(u_coordinate)

    masked = bytearray(u_coordinate)
    masked[-1] &= 0x7F

    return decode_little_endian(bytes(masked))


def decode_scalar_25519(scalar: bytes) -> int:
    validate_scalar(scalar)

    clamped = bytearray(scalar)
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64

    return decode_little_endian(bytes(clamped))


def conditional_swap(swap: int, left: int, right: int) -> tuple:
    if swap not in (0, 1):
        raise X25519Error("swap must be 0 or 1")
    if not isinstance(left, int) or not isinstance(right, int):
        raise X25519Error("swap values must be integers")

    mask = -swap
    dummy = mask & (left ^ right)

    return left ^ dummy, right ^ dummy


def x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    validate_scalar(scalar)
    validate_u_coordinate(u_coordinate)

    k = decode_scalar_25519(scalar)
    u = decode_u_coordinate(u_coordinate)

    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0

    for bit_index in range(BITS - 1, -1, -1):
        k_t = (k >> bit_index) & 1
        swap ^= k_t

        x_2, x_3 = conditional_swap(swap, x_2, x_3)
        z_2, z_3 = conditional_swap(swap, z_2, z_3)

        swap = k_t

        a = (x_2 + z_2) % P
        aa = (a * a) % P
        b = (x_2 - z_2) % P
        bb = (b * b) % P
        e = (aa - bb) % P
        c = (x_3 + z_3) % P
        d = (x_3 - z_3) % P
        da = (d * a) % P
        cb = (c * b) % P

        x_3 = ((da + cb) ** 2) % P
        z_3 = (x_1 * ((da - cb) ** 2)) % P
        x_2 = (aa * bb) % P
        z_2 = (e * (aa + A24 * e)) % P

    x_2, x_3 = conditional_swap(swap, x_2, x_3)
    z_2, z_3 = conditional_swap(swap, z_2, z_3)

    result = (x_2 * pow(z_2, P - 2, P)) % P

    return encode_u_coordinate(result)
