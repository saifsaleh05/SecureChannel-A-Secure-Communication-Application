from securechannel.chacha20 import KEY_SIZE, NONCE_SIZE, chacha20_block, chacha20_encrypt
from securechannel.poly1305 import TAG_SIZE, poly1305_mac


AEAD_IMPLEMENTED = True
BLOCK_SIZE = 16


class AeadError(ValueError):
    pass


def require_bytes(name: str, value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise AeadError(f"{name} must be bytes")
    return value


def validate_key(key: bytes) -> bytes:
    require_bytes("key", key)
    if len(key) != KEY_SIZE:
        raise AeadError(f"key must be {KEY_SIZE} bytes")
    return key


def validate_nonce(nonce: bytes) -> bytes:
    require_bytes("nonce", nonce)
    if len(nonce) != NONCE_SIZE:
        raise AeadError(f"nonce must be {NONCE_SIZE} bytes")
    return nonce


def validate_tag(tag: bytes) -> bytes:
    require_bytes("tag", tag)
    if len(tag) != TAG_SIZE:
        raise AeadError(f"tag must be {TAG_SIZE} bytes")
    return tag


def constant_time_equal(left: bytes, right: bytes) -> bool:
    require_bytes("left", left)
    require_bytes("right", right)
    if len(left) != len(right):
        return False

    difference = 0
    for left_byte, right_byte in zip(left, right):
        difference |= left_byte ^ right_byte
    return difference == 0


def pad16(data: bytes) -> bytes:
    require_bytes("data", data)

    padding_length = (-len(data)) % BLOCK_SIZE
    return b"\x00" * padding_length


def make_poly1305_key(key: bytes, nonce: bytes) -> bytes:
    validate_key(key)
    validate_nonce(nonce)

    return chacha20_block(key, 0, nonce)[:32]


def build_mac_data(associated_data: bytes, ciphertext: bytes) -> bytes:
    require_bytes("associated_data", associated_data)
    require_bytes("ciphertext", ciphertext)

    if len(associated_data) >= 1 << 64:
        raise AeadError("associated data length must fit in 64 bits")
    if len(ciphertext) >= 1 << 64:
        raise AeadError("ciphertext length must fit in 64 bits")

    return (
        associated_data
        + pad16(associated_data)
        + ciphertext
        + pad16(ciphertext)
        + len(associated_data).to_bytes(8, "little")
        + len(ciphertext).to_bytes(8, "little")
    )


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, associated_data: bytes) -> tuple:
    validate_key(key)
    validate_nonce(nonce)
    require_bytes("plaintext", plaintext)
    require_bytes("associated_data", associated_data)

    one_time_key = make_poly1305_key(key, nonce)
    ciphertext = chacha20_encrypt(key, 1, nonce, plaintext)
    mac_data = build_mac_data(associated_data, ciphertext)
    tag = poly1305_mac(mac_data, one_time_key)

    return ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes, tag: bytes) -> bytes:
    validate_key(key)
    validate_nonce(nonce)
    require_bytes("ciphertext", ciphertext)
    require_bytes("associated_data", associated_data)
    validate_tag(tag)

    one_time_key = make_poly1305_key(key, nonce)
    mac_data = build_mac_data(associated_data, ciphertext)
    expected_tag = poly1305_mac(mac_data, one_time_key)

    if not constant_time_equal(tag, expected_tag):
        raise AeadError("invalid authentication tag")

    return chacha20_encrypt(key, 1, nonce, ciphertext)
