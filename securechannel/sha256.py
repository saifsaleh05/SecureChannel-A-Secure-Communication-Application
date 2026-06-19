DIGEST_SIZE = 32
BLOCK_SIZE = 64
WORD_SIZE = 4
WORD_MASK = 0xFFFFFFFF
SHA256_IMPLEMENTED = True
SHA256_HELPERS_IMPLEMENTED = True


INITIAL_HASH = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)


ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


class Sha256Error(ValueError):
    pass


def require_bytes(name: str, value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise Sha256Error(f"{name} must be bytes")
    return value


def right_rotate(word: int, amount: int) -> int:
    if not 0 <= word <= WORD_MASK:
        raise Sha256Error("word must fit in 32 bits")
    if not 0 <= amount < 32:
        raise Sha256Error("rotation amount must be between 0 and 31")

    return ((word >> amount) | (word << (32 - amount))) & WORD_MASK


def message_bit_length(data: bytes) -> int:
    require_bytes("data", data)
    return len(data) * 8


def pad_message(data: bytes) -> bytes:
    require_bytes("data", data)

    bit_length = message_bit_length(data)
    if bit_length >= 1 << 64:
        raise Sha256Error("message length must fit in 64 bits")

    zero_padding_length = (56 - (len(data) + 1) % BLOCK_SIZE) % BLOCK_SIZE

    return (
        data
        + b"\x80"
        + (b"\x00" * zero_padding_length)
        + bit_length.to_bytes(8, "big")
    )


def split_blocks(padded_message: bytes) -> list:
    require_bytes("padded_message", padded_message)

    if len(padded_message) % BLOCK_SIZE != 0:
        raise Sha256Error("padded message length must be a multiple of 64 bytes")

    return [
        padded_message[offset:offset + BLOCK_SIZE]
        for offset in range(0, len(padded_message), BLOCK_SIZE)
    ]


def words_from_block(block: bytes) -> list:
    require_bytes("block", block)

    if len(block) != BLOCK_SIZE:
        raise Sha256Error("block must be exactly 64 bytes")

    return [
        int.from_bytes(block[offset:offset + WORD_SIZE], "big")
        for offset in range(0, BLOCK_SIZE, WORD_SIZE)
    ]


def _small_sigma0(word: int) -> int:
    return right_rotate(word, 7) ^ right_rotate(word, 18) ^ (word >> 3)


def _small_sigma1(word: int) -> int:
    return right_rotate(word, 17) ^ right_rotate(word, 19) ^ (word >> 10)


def _big_sigma0(word: int) -> int:
    return right_rotate(word, 2) ^ right_rotate(word, 13) ^ right_rotate(word, 22)


def _big_sigma1(word: int) -> int:
    return right_rotate(word, 6) ^ right_rotate(word, 11) ^ right_rotate(word, 25)


def _choice(x_word: int, y_word: int, z_word: int) -> int:
    return (x_word & y_word) ^ (~x_word & z_word)


def _majority(x_word: int, y_word: int, z_word: int) -> int:
    return (x_word & y_word) ^ (x_word & z_word) ^ (y_word & z_word)


def message_schedule(block: bytes) -> list:
    require_bytes("block", block)

    if len(block) != BLOCK_SIZE:
        raise Sha256Error("block must be exactly 64 bytes")

    schedule = words_from_block(block)

    for index in range(16, 64):
        word = (
            _small_sigma1(schedule[index - 2])
            + schedule[index - 7]
            + _small_sigma0(schedule[index - 15])
            + schedule[index - 16]
        ) & WORD_MASK
        schedule.append(word)

    return schedule


def compress_block(state: tuple, block: bytes) -> tuple:
    if not isinstance(state, tuple) or len(state) != 8:
        raise Sha256Error("state must be a tuple of eight 32-bit words")

    for word in state:
        if not isinstance(word, int) or not 0 <= word <= WORD_MASK:
            raise Sha256Error("state words must fit in 32 bits")

    require_bytes("block", block)

    if len(block) != BLOCK_SIZE:
        raise Sha256Error("block must be exactly 64 bytes")

    a_word, b_word, c_word, d_word, e_word, f_word, g_word, h_word = state
    schedule = message_schedule(block)

    for index in range(64):
        temp1 = (
            h_word
            + _big_sigma1(e_word)
            + _choice(e_word, f_word, g_word)
            + ROUND_CONSTANTS[index]
            + schedule[index]
        ) & WORD_MASK

        temp2 = (
            _big_sigma0(a_word)
            + _majority(a_word, b_word, c_word)
        ) & WORD_MASK

        h_word = g_word
        g_word = f_word
        f_word = e_word
        e_word = (d_word + temp1) & WORD_MASK
        d_word = c_word
        c_word = b_word
        b_word = a_word
        a_word = (temp1 + temp2) & WORD_MASK

    return (
        (state[0] + a_word) & WORD_MASK,
        (state[1] + b_word) & WORD_MASK,
        (state[2] + c_word) & WORD_MASK,
        (state[3] + d_word) & WORD_MASK,
        (state[4] + e_word) & WORD_MASK,
        (state[5] + f_word) & WORD_MASK,
        (state[6] + g_word) & WORD_MASK,
        (state[7] + h_word) & WORD_MASK,
    )


def sha256(data: bytes) -> bytes:
    require_bytes("data", data)

    state = INITIAL_HASH

    for block in split_blocks(pad_message(data)):
        state = compress_block(state, block)

    return b"".join(word.to_bytes(WORD_SIZE, "big") for word in state)


def sha256_hex(data: bytes) -> str:
    return sha256(data).hex()
