WORD_MASK = 0xFFFFFFFF
KEY_SIZE = 32
NONCE_SIZE = 12
BLOCK_SIZE = 64
ROUNDS = 20
CHACHA20_IMPLEMENTED = True
CHACHA20_HELPERS_IMPLEMENTED = True

CONSTANT_WORDS = (
    0x61707865,
    0x3320646E,
    0x79622D32,
    0x6B206574,
)


class ChaCha20Error(ValueError):
    pass


def require_bytes(name: str, value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise ChaCha20Error(f"{name} must be bytes")
    return value


def validate_key(key: bytes) -> bytes:
    require_bytes("key", key)
    if len(key) != KEY_SIZE:
        raise ChaCha20Error(f"key must be {KEY_SIZE} bytes")
    return key


def validate_nonce(nonce: bytes) -> bytes:
    require_bytes("nonce", nonce)
    if len(nonce) != NONCE_SIZE:
        raise ChaCha20Error(f"nonce must be {NONCE_SIZE} bytes")
    return nonce


def validate_counter(counter: int) -> int:
    if not isinstance(counter, int):
        raise ChaCha20Error("counter must be an integer")
    if not 0 <= counter <= WORD_MASK:
        raise ChaCha20Error("counter must fit in 32 bits")
    return counter


def rotate_left(word: int, amount: int) -> int:
    if not isinstance(word, int) or not 0 <= word <= WORD_MASK:
        raise ChaCha20Error("word must fit in 32 bits")
    if not isinstance(amount, int) or not 0 <= amount < 32:
        raise ChaCha20Error("rotation amount must be between 0 and 31")

    return ((word << amount) | (word >> (32 - amount))) & WORD_MASK


def words_from_bytes(data: bytes) -> list:
    require_bytes("data", data)
    if len(data) % 4 != 0:
        raise ChaCha20Error("data length must be a multiple of 4 bytes")

    return [
        int.from_bytes(data[index:index + 4], "little")
        for index in range(0, len(data), 4)
    ]


def serialize_words(words: list) -> bytes:
    if not isinstance(words, list):
        raise ChaCha20Error("words must be a list")
    for word in words:
        if not isinstance(word, int) or not 0 <= word <= WORD_MASK:
            raise ChaCha20Error("each word must fit in 32 bits")

    return b"".join(word.to_bytes(4, "little") for word in words)


def quarter_round(a_word: int, b_word: int, c_word: int, d_word: int) -> tuple:
    for word in (a_word, b_word, c_word, d_word):
        if not isinstance(word, int) or not 0 <= word <= WORD_MASK:
            raise ChaCha20Error("quarter-round words must fit in 32 bits")

    a_word = (a_word + b_word) & WORD_MASK
    d_word ^= a_word
    d_word = rotate_left(d_word, 16)

    c_word = (c_word + d_word) & WORD_MASK
    b_word ^= c_word
    b_word = rotate_left(b_word, 12)

    a_word = (a_word + b_word) & WORD_MASK
    d_word ^= a_word
    d_word = rotate_left(d_word, 8)

    c_word = (c_word + d_word) & WORD_MASK
    b_word ^= c_word
    b_word = rotate_left(b_word, 7)

    return a_word, b_word, c_word, d_word


def quarter_round_state(state: list, a_index: int, b_index: int, c_index: int, d_index: int) -> list:
    if not isinstance(state, list) or len(state) != 16:
        raise ChaCha20Error("state must be a list of 16 words")
    for word in state:
        if not isinstance(word, int) or not 0 <= word <= WORD_MASK:
            raise ChaCha20Error("state words must fit in 32 bits")
    for index in (a_index, b_index, c_index, d_index):
        if not isinstance(index, int) or not 0 <= index < 16:
            raise ChaCha20Error("quarter-round index must be between 0 and 15")

    state = state.copy()
    (
        state[a_index],
        state[b_index],
        state[c_index],
        state[d_index],
    ) = quarter_round(
        state[a_index],
        state[b_index],
        state[c_index],
        state[d_index],
    )

    return state


def initial_state(key: bytes, counter: int, nonce: bytes) -> list:
    validate_key(key)
    validate_counter(counter)
    validate_nonce(nonce)

    return (
        list(CONSTANT_WORDS)
        + words_from_bytes(key)
        + [counter]
        + words_from_bytes(nonce)
    )


def inner_block(state: list) -> list:
    if not isinstance(state, list) or len(state) != 16:
        raise ChaCha20Error("state must be a list of 16 words")
    for word in state:
        if not isinstance(word, int) or not 0 <= word <= WORD_MASK:
            raise ChaCha20Error("state words must fit in 32 bits")

    state = quarter_round_state(state, 0, 4, 8, 12)
    state = quarter_round_state(state, 1, 5, 9, 13)
    state = quarter_round_state(state, 2, 6, 10, 14)
    state = quarter_round_state(state, 3, 7, 11, 15)

    state = quarter_round_state(state, 0, 5, 10, 15)
    state = quarter_round_state(state, 1, 6, 11, 12)
    state = quarter_round_state(state, 2, 7, 8, 13)
    state = quarter_round_state(state, 3, 4, 9, 14)

    return state


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    validate_key(key)
    validate_counter(counter)
    validate_nonce(nonce)

    start_state = initial_state(key, counter, nonce)
    working_state = start_state.copy()

    for _ in range(ROUNDS // 2):
        working_state = inner_block(working_state)

    final_state = [
        (working_state[index] + start_state[index]) & WORD_MASK
        for index in range(16)
    ]

    return serialize_words(final_state)


def chacha20_encrypt(key: bytes, counter: int, nonce: bytes, plaintext: bytes) -> bytes:
    validate_key(key)
    validate_counter(counter)
    validate_nonce(nonce)
    require_bytes("plaintext", plaintext)

    ciphertext = bytearray()

    for block_index in range(0, len(plaintext), BLOCK_SIZE):
        block_counter = counter + (block_index // BLOCK_SIZE)
        if block_counter > WORD_MASK:
            raise ChaCha20Error("counter would overflow")

        keystream = chacha20_block(key, block_counter, nonce)
        block = plaintext[block_index:block_index + BLOCK_SIZE]

        ciphertext.extend(
            byte ^ keystream[index]
            for index, byte in enumerate(block)
        )

    return bytes(ciphertext)


def chacha20_decrypt(key: bytes, counter: int, nonce: bytes, ciphertext: bytes) -> bytes:
    return chacha20_encrypt(key, counter, nonce, ciphertext)
