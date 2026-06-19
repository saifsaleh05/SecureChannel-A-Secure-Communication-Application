from dataclasses import dataclass
from typing import Callable, Tuple

from securechannel.phase_a import NONCE_SIZE, PROTOCOL_VERSION, SessionKeys, normalize_identity


AEAD_TAG_SIZE = 16
HEADER_MAGIC = b"SCB1"
HEADER_FIXED_SIZE = 4 + 1 + 1 + 8 + 1
MAX_SENDER_SIZE = 255
MAX_CIPHERTEXT_SIZE = 2**32 - 1
MESSAGE_TYPE_CHAT = 1
MESSAGE_TYPE_CLOSE = 2

AeadEncryptFunction = Callable[[bytes, bytes, bytes, bytes], Tuple[bytes, bytes]]
AeadDecryptFunction = Callable[[bytes, bytes, bytes, bytes, bytes], bytes]


class PhaseBError(ValueError):
    pass


@dataclass(frozen=True)
class MessageHeader:
    version: int
    message_type: int
    sender: bytes
    sequence_number: int


@dataclass(frozen=True)
class ProtectedMessage:
    header: bytes
    ciphertext: bytes
    tag: bytes


@dataclass
class OutboundChannel:
    key: bytes
    base_nonce: bytes
    sender: bytes
    next_sequence_number: int = 0

    def protect(
        self,
        plaintext: bytes,
        aead_encrypt: AeadEncryptFunction,
        message_type: int = MESSAGE_TYPE_CHAT,
    ) -> ProtectedMessage:
        if not isinstance(plaintext, bytes):
            raise PhaseBError("plaintext must be bytes")

        sequence_number = self.next_sequence_number
        header = encode_header(
            MessageHeader(
                version=PROTOCOL_VERSION,
                message_type=message_type,
                sender=self.sender,
                sequence_number=sequence_number,
            )
        )
        nonce = make_message_nonce(self.base_nonce, sequence_number)
        ciphertext, tag = aead_encrypt(self.key, nonce, plaintext, header)
        validate_ciphertext(ciphertext)
        validate_tag(tag)

        self.next_sequence_number += 1
        return ProtectedMessage(header=header, ciphertext=ciphertext, tag=tag)


@dataclass
class InboundChannel:
    key: bytes
    base_nonce: bytes
    expected_sender: bytes
    next_sequence_number: int = 0

    def open(
        self,
        message: ProtectedMessage,
        aead_decrypt: AeadDecryptFunction,
    ) -> bytes:
        header = decode_header(message.header)
        if header.sender != self.expected_sender:
            raise PhaseBError("message sender does not match this channel")
        if header.sequence_number != self.next_sequence_number:
            raise PhaseBError("message sequence number was replayed or reordered")

        validate_ciphertext(message.ciphertext)
        validate_tag(message.tag)
        nonce = make_message_nonce(self.base_nonce, header.sequence_number)
        plaintext = aead_decrypt(
            self.key,
            nonce,
            message.ciphertext,
            message.header,
            message.tag,
        )
        if not isinstance(plaintext, bytes):
            raise PhaseBError("AEAD decrypt function must return bytes")

        self.next_sequence_number += 1
        return plaintext


def validate_message_type(message_type: int) -> int:
    if message_type not in (MESSAGE_TYPE_CHAT, MESSAGE_TYPE_CLOSE):
        raise PhaseBError("unknown message type")
    return message_type


def validate_sequence_number(sequence_number: int) -> int:
    if not isinstance(sequence_number, int):
        raise PhaseBError("sequence number must be an integer")
    if not 0 <= sequence_number < 2**64:
        raise PhaseBError("sequence number must fit in 64 bits")
    return sequence_number


def validate_base_nonce(base_nonce: bytes) -> bytes:
    if not isinstance(base_nonce, bytes):
        raise PhaseBError("base nonce must be bytes")
    if len(base_nonce) != NONCE_SIZE:
        raise PhaseBError(f"base nonce must be {NONCE_SIZE} bytes")
    return base_nonce


def validate_ciphertext(ciphertext: bytes) -> bytes:
    if not isinstance(ciphertext, bytes):
        raise PhaseBError("ciphertext must be bytes")
    if len(ciphertext) > MAX_CIPHERTEXT_SIZE:
        raise PhaseBError("ciphertext is too large")
    return ciphertext


def validate_tag(tag: bytes) -> bytes:
    if not isinstance(tag, bytes):
        raise PhaseBError("tag must be bytes")
    if len(tag) != AEAD_TAG_SIZE:
        raise PhaseBError(f"AEAD tag must be {AEAD_TAG_SIZE} bytes")
    return tag


def encode_header(header: MessageHeader) -> bytes:
    sender = normalize_identity(header.sender)
    if len(sender) > MAX_SENDER_SIZE:
        raise PhaseBError(f"sender must be at most {MAX_SENDER_SIZE} bytes")
    if not 0 <= header.version <= 255:
        raise PhaseBError("version must fit in one byte")
    validate_message_type(header.message_type)
    validate_sequence_number(header.sequence_number)

    return b"".join(
        [
            HEADER_MAGIC,
            bytes([header.version]),
            bytes([header.message_type]),
            header.sequence_number.to_bytes(8, "big"),
            bytes([len(sender)]),
            sender,
        ]
    )


def decode_header(data: bytes) -> MessageHeader:
    if not isinstance(data, bytes):
        raise PhaseBError("header must be bytes")
    if len(data) < HEADER_FIXED_SIZE:
        raise PhaseBError("header is too short")
    if data[:4] != HEADER_MAGIC:
        raise PhaseBError("header magic mismatch")

    version = data[4]
    if version != PROTOCOL_VERSION:
        raise PhaseBError("unsupported protocol version")

    message_type = validate_message_type(data[5])
    sequence_number = int.from_bytes(data[6:14], "big")
    sender_size = data[14]
    expected_size = HEADER_FIXED_SIZE + sender_size
    if len(data) != expected_size:
        raise PhaseBError("header length does not match sender length")

    sender = data[15:]
    normalize_identity(sender)
    return MessageHeader(
        version=version,
        message_type=message_type,
        sender=sender,
        sequence_number=sequence_number,
    )


def make_message_nonce(base_nonce: bytes, sequence_number: int) -> bytes:
    base_nonce = validate_base_nonce(base_nonce)
    validate_sequence_number(sequence_number)

    prefix = base_nonce[:4]
    counter = int.from_bytes(base_nonce[4:], "big") ^ sequence_number
    return prefix + counter.to_bytes(8, "big")


def encode_protected_message(message: ProtectedMessage) -> bytes:
    header_size = len(message.header)
    ciphertext_size = len(message.ciphertext)
    if header_size > 65535:
        raise PhaseBError("header is too large")
    validate_ciphertext(message.ciphertext)
    validate_tag(message.tag)

    return b"".join(
        [
            header_size.to_bytes(2, "big"),
            message.header,
            ciphertext_size.to_bytes(4, "big"),
            message.ciphertext,
            message.tag,
        ]
    )


def decode_protected_message(data: bytes) -> ProtectedMessage:
    if not isinstance(data, bytes):
        raise PhaseBError("protected message must be bytes")
    if len(data) < 2 + 4 + AEAD_TAG_SIZE:
        raise PhaseBError("protected message is too short")

    header_size = int.from_bytes(data[:2], "big")
    header_start = 2
    header_end = header_start + header_size
    ciphertext_size_start = header_end
    ciphertext_size_end = ciphertext_size_start + 4
    if len(data) < ciphertext_size_end + AEAD_TAG_SIZE:
        raise PhaseBError("protected message is truncated")

    ciphertext_size = int.from_bytes(
        data[ciphertext_size_start:ciphertext_size_end],
        "big",
    )
    ciphertext_start = ciphertext_size_end
    ciphertext_end = ciphertext_start + ciphertext_size
    tag_start = ciphertext_end
    tag_end = tag_start + AEAD_TAG_SIZE
    if len(data) != tag_end:
        raise PhaseBError("protected message has trailing or missing bytes")

    message = ProtectedMessage(
        header=data[header_start:header_end],
        ciphertext=data[ciphertext_start:ciphertext_end],
        tag=data[tag_start:tag_end],
    )
    decode_header(message.header)
    validate_ciphertext(message.ciphertext)
    validate_tag(message.tag)
    return message


def make_phase_b_channels(
    role: str,
    session_keys: SessionKeys,
    own_identity: bytes,
    peer_identity: bytes,
) -> Tuple[OutboundChannel, InboundChannel]:
    own_id = normalize_identity(own_identity)
    peer_id = normalize_identity(peer_identity)

    if role == "client":
        outbound_key = session_keys.client_to_server_key
        outbound_nonce = session_keys.client_to_server_nonce
        inbound_key = session_keys.server_to_client_key
        inbound_nonce = session_keys.server_to_client_nonce
    elif role == "server":
        outbound_key = session_keys.server_to_client_key
        outbound_nonce = session_keys.server_to_client_nonce
        inbound_key = session_keys.client_to_server_key
        inbound_nonce = session_keys.client_to_server_nonce
    else:
        raise PhaseBError("role must be 'client' or 'server'")

    return (
        OutboundChannel(outbound_key, outbound_nonce, own_id),
        InboundChannel(inbound_key, inbound_nonce, peer_id),
    )
