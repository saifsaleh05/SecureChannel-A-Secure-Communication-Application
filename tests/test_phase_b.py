import unittest

from securechannel.phase_a import SessionKeys
from securechannel.phase_b import (
    AEAD_TAG_SIZE,
    MESSAGE_TYPE_CHAT,
    MESSAGE_TYPE_CLOSE,
    InboundChannel,
    MessageHeader,
    OutboundChannel,
    PhaseBError,
    ProtectedMessage,
    decode_header,
    decode_protected_message,
    encode_header,
    encode_protected_message,
    make_message_nonce,
    make_phase_b_channels,
)


def fake_tag(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
    seed = 0
    for data in (key, nonce, ciphertext, associated_data):
        for index, value in enumerate(data):
            seed = (seed + (index + 1) * value) % 256
    return bytes((seed + index) % 256 for index in range(AEAD_TAG_SIZE))


def fake_aead_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    associated_data: bytes,
):
    mask = fake_tag(key, nonce, b"", associated_data)
    ciphertext = bytes(
        value ^ mask[index % len(mask)]
        for index, value in enumerate(plaintext)
    )
    return ciphertext, fake_tag(key, nonce, ciphertext, associated_data)


def fake_aead_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes,
    tag: bytes,
) -> bytes:
    expected_tag = fake_tag(key, nonce, ciphertext, associated_data)
    if expected_tag != tag:
        raise PhaseBError("authentication failed")

    mask = fake_tag(key, nonce, b"", associated_data)
    return bytes(
        value ^ mask[index % len(mask)]
        for index, value in enumerate(ciphertext)
    )


class PhaseBTests(unittest.TestCase):
    def test_header_round_trip(self):
        header = MessageHeader(
            version=1,
            message_type=MESSAGE_TYPE_CHAT,
            sender=b"client",
            sequence_number=7,
        )

        encoded = encode_header(header)
        decoded = decode_header(encoded)

        self.assertEqual(decoded, header)

    def test_header_rejects_unknown_message_type(self):
        with self.assertRaises(PhaseBError):
            encode_header(
                MessageHeader(
                    version=1,
                    message_type=99,
                    sender=b"client",
                    sequence_number=0,
                )
            )

    def test_nonce_is_12_bytes_and_changes_with_sequence(self):
        base_nonce = b"n" * 12

        first = make_message_nonce(base_nonce, 0)
        second = make_message_nonce(base_nonce, 1)

        self.assertEqual(len(first), 12)
        self.assertEqual(len(second), 12)
        self.assertNotEqual(first, second)

    def test_protected_message_round_trip(self):
        message = ProtectedMessage(
            header=encode_header(
                MessageHeader(1, MESSAGE_TYPE_CHAT, b"client", 0)
            ),
            ciphertext=b"encrypted",
            tag=b"t" * 16,
        )

        encoded = encode_protected_message(message)
        decoded = decode_protected_message(encoded)

        self.assertEqual(decoded, message)

    def test_outbound_channel_authenticates_plaintext_header_as_aad(self):
        calls = []

        def recording_encrypt(
            key: bytes,
            nonce: bytes,
            plaintext: bytes,
            associated_data: bytes,
        ):
            calls.append((key, nonce, plaintext, associated_data))
            return fake_aead_encrypt(key, nonce, plaintext, associated_data)

        channel = OutboundChannel(
            key=b"k" * 32,
            base_nonce=b"n" * 12,
            sender=b"client",
        )

        message = channel.protect(b"hello", recording_encrypt)

        self.assertEqual(channel.next_sequence_number, 1)
        self.assertEqual(calls[0][2], b"hello")
        self.assertEqual(calls[0][3], message.header)
        self.assertEqual(decode_header(message.header).sequence_number, 0)

    def test_inbound_channel_opens_valid_message(self):
        outbound = OutboundChannel(b"k" * 32, b"n" * 12, b"client")
        inbound = InboundChannel(b"k" * 32, b"n" * 12, b"client")

        message = outbound.protect(b"hello", fake_aead_encrypt)
        plaintext = inbound.open(message, fake_aead_decrypt)

        self.assertEqual(plaintext, b"hello")
        self.assertEqual(inbound.next_sequence_number, 1)

    def test_header_tampering_causes_authentication_failure(self):
        outbound = OutboundChannel(b"k" * 32, b"n" * 12, b"client")
        inbound = InboundChannel(b"k" * 32, b"n" * 12, b"client")
        message = outbound.protect(b"hello", fake_aead_encrypt)
        tampered_header = bytearray(message.header)
        tampered_header[-1] ^= 1

        tampered = ProtectedMessage(
            header=bytes(tampered_header),
            ciphertext=message.ciphertext,
            tag=message.tag,
        )

        with self.assertRaises(PhaseBError):
            inbound.open(tampered, fake_aead_decrypt)

    def test_replayed_message_is_rejected(self):
        outbound = OutboundChannel(b"k" * 32, b"n" * 12, b"client")
        inbound = InboundChannel(b"k" * 32, b"n" * 12, b"client")
        message = outbound.protect(b"hello", fake_aead_encrypt)

        self.assertEqual(inbound.open(message, fake_aead_decrypt), b"hello")
        with self.assertRaises(PhaseBError):
            inbound.open(message, fake_aead_decrypt)

    def test_out_of_order_message_is_rejected(self):
        outbound = OutboundChannel(b"k" * 32, b"n" * 12, b"client")
        inbound = InboundChannel(b"k" * 32, b"n" * 12, b"client")
        outbound.protect(b"first", fake_aead_encrypt)
        second = outbound.protect(b"second", fake_aead_encrypt)

        with self.assertRaises(PhaseBError):
            inbound.open(second, fake_aead_decrypt)

    def test_close_message_type_is_encoded(self):
        outbound = OutboundChannel(b"k" * 32, b"n" * 12, b"client")

        message = outbound.protect(b"", fake_aead_encrypt, MESSAGE_TYPE_CLOSE)

        self.assertEqual(decode_header(message.header).message_type, MESSAGE_TYPE_CLOSE)

    def test_make_phase_b_channels_uses_directional_keys(self):
        session_keys = SessionKeys(
            client_to_server_key=b"c" * 32,
            client_to_server_nonce=b"1" * 12,
            server_to_client_key=b"s" * 32,
            server_to_client_nonce=b"2" * 12,
        )

        client_out, client_in = make_phase_b_channels(
            "client",
            session_keys,
            b"client",
            b"server",
        )
        server_out, server_in = make_phase_b_channels(
            "server",
            session_keys,
            b"server",
            b"client",
        )

        self.assertEqual(client_out.key, server_in.key)
        self.assertEqual(client_out.base_nonce, server_in.base_nonce)
        self.assertEqual(server_out.key, client_in.key)
        self.assertEqual(server_out.base_nonce, client_in.base_nonce)


if __name__ == "__main__":
    unittest.main()
