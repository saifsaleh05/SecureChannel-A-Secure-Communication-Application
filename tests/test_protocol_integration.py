import unittest

from securechannel.aead import AeadError, decrypt, encrypt
from securechannel.hkdf import hkdf_expand, hkdf_extract
from securechannel.hmac_sha256 import hmac_sha256
from securechannel.phase_a import finish_phase_a, verify_handshake_tag
from securechannel.phase_b import (
    MESSAGE_TYPE_CHAT,
    MESSAGE_TYPE_CLOSE,
    PhaseBError,
    ProtectedMessage,
    decode_header,
    decode_protected_message,
    encode_protected_message,
    make_phase_b_channels,
)
from securechannel.x25519 import BASE_POINT, x25519


def from_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()))


CLIENT_PRIVATE = from_hex(
    "77076d0a7318a57d3c16c17251b26645"
    "df4c2f87ebc0992ab177fba51db92c2a"
)
SERVER_PRIVATE = from_hex(
    "5dab087e624a8a4b79e17f8b83800ee6"
    "6f3bb1292618b6fd1c2f8b27ff88e0eb"
)
PSK = b"test-only preshared key for integration"
CLIENT_ID = b"client"
SERVER_ID = b"server"


def finish_real_phase_a():
    client_public = x25519(CLIENT_PRIVATE, BASE_POINT)
    server_public = x25519(SERVER_PRIVATE, BASE_POINT)

    client_result = finish_phase_a(
        role="client",
        own_identity=CLIENT_ID,
        peer_identity=SERVER_ID,
        own_private_key=CLIENT_PRIVATE,
        own_public_key=client_public,
        peer_public_key=server_public,
        psk=PSK,
        hmac_sha256=hmac_sha256,
        x25519=x25519,
        hkdf_extract=hkdf_extract,
        hkdf_expand=hkdf_expand,
    )
    server_result = finish_phase_a(
        role="server",
        own_identity=SERVER_ID,
        peer_identity=CLIENT_ID,
        own_private_key=SERVER_PRIVATE,
        own_public_key=server_public,
        peer_public_key=client_public,
        psk=PSK,
        hmac_sha256=hmac_sha256,
        x25519=x25519,
        hkdf_extract=hkdf_extract,
        hkdf_expand=hkdf_expand,
    )

    return client_result, server_result


class ProtocolIntegrationTests(unittest.TestCase):
    def test_phase_a_real_primitives_produce_matching_session_state(self):
        client_result, server_result = finish_real_phase_a()

        self.assertEqual(client_result.transcript, server_result.transcript)
        self.assertEqual(client_result.shared_secret, server_result.shared_secret)
        self.assertEqual(client_result.local_auth_tag, server_result.local_auth_tag)
        self.assertEqual(client_result.session_keys, server_result.session_keys)
        self.assertNotEqual(
            client_result.session_keys.client_to_server_key,
            client_result.session_keys.server_to_client_key,
        )

    def test_phase_a_real_handshake_tag_rejects_tampering_or_wrong_psk(self):
        client_result, server_result = finish_real_phase_a()

        self.assertTrue(
            verify_handshake_tag(
                PSK,
                client_result.transcript,
                server_result.local_auth_tag,
                hmac_sha256,
            )
        )
        self.assertFalse(
            verify_handshake_tag(
                PSK,
                client_result.transcript + b"tampered",
                server_result.local_auth_tag,
                hmac_sha256,
            )
        )
        self.assertFalse(
            verify_handshake_tag(
                b"wrong psk",
                client_result.transcript,
                server_result.local_auth_tag,
                hmac_sha256,
            )
        )

    def test_phase_b_real_aead_exchanges_messages_after_phase_a(self):
        client_result, _ = finish_real_phase_a()
        client_out, client_in = make_phase_b_channels(
            "client",
            client_result.session_keys,
            CLIENT_ID,
            SERVER_ID,
        )
        server_out, server_in = make_phase_b_channels(
            "server",
            client_result.session_keys,
            SERVER_ID,
            CLIENT_ID,
        )

        client_message = client_out.protect(b"hello server", encrypt)
        encoded = encode_protected_message(client_message)
        decoded = decode_protected_message(encoded)

        self.assertEqual(server_in.open(decoded, decrypt), b"hello server")
        self.assertEqual(decode_header(decoded.header).message_type, MESSAGE_TYPE_CHAT)

        server_message = server_out.protect(b"hello client", encrypt)
        self.assertEqual(client_in.open(server_message, decrypt), b"hello client")

    def test_phase_b_real_aead_authenticates_header_as_aad(self):
        client_result, _ = finish_real_phase_a()
        client_out, _ = make_phase_b_channels(
            "client",
            client_result.session_keys,
            CLIENT_ID,
            SERVER_ID,
        )
        _, server_in = make_phase_b_channels(
            "server",
            client_result.session_keys,
            SERVER_ID,
            CLIENT_ID,
        )
        message = client_out.protect(b"header must be authenticated", encrypt)

        tampered_header = bytearray(message.header)
        tampered_header[5] = MESSAGE_TYPE_CLOSE
        tampered_message = ProtectedMessage(
            header=bytes(tampered_header),
            ciphertext=message.ciphertext,
            tag=message.tag,
        )

        with self.assertRaises(AeadError):
            server_in.open(tampered_message, decrypt)

    def test_phase_b_real_aead_rejects_ciphertext_tampering_and_replay(self):
        client_result, _ = finish_real_phase_a()
        client_out, _ = make_phase_b_channels(
            "client",
            client_result.session_keys,
            CLIENT_ID,
            SERVER_ID,
        )
        _, server_in = make_phase_b_channels(
            "server",
            client_result.session_keys,
            SERVER_ID,
            CLIENT_ID,
        )
        message = client_out.protect(b"do not tamper", encrypt)

        tampered_ciphertext = bytearray(message.ciphertext)
        tampered_ciphertext[0] ^= 1
        tampered_message = ProtectedMessage(
            header=message.header,
            ciphertext=bytes(tampered_ciphertext),
            tag=message.tag,
        )
        with self.assertRaises(AeadError):
            server_in.open(tampered_message, decrypt)

        self.assertEqual(server_in.open(message, decrypt), b"do not tamper")
        with self.assertRaises(PhaseBError):
            server_in.open(message, decrypt)


if __name__ == "__main__":
    unittest.main()
