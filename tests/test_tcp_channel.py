import socket
import threading
import unittest

from securechannel.phase_b import MESSAGE_TYPE_CHAT, MESSAGE_TYPE_CLOSE
from securechannel.tcp_channel import (
    HandshakeError,
    NetworkError,
    decode_handshake_hello,
    encode_handshake_hello,
    establish_secure_channel,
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
PSK = b"test-only tcp preshared key"
CLIENT_ID = b"client"
SERVER_ID = b"server"


def socket_pair():
    return socket.socketpair()


class TcpChannelTests(unittest.TestCase):
    def test_handshake_hello_round_trip(self):
        public_key = x25519(CLIENT_PRIVATE, BASE_POINT)
        hello = encode_handshake_hello(CLIENT_ID, public_key)
        decoded = decode_handshake_hello(hello)

        self.assertEqual(decoded.identity, CLIENT_ID)
        self.assertEqual(decoded.public_key, public_key)

    def test_establish_secure_channel_and_exchange_messages(self):
        client_sock, server_sock = socket_pair()
        server_state = {}

        def server_worker():
            with server_sock:
                channel = establish_secure_channel(
                    server_sock,
                    "server",
                    SERVER_ID,
                    CLIENT_ID,
                    PSK,
                    private_key=SERVER_PRIVATE,
                )
                message_type, plaintext = channel.receive()
                server_state["received"] = (message_type, plaintext)
                channel.send(b"hello client")

        thread = threading.Thread(target=server_worker)
        thread.start()

        with client_sock:
            channel = establish_secure_channel(
                client_sock,
                "client",
                CLIENT_ID,
                SERVER_ID,
                PSK,
                private_key=CLIENT_PRIVATE,
            )
            channel.send(b"hello server")
            message_type, plaintext = channel.receive()

        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(server_state["received"], (MESSAGE_TYPE_CHAT, b"hello server"))
        self.assertEqual((message_type, plaintext), (MESSAGE_TYPE_CHAT, b"hello client"))

    def test_close_message_round_trip(self):
        client_sock, server_sock = socket_pair()
        server_state = {}

        def server_worker():
            with server_sock:
                channel = establish_secure_channel(
                    server_sock,
                    "server",
                    SERVER_ID,
                    CLIENT_ID,
                    PSK,
                    private_key=SERVER_PRIVATE,
                )
                server_state["received"] = channel.receive()

        thread = threading.Thread(target=server_worker)
        thread.start()

        with client_sock:
            channel = establish_secure_channel(
                client_sock,
                "client",
                CLIENT_ID,
                SERVER_ID,
                PSK,
                private_key=CLIENT_PRIVATE,
            )
            channel.send(b"", MESSAGE_TYPE_CLOSE)

        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(server_state["received"], (MESSAGE_TYPE_CLOSE, b""))

    def test_wrong_psk_aborts_handshake(self):
        client_sock, server_sock = socket_pair()
        server_state = {}

        def server_worker():
            with server_sock:
                try:
                    establish_secure_channel(
                        server_sock,
                        "server",
                        SERVER_ID,
                        CLIENT_ID,
                        PSK,
                        private_key=SERVER_PRIVATE,
                    )
                except Exception as exc:
                    server_state["error"] = exc

        thread = threading.Thread(target=server_worker)
        thread.start()

        with client_sock:
            with self.assertRaises((HandshakeError, NetworkError, OSError)):
                establish_secure_channel(
                    client_sock,
                    "client",
                    CLIENT_ID,
                    SERVER_ID,
                    b"wrong psk",
                    private_key=CLIENT_PRIVATE,
                )

        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(server_state.get("error"), HandshakeError)


if __name__ == "__main__":
    unittest.main()
