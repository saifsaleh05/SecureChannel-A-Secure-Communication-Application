from dataclasses import dataclass
import socket

from securechannel.aead import decrypt, encrypt
from securechannel.hkdf import hkdf_expand, hkdf_extract
from securechannel.hmac_sha256 import hmac_sha256
from securechannel.phase_a import (
    HANDSHAKE_TAG_SIZE,
    PROTOCOL_VERSION,
    X25519_BASE_POINT,
    PhaseAError,
    PhaseAResult,
    compute_handshake_tag,
    finish_phase_a,
    generate_ephemeral_key_pair,
    normalize_identity,
    validate_private_key,
    validate_public_key,
    validate_psk,
    verify_handshake_tag,
)
from securechannel.phase_b import (
    MESSAGE_TYPE_CHAT,
    InboundChannel,
    OutboundChannel,
    ProtectedMessage,
    decode_header,
    decode_protected_message,
    encode_protected_message,
    make_phase_b_channels,
)
from securechannel.x25519 import x25519


FRAME_SIZE_BYTES = 4
MAX_FRAME_SIZE = 2**20
HELLO_MAGIC = b"SCH1"
TAG_MAGIC = b"SCT1"


class NetworkError(ConnectionError):
    pass


class HandshakeError(NetworkError):
    pass


@dataclass(frozen=True)
class HandshakeHello:
    identity: bytes
    public_key: bytes


@dataclass
class SecureConnection:
    socket: socket.socket
    outbound: OutboundChannel
    inbound: InboundChannel

    def send(self, plaintext: bytes, message_type: int = MESSAGE_TYPE_CHAT) -> None:
        message = self.outbound.protect(plaintext, encrypt, message_type)
        send_frame(self.socket, encode_protected_message(message))

    def receive(self) -> tuple:
        message = decode_protected_message(receive_frame(self.socket))
        header = decode_header(message.header)
        plaintext = self.inbound.open(message, decrypt)
        return header.message_type, plaintext


def read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if chunk == b"":
            raise NetworkError("connection closed while reading")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if not isinstance(payload, bytes):
        raise NetworkError("frame payload must be bytes")
    if len(payload) > MAX_FRAME_SIZE:
        raise NetworkError("frame payload is too large")

    sock.sendall(len(payload).to_bytes(FRAME_SIZE_BYTES, "big") + payload)


def receive_frame(sock: socket.socket) -> bytes:
    size = int.from_bytes(read_exact(sock, FRAME_SIZE_BYTES), "big")
    if size > MAX_FRAME_SIZE:
        raise NetworkError("frame payload is too large")
    return read_exact(sock, size)


def encode_handshake_hello(identity: bytes, public_key: bytes) -> bytes:
    identity = normalize_identity(identity)
    public_key = validate_public_key(public_key)
    if len(identity) > 255:
        raise HandshakeError("identity is too long for handshake hello")

    return b"".join(
        [
            HELLO_MAGIC,
            bytes([PROTOCOL_VERSION]),
            bytes([len(identity)]),
            identity,
            public_key,
        ]
    )


def decode_handshake_hello(payload: bytes) -> HandshakeHello:
    if not isinstance(payload, bytes):
        raise HandshakeError("handshake hello must be bytes")
    if len(payload) < len(HELLO_MAGIC) + 2 + 32:
        raise HandshakeError("handshake hello is too short")
    if payload[:4] != HELLO_MAGIC:
        raise HandshakeError("handshake hello magic mismatch")
    if payload[4] != PROTOCOL_VERSION:
        raise HandshakeError("unsupported handshake protocol version")

    identity_size = payload[5]
    identity_start = 6
    identity_end = identity_start + identity_size
    public_key_end = identity_end + 32
    if len(payload) != public_key_end:
        raise HandshakeError("handshake hello length is invalid")

    identity = normalize_identity(payload[identity_start:identity_end])
    public_key = validate_public_key(payload[identity_end:public_key_end])
    return HandshakeHello(identity=identity, public_key=public_key)


def encode_handshake_tag(tag: bytes) -> bytes:
    if not isinstance(tag, bytes) or len(tag) != HANDSHAKE_TAG_SIZE:
        raise HandshakeError("handshake tag has the wrong length")
    return TAG_MAGIC + tag


def decode_handshake_tag(payload: bytes) -> bytes:
    if not isinstance(payload, bytes):
        raise HandshakeError("handshake tag must be bytes")
    if len(payload) != len(TAG_MAGIC) + HANDSHAKE_TAG_SIZE:
        raise HandshakeError("handshake tag length is invalid")
    if payload[:4] != TAG_MAGIC:
        raise HandshakeError("handshake tag magic mismatch")
    return payload[4:]


def _ensure_peer_identity(expected_identity: bytes, actual_identity: bytes) -> None:
    if normalize_identity(expected_identity) != normalize_identity(actual_identity):
        raise HandshakeError("peer identity mismatch")


def _make_own_hello(identity: bytes, private_key: bytes) -> tuple:
    if private_key is None:
        key_pair = generate_ephemeral_key_pair(x25519)
        return key_pair.private_key, key_pair.public_key, encode_handshake_hello(identity, key_pair.public_key)

    private_key = validate_private_key(private_key)
    public_key = x25519(private_key, X25519_BASE_POINT)
    validate_public_key(public_key)
    return private_key, public_key, encode_handshake_hello(identity, public_key)


def perform_handshake(
    sock: socket.socket,
    role: str,
    own_identity: bytes,
    peer_identity: bytes,
    psk: bytes,
    private_key: bytes = None,
) -> PhaseAResult:
    if role not in ("client", "server"):
        raise HandshakeError("role must be 'client' or 'server'")

    own_identity = normalize_identity(own_identity)
    peer_identity = normalize_identity(peer_identity)
    validate_psk(psk)
    own_private_key, own_public_key, own_hello = _make_own_hello(own_identity, private_key)

    if role == "client":
        send_frame(sock, own_hello)
        peer_hello = decode_handshake_hello(receive_frame(sock))
        _ensure_peer_identity(peer_identity, peer_hello.identity)

        result = finish_phase_a(
            role="client",
            own_identity=own_identity,
            peer_identity=peer_identity,
            own_private_key=own_private_key,
            own_public_key=own_public_key,
            peer_public_key=peer_hello.public_key,
            psk=psk,
            hmac_sha256=hmac_sha256,
            x25519=x25519,
            hkdf_extract=hkdf_extract,
            hkdf_expand=hkdf_expand,
        )
        send_frame(sock, encode_handshake_tag(result.local_auth_tag))
        peer_tag = decode_handshake_tag(receive_frame(sock))
        if not verify_handshake_tag(psk, result.transcript, peer_tag, hmac_sha256):
            raise HandshakeError("peer handshake authentication failed")
        return result

    peer_hello = decode_handshake_hello(receive_frame(sock))
    _ensure_peer_identity(peer_identity, peer_hello.identity)
    send_frame(sock, own_hello)

    result = finish_phase_a(
        role="server",
        own_identity=own_identity,
        peer_identity=peer_identity,
        own_private_key=own_private_key,
        own_public_key=own_public_key,
        peer_public_key=peer_hello.public_key,
        psk=psk,
        hmac_sha256=hmac_sha256,
        x25519=x25519,
        hkdf_extract=hkdf_extract,
        hkdf_expand=hkdf_expand,
    )
    peer_tag = decode_handshake_tag(receive_frame(sock))
    if not verify_handshake_tag(psk, result.transcript, peer_tag, hmac_sha256):
        raise HandshakeError("peer handshake authentication failed")
    send_frame(sock, encode_handshake_tag(result.local_auth_tag))
    return result


def establish_secure_channel(
    sock: socket.socket,
    role: str,
    own_identity: bytes,
    peer_identity: bytes,
    psk: bytes,
    private_key: bytes = None,
) -> SecureConnection:
    try:
        phase_a_result = perform_handshake(
            sock,
            role,
            own_identity,
            peer_identity,
            psk,
            private_key=private_key,
        )
    except PhaseAError as exc:
        raise HandshakeError(str(exc)) from exc

    outbound, inbound = make_phase_b_channels(
        role,
        phase_a_result.session_keys,
        own_identity,
        peer_identity,
    )
    return SecureConnection(sock, outbound, inbound)
