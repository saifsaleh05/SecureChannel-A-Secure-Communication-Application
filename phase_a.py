from dataclasses import dataclass
from typing import Callable, Literal, Union
import secrets


PROTOCOL_NAME = b"SecureChannel"
TRANSCRIPT_CONTEXT = b"SecureChannel Phase A transcript"
KEY_SCHEDULE_CONTEXT = b"SecureChannel Phase A key schedule"
PROTOCOL_VERSION = 1
X25519_KEY_SIZE = 32
HANDSHAKE_TAG_SIZE = 32
SESSION_KEY_SIZE = 32
NONCE_SIZE = 12
KEY_MATERIAL_SIZE = SESSION_KEY_SIZE + NONCE_SIZE
MAX_IDENTITY_SIZE = 255
X25519_BASE_POINT = bytes([9]) + bytes(31)

Role = Literal["client", "server"]
X25519Function = Callable[[bytes, bytes], bytes]
HmacSha256Function = Callable[[bytes, bytes], bytes]
HkdfExtractFunction = Callable[[bytes, bytes], bytes]
HkdfExpandFunction = Callable[[bytes, bytes, int], bytes]
RandomBytesFunction = Callable[[int], bytes]


class PhaseAError(ValueError):
    pass


@dataclass(frozen=True)
class EphemeralKeyPair:
    private_key: bytes
    public_key: bytes


@dataclass(frozen=True)
class SessionKeys:
    client_to_server_key: bytes
    client_to_server_nonce: bytes
    server_to_client_key: bytes
    server_to_client_nonce: bytes


@dataclass(frozen=True)
class PhaseAResult:
    transcript: bytes
    shared_secret: bytes
    local_auth_tag: bytes
    session_keys: SessionKeys


Identity = Union[str, bytes]


def normalize_identity(identity: Identity) -> bytes:
    if isinstance(identity, str):
        identity = identity.encode("utf-8")
    if not isinstance(identity, bytes):
        raise PhaseAError("identity must be bytes or str")
    if not identity:
        raise PhaseAError("identity must not be empty")
    if len(identity) > MAX_IDENTITY_SIZE:
        raise PhaseAError(f"identity must be at most {MAX_IDENTITY_SIZE} bytes")
    return identity


def validate_public_key(public_key: bytes) -> bytes:
    if not isinstance(public_key, bytes):
        raise PhaseAError("public key must be bytes")
    if len(public_key) != X25519_KEY_SIZE:
        raise PhaseAError(f"public key must be {X25519_KEY_SIZE} bytes")
    return public_key


def validate_private_key(private_key: bytes) -> bytes:
    if not isinstance(private_key, bytes):
        raise PhaseAError("private key must be bytes")
    if len(private_key) != X25519_KEY_SIZE:
        raise PhaseAError(f"private key must be {X25519_KEY_SIZE} bytes")
    return private_key


def validate_psk(psk: bytes) -> bytes:
    if not isinstance(psk, bytes):
        raise PhaseAError("psk must be bytes")
    if not psk:
        raise PhaseAError("psk must not be empty")
    return psk


def _field(label: bytes, value: bytes) -> bytes:
    if len(label) > 255:
        raise PhaseAError("field label is too long")
    if len(value) > 65535:
        raise PhaseAError("field value is too long")
    return bytes([len(label)]) + label + len(value).to_bytes(2, "big") + value


def make_transcript(
    client_identity: Identity,
    server_identity: Identity,
    client_public_key: bytes,
    server_public_key: bytes,
    version: int = PROTOCOL_VERSION,
) -> bytes:
    if not 0 <= version <= 255:
        raise PhaseAError("version must fit in one byte")

    client_id = normalize_identity(client_identity)
    server_id = normalize_identity(server_identity)
    client_pub = validate_public_key(client_public_key)
    server_pub = validate_public_key(server_public_key)

    return b"".join(
        [
            _field(b"context", TRANSCRIPT_CONTEXT),
            _field(b"protocol", PROTOCOL_NAME),
            _field(b"version", bytes([version])),
            _field(b"client_identity", client_id),
            _field(b"server_identity", server_id),
            _field(b"client_ephemeral_public_key", client_pub),
            _field(b"server_ephemeral_public_key", server_pub),
        ]
    )


def constant_time_equal(left: bytes, right: bytes) -> bool:
    if not isinstance(left, bytes) or not isinstance(right, bytes):
        raise PhaseAError("values must be bytes")
    if len(left) != len(right):
        return False

    difference = 0
    for left_byte, right_byte in zip(left, right):
        difference |= left_byte ^ right_byte
    return difference == 0


def compute_handshake_tag(
    psk: bytes,
    transcript: bytes,
    hmac_sha256: HmacSha256Function,
) -> bytes:
    validate_psk(psk)
    tag = hmac_sha256(psk, transcript)
    if not isinstance(tag, bytes) or len(tag) != HANDSHAKE_TAG_SIZE:
        raise PhaseAError(f"HMAC-SHA256 tag must be {HANDSHAKE_TAG_SIZE} bytes")
    return tag


def verify_handshake_tag(
    psk: bytes,
    transcript: bytes,
    received_tag: bytes,
    hmac_sha256: HmacSha256Function,
) -> bool:
    expected_tag = compute_handshake_tag(psk, transcript, hmac_sha256)
    return constant_time_equal(expected_tag, received_tag)


def make_key_info(label: bytes, transcript: bytes) -> bytes:
    return b"".join(
        [
            _field(b"context", KEY_SCHEDULE_CONTEXT),
            _field(b"label", label),
            _field(b"transcript", transcript),
        ]
    )


def derive_session_keys(
    shared_secret: bytes,
    psk: bytes,
    transcript: bytes,
    hkdf_extract: HkdfExtractFunction,
    hkdf_expand: HkdfExpandFunction,
) -> SessionKeys:
    validate_public_key(shared_secret)
    validate_psk(psk)

    pseudorandom_key = hkdf_extract(psk, shared_secret)
    client_material = hkdf_expand(
        pseudorandom_key,
        make_key_info(b"client to server", transcript),
        KEY_MATERIAL_SIZE,
    )
    server_material = hkdf_expand(
        pseudorandom_key,
        make_key_info(b"server to client", transcript),
        KEY_MATERIAL_SIZE,
    )

    if len(client_material) != KEY_MATERIAL_SIZE:
        raise PhaseAError("client-to-server key material has the wrong length")
    if len(server_material) != KEY_MATERIAL_SIZE:
        raise PhaseAError("server-to-client key material has the wrong length")

    return SessionKeys(
        client_to_server_key=client_material[:SESSION_KEY_SIZE],
        client_to_server_nonce=client_material[SESSION_KEY_SIZE:],
        server_to_client_key=server_material[:SESSION_KEY_SIZE],
        server_to_client_nonce=server_material[SESSION_KEY_SIZE:],
    )


def generate_ephemeral_key_pair(
    x25519: X25519Function,
    random_bytes: RandomBytesFunction = secrets.token_bytes,
) -> EphemeralKeyPair:
    private_key = random_bytes(X25519_KEY_SIZE)
    validate_private_key(private_key)

    public_key = x25519(private_key, X25519_BASE_POINT)
    validate_public_key(public_key)
    return EphemeralKeyPair(private_key=private_key, public_key=public_key)


def finish_phase_a(
    role: Role,
    own_identity: Identity,
    peer_identity: Identity,
    own_private_key: bytes,
    own_public_key: bytes,
    peer_public_key: bytes,
    psk: bytes,
    hmac_sha256: HmacSha256Function,
    x25519: X25519Function,
    hkdf_extract: HkdfExtractFunction,
    hkdf_expand: HkdfExpandFunction,
) -> PhaseAResult:
    if role not in ("client", "server"):
        raise PhaseAError("role must be 'client' or 'server'")

    own_id = normalize_identity(own_identity)
    peer_id = normalize_identity(peer_identity)
    own_private = validate_private_key(own_private_key)
    own_public = validate_public_key(own_public_key)
    peer_public = validate_public_key(peer_public_key)

    if role == "client":
        client_id, server_id = own_id, peer_id
        client_public, server_public = own_public, peer_public
    else:
        client_id, server_id = peer_id, own_id
        client_public, server_public = peer_public, own_public

    transcript = make_transcript(
        client_identity=client_id,
        server_identity=server_id,
        client_public_key=client_public,
        server_public_key=server_public,
    )
    shared_secret = x25519(own_private, peer_public)
    validate_public_key(shared_secret)

    local_auth_tag = compute_handshake_tag(psk, transcript, hmac_sha256)
    session_keys = derive_session_keys(
        shared_secret=shared_secret,
        psk=psk,
        transcript=transcript,
        hkdf_extract=hkdf_extract,
        hkdf_expand=hkdf_expand,
    )

    return PhaseAResult(
        transcript=transcript,
        shared_secret=shared_secret,
        local_auth_tag=local_auth_tag,
        session_keys=session_keys,
    )
