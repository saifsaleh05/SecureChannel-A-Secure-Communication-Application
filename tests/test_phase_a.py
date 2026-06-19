import unittest

from securechannel.phase_a import (
    KEY_MATERIAL_SIZE,
    X25519_BASE_POINT,
    PhaseAError,
    compute_handshake_tag,
    derive_session_keys,
    finish_phase_a,
    generate_ephemeral_key_pair,
    make_key_info,
    make_transcript,
    verify_handshake_tag,
)


def fake_hmac(key: bytes, message: bytes) -> bytes:
    seed = (sum(key) + sum(message)) % 256
    return bytes((seed + index) % 256 for index in range(32))


def fake_x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    return bytes(left ^ right for left, right in zip(scalar, u_coordinate))


def fake_hkdf_extract(salt: bytes, input_key_material: bytes) -> bytes:
    return fake_hmac(salt, input_key_material)


def fake_hkdf_expand(pseudorandom_key: bytes, info: bytes, length: int) -> bytes:
    weighted_info = sum((index + 1) * value for index, value in enumerate(info))
    seed = (sum(pseudorandom_key) + weighted_info) % 256
    return bytes((seed + index) % 256 for index in range(length))


class PhaseATests(unittest.TestCase):
    def test_transcript_binds_version_identities_and_ephemeral_keys(self):
        client_public = b"c" * 32
        server_public = b"s" * 32

        transcript = make_transcript("client", "server", client_public, server_public)

        self.assertIn(b"SecureChannel Phase A transcript", transcript)
        self.assertIn(b"client", transcript)
        self.assertIn(b"server", transcript)
        self.assertIn(client_public, transcript)
        self.assertIn(server_public, transcript)

    def test_transcript_changes_when_any_public_key_changes(self):
        original = make_transcript("client", "server", b"c" * 32, b"s" * 32)
        changed_client = make_transcript("client", "server", b"x" * 32, b"s" * 32)
        changed_server = make_transcript("client", "server", b"c" * 32, b"x" * 32)

        self.assertNotEqual(original, changed_client)
        self.assertNotEqual(original, changed_server)

    def test_transcript_rejects_wrong_public_key_length(self):
        with self.assertRaises(PhaseAError):
            make_transcript("client", "server", b"short", b"s" * 32)

    def test_handshake_tag_verification(self):
        psk = b"shared secret psk"
        transcript = make_transcript("client", "server", b"c" * 32, b"s" * 32)
        tag = compute_handshake_tag(psk, transcript, fake_hmac)

        self.assertTrue(verify_handshake_tag(psk, transcript, tag, fake_hmac))
        self.assertFalse(verify_handshake_tag(psk, transcript + b"!", tag, fake_hmac))

    def test_key_info_uses_separate_direction_labels(self):
        transcript = make_transcript("client", "server", b"c" * 32, b"s" * 32)

        client_info = make_key_info(b"client to server", transcript)
        server_info = make_key_info(b"server to client", transcript)

        self.assertNotEqual(client_info, server_info)
        self.assertIn(transcript, client_info)
        self.assertIn(transcript, server_info)

    def test_derive_session_keys_splits_directional_material(self):
        keys = derive_session_keys(
            shared_secret=b"x" * 32,
            psk=b"shared secret psk",
            transcript=make_transcript("client", "server", b"c" * 32, b"s" * 32),
            hkdf_extract=fake_hkdf_extract,
            hkdf_expand=fake_hkdf_expand,
        )

        self.assertEqual(len(keys.client_to_server_key), 32)
        self.assertEqual(len(keys.client_to_server_nonce), 12)
        self.assertEqual(len(keys.server_to_client_key), 32)
        self.assertEqual(len(keys.server_to_client_nonce), 12)
        self.assertNotEqual(keys.client_to_server_key, keys.server_to_client_key)

    def test_generate_ephemeral_key_pair_uses_base_point(self):
        calls = []

        def recording_x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
            calls.append((scalar, u_coordinate))
            return b"p" * 32

        key_pair = generate_ephemeral_key_pair(
            recording_x25519,
            random_bytes=lambda size: b"k" * size,
        )

        self.assertEqual(key_pair.private_key, b"k" * 32)
        self.assertEqual(key_pair.public_key, b"p" * 32)
        self.assertEqual(calls, [(b"k" * 32, X25519_BASE_POINT)])

    def test_finish_phase_a_builds_same_transcript_for_both_roles(self):
        client_private = b"a" * 32
        server_private = b"b" * 32
        client_public = b"c" * 32
        server_public = b"s" * 32
        psk = b"shared secret psk"

        client_result = finish_phase_a(
            role="client",
            own_identity="client",
            peer_identity="server",
            own_private_key=client_private,
            own_public_key=client_public,
            peer_public_key=server_public,
            psk=psk,
            hmac_sha256=fake_hmac,
            x25519=fake_x25519,
            hkdf_extract=fake_hkdf_extract,
            hkdf_expand=fake_hkdf_expand,
        )
        server_result = finish_phase_a(
            role="server",
            own_identity="server",
            peer_identity="client",
            own_private_key=server_private,
            own_public_key=server_public,
            peer_public_key=client_public,
            psk=psk,
            hmac_sha256=fake_hmac,
            x25519=fake_x25519,
            hkdf_extract=fake_hkdf_extract,
            hkdf_expand=fake_hkdf_expand,
        )

        self.assertEqual(client_result.transcript, server_result.transcript)
        self.assertEqual(client_result.local_auth_tag, server_result.local_auth_tag)
        self.assertEqual(
            len(client_result.session_keys.client_to_server_key)
            + len(client_result.session_keys.client_to_server_nonce),
            KEY_MATERIAL_SIZE,
        )


if __name__ == "__main__":
    unittest.main()
