# SecureChannel design report

Saifeddin Saleh, 1231474

I worked on this project individually.

## Overview

SecureChannel is a TCP chat application written in Python. The client and server first run a PSK-authenticated X25519 handshake. After that, all chat messages are sent through a ChaCha20-Poly1305 channel with authenticated headers and replay protection.

## Implemented primitives

I implemented these primitives in pure Python:

- SHA-256, from NIST FIPS 180-4
- HMAC-SHA256, from RFC 2104 and tested with RFC 4231 vectors
- HKDF-SHA256, from RFC 5869
- ChaCha20, from RFC 8439
- Poly1305, from RFC 8439
- ChaCha20-Poly1305 AEAD, from RFC 8439 section 2.8
- X25519, from RFC 7748

The test files contain the official vectors used to check the implementation.

## Handshake

Each side has an identity string and an ephemeral X25519 key pair. During the handshake, the client and server exchange hello frames containing the protocol version, the sender identity, and the ephemeral public key.

Both sides then build the same transcript. The transcript includes the protocol context, protocol name, version, both identities, and both ephemeral public keys. Each side computes:

```text
HMAC-SHA256(PSK, transcript)
```

The peer's tag must match the locally computed tag. If it does not match, the connection is aborted. This binds the public keys and identities to the PSK and prevents a man-in-the-middle from replacing the ephemeral keys without being detected.

## Key schedule

The X25519 shared secret is passed to HKDF as input key material. The PSK is used as the HKDF salt.

HKDF expands two labeled outputs:

- `client to server`
- `server to client`

Each output is 44 bytes. The first 32 bytes are used as a ChaCha20-Poly1305 key, and the last 12 bytes are used as the base nonce for that direction. This keeps traffic in the two directions separated.

## Message format

Each protected message is encoded as:

```text
2-byte header length
header
4-byte ciphertext length
ciphertext
16-byte AEAD tag
```

The plaintext header contains the header magic, protocol version, message type, sequence number, sender identity length, and sender identity. The header is not encrypted, but it is passed to ChaCha20-Poly1305 as associated data. If an attacker changes the header, decryption fails.

## Nonce construction

Each direction has a 12-byte base nonce from HKDF. For a message with sequence number `n`, the nonce is:

```text
base_nonce[0:4] || (base_nonce[4:12] XOR n)
```

The sender starts at sequence number zero and increments after every message. Since each direction has its own key and base nonce, this avoids nonce reuse within a session.

## Replay protection

The receiver stores the next expected sequence number. A message is accepted only when the sequence number in the authenticated header is exactly the expected value. Replayed or reordered messages are rejected.

## Tampering checks

The tests cover the cases I expect to be asked about in discussion:

- modified ciphertext
- modified authentication tag
- modified associated data/header
- replayed messages
- reordered messages
- wrong PSK during the handshake

## TCP application

The TCP layer uses length-prefixed frames. The peers first exchange handshake hello frames and handshake HMAC tags. After the handshake succeeds, the same socket carries Phase B protected messages.

The chat can be run with the commands shown in `README.md`.

## Testing

The full test suite is run with:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

The suite includes primitive vector tests, protocol integration tests, and socket-level TCP tests.

## AI usage statement

I used Codex/ChatGPT while working on this project for planning, scaffolding, debugging help, test organization, and wording review. I checked the cryptographic code against the official vectors, ran the full test suite, and reviewed the protocol flow so I can explain the implementation during the oral discussion.

## References

- NIST FIPS 180-4, Secure Hash Standard
- RFC 2104, HMAC
- RFC 4231, HMAC-SHA test vectors
- RFC 5869, HKDF
- RFC 8439, ChaCha20 and Poly1305 for IETF Protocols
- RFC 7748, Elliptic Curves for Security
