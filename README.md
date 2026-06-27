# SecureChannel

SecureChannel is my ENCS4320 Applied Cryptography final project. It is a Python TCP chat program that sets up a shared secret with X25519, authenticates the handshake with a pre-shared key, and then protects chat messages with ChaCha20-Poly1305.

## Student

Saifeddin Saleh, 1231474

This project was done individually.

## What is implemented

- SHA-256 from FIPS 180-4
- HMAC-SHA256 from RFC 2104, tested with RFC 4231 vectors
- HKDF-SHA256 from RFC 5869
- ChaCha20 from RFC 8439
- Poly1305 from RFC 8439
- ChaCha20-Poly1305 AEAD from RFC 8439
- X25519 from RFC 7748
- PSK-authenticated handshake transcript
- Separate client-to-server and server-to-client keys
- Plaintext headers authenticated as AEAD associated data
- Sequence numbers for replay and reorder protection
- TCP client/server chat mode

## Running the tests

From the project root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

The tests include official vectors for the required primitives, plus protocol and TCP tests.

## Running the chat

Open two terminals. Start the server first:

```bash
python3 -m securechannel.cli --role server --host 127.0.0.1 --port 4320 --identity server --peer-id client --psk "course demo secret"
```

Start the client in the second terminal:

```bash
python3 -m securechannel.cli --role client --host 127.0.0.1 --port 4320 --identity client --peer-id server --psk "course demo secret"
```

After both sides connect, type messages normally. Use `/quit` to close the chat.

The PSK can also be read from a local file:

```bash
python3 -m securechannel.cli --role server --identity server --peer-id client --psk-file ./local.psk
python3 -m securechannel.cli --role client --identity client --peer-id server --psk-file ./local.psk
```

Real PSKs and private keys should stay out of the repository.

## Layout

```text
securechannel/
  sha256.py
  hmac_sha256.py
  hkdf.py
  chacha20.py
  poly1305.py
  aead.py
  x25519.py
  phase_a.py
  phase_b.py
  tcp_channel.py
  cli.py

tests/
  test_*.py
```

The project uses only the Python standard library.
