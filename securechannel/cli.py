import argparse
import socket
import sys
import threading

from securechannel.phase_b import MESSAGE_TYPE_CHAT, MESSAGE_TYPE_CLOSE
from securechannel.tcp_channel import establish_secure_channel


def load_psk(args) -> bytes:
    if args.psk_file:
        with open(args.psk_file, "rb") as handle:
            return handle.read().strip()
    return args.psk.encode("utf-8")


def receiver_loop(connection, stop_event):
    while not stop_event.is_set():
        try:
            message_type, plaintext = connection.receive()
        except Exception as exc:
            if not stop_event.is_set():
                print(f"\nconnection closed: {exc}", file=sys.stderr)
            stop_event.set()
            return

        if message_type == MESSAGE_TYPE_CLOSE:
            print("\npeer closed the chat")
            stop_event.set()
            return
        if message_type == MESSAGE_TYPE_CHAT:
            print(f"\npeer: {plaintext.decode('utf-8', errors='replace')}")
            print("> ", end="", flush=True)


def chat_loop(connection):
    stop_event = threading.Event()
    receiver = threading.Thread(
        target=receiver_loop,
        args=(connection, stop_event),
        daemon=True,
    )
    receiver.start()

    print("SecureChannel chat ready. Type /quit to close.")
    while not stop_event.is_set():
        try:
            line = input("> ")
        except EOFError:
            line = "/quit"

        if line == "/quit":
            try:
                connection.send(b"", MESSAGE_TYPE_CLOSE)
            finally:
                stop_event.set()
            break

        connection.send(line.encode("utf-8"), MESSAGE_TYPE_CHAT)


def run_server(args):
    psk = load_psk(args)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen(1)
        print(f"listening on {args.host}:{args.port}")

        conn, address = listener.accept()
        with conn:
            print(f"accepted connection from {address[0]}:{address[1]}")
            channel = establish_secure_channel(
                conn,
                "server",
                args.identity.encode("utf-8"),
                args.peer_id.encode("utf-8"),
                psk,
            )
            chat_loop(channel)


def run_client(args):
    psk = load_psk(args)
    with socket.create_connection((args.host, args.port)) as conn:
        channel = establish_secure_channel(
            conn,
            "client",
            args.identity.encode("utf-8"),
            args.peer_id.encode("utf-8"),
            psk,
        )
        chat_loop(channel)


def build_parser():
    parser = argparse.ArgumentParser(description="SecureChannel TCP chat")
    parser.add_argument("--role", choices=("client", "server"), required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4320)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--peer-id", required=True)

    psk_group = parser.add_mutually_exclusive_group(required=True)
    psk_group.add_argument("--psk")
    psk_group.add_argument("--psk-file")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.role == "server":
        run_server(args)
    else:
        run_client(args)


if __name__ == "__main__":
    main()
