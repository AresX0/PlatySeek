"""QEMU per-connection bridge; never accepts a destination supplied by a guest."""

import os
import socket
import sys
import threading


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        return 2
    port = int(sys.argv[1])
    if not 1024 <= port <= 65535:
        return 2
    if os.name == "nt":
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=15) as connection:
            connection.settimeout(120)

            def upstream() -> None:
                try:
                    while chunk := os.read(sys.stdin.fileno(), 65536):
                        connection.sendall(chunk)
                    connection.shutdown(socket.SHUT_WR)
                except OSError:
                    print("Relay upstream disconnected", file=sys.stderr)

            thread = threading.Thread(target=upstream, daemon=True)
            thread.start()
            while chunk := connection.recv(65536):
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
        return 0
    except OSError:
        print("Local research gateway unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
