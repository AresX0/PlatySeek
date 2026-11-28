"""A public-destination-only CONNECT proxy for the optional VPN analysis gateway."""

import ipaddress
import os
import selectors
import socket
import socketserver
import subprocess
import threading


def relay_stream(local: socket.socket, remote: socket.socket) -> None:
    local.settimeout(120)
    remote.settimeout(120)
    with selectors.DefaultSelector() as selector:
        selector.register(local, selectors.EVENT_READ, remote)
        selector.register(remote, selectors.EVENT_READ, local)
        while True:
            ready = selector.select(120)
            if not ready:
                return
            for key, _ in ready:
                data = key.fileobj.recv(65536)
                if not data:
                    return
                key.data.sendall(data)


def public_addresses(host: str, port: int) -> list[tuple]:
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("No addresses")
    for _, _, _, _, address in addresses:
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast or (
                isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None):
            raise ValueError("Non-public destination is forbidden")
    return addresses


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        remote = None
        try:
            self.request.settimeout(15)
            header = bytearray()
            while b"\r\n\r\n" not in header:
                chunk = self.request.recv(1)
                if not chunk or len(header) >= 8192:
                    raise ValueError("Invalid header")
                header.extend(chunk)
            line = bytes(header).split(b"\r\n", 1)[0].decode("ascii")
            method, target, version = line.split(" ")
            if method != "CONNECT" or version not in ("HTTP/1.0", "HTTP/1.1"):
                raise ValueError("Only CONNECT is supported")
            host, separator, raw_port = target.rpartition(":")
            if not separator or not host or host.startswith("[") or raw_port not in ("80", "443"):
                raise ValueError("Only public TCP ports 80 and 443 are supported")
            port = int(raw_port)
            # Validate every DNS result, then connect to the exact validated IP:
            # a second DNS lookup here would permit rebinding into the LAN.
            for family, socktype, proto, _, address in public_addresses(host, port):
                candidate = socket.socket(family, socktype, proto)
                candidate.settimeout(15)
                try:
                    candidate.connect(address)
                except OSError:
                    candidate.close()
                    continue
                remote = candidate
                break
            if remote is None:
                raise OSError("Destination unavailable")
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            relay_stream(self.request, remote)
        except (ValueError, UnicodeError, OSError):
            # Do not log destinations, request headers, or VPN data.
            print("Proxy request rejected or connection failed", flush=True)
            try:
                self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            except OSError:
                pass  # Peer may already have disconnected; the failure was logged.
        finally:
            if remote is not None:
                remote.close()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ViewerHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            # The destination is fixed by host orchestration, never by HTTP input.
            with socket.create_connection((os.environ["VIEW_FORWARD_HOST"], 5800), timeout=10) as remote:
                relay_stream(self.request, remote)
        except OSError:
            print("Local display relay disconnected", flush=True)


def main() -> None:
    if os.environ.get("GATEWAY_MODE") == "vpn-proxy":
        with Server(("0.0.0.0", 8118), Handler) as server:
            server.serve_forever()
    else:
        if os.environ.get("VIEW_FORWARD_HOST"):
            server = Server(("0.0.0.0", 5800), ViewerHandler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        transport = os.environ.get("TOR_TRANSPORT", "ordinary")
        if transport not in ("ordinary", "snowflake"):
            raise ValueError("Unknown Tor transport")
        configuration = "/etc/tor/snowflake.conf" if transport == "snowflake" else "/etc/tor/torrc"
        allow_ip = os.environ.get("TOR_ALLOW_IP_SOCKS", "0")
        if allow_ip not in ("0", "1"):
            raise ValueError("Invalid Tor SOCKS configuration")
        args = ["tor", "-f", configuration]
        if allow_ip == "1":
            args += ["--SafeSocks", "0"]
        process = subprocess.Popen(args)
        raise SystemExit(process.wait())


if __name__ == "__main__":
    main()
