"""Host orchestration. Research destinations are never fetched by the host."""

from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit
import urllib.request
import uuid
import webbrowser

import pycdlib

RESOURCES = Path(__file__).parent / "resources"
MAX_SAMPLE = 64 * 1024 * 1024
GLUETUN_IMAGE = "qmcgaw/gluetun:v3.41.3"
WINDOWS_QEMU_SHA256 = "47d57a6072e0bb3bd98f87926eb129eb1736dfe818c67b3b81ef7ce4edd0b3cd"
WINDOWS_SLIRP_SHA256 = "098093db72095516c877c371942444a508aaa3c546de563bd2ea36ba2e88a646"
PATCHED_SLIRP_SHA256 = "9336e5559f042488244c3125cdf9ad179d0f7bd651d166247c81bbd459867a87"


class PlatySeekError(RuntimeError):
    """A user-visible operation failure."""


def private_write(path: Path, content: str) -> None:
    temporary = path.with_suffix(path.suffix + ".new")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
    temporary.replace(path)


def command(args: list[str], timeout: int = 300) -> str:
    environment = os.environ.copy()
    environment["PATH"] = str(Path(args[0]).resolve().parent) + os.pathsep + environment.get("PATH", "")
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                                env=environment,
                                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PlatySeekError(f"{Path(args[0]).name} could not complete: {error}") from error
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-3000:]
        raise PlatySeekError(f"{Path(args[0]).name} failed ({result.returncode}): {detail}")
    return result.stdout.strip()


def executable(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if os.name == "nt":
        program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        candidates = [program_files / "qemu" / f"{name}.exe",
                      program_files / "Docker" / "Docker" / "resources" / "bin" / f"{name}.exe",
                      Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "DockerDesktop"
                      / "resources" / "bin" / f"{name}.exe"]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    raise PlatySeekError(f"{name} is missing. Run Setup, then restart PlatySeek.")


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def validate_url(url: str) -> str:
    if len(url) > 8192 or any(ord(char) <= 32 for char in url) or "\\" in url:
        raise PlatySeekError("Enter an HTTP(S) URL without whitespace or control characters.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise PlatySeekError("Invalid URL.") from error
    if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username or parsed.password:
        raise PlatySeekError("Only HTTP(S) URLs without embedded credentials are allowed.")
    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".lan", ".internal")) or "." not in host:
        raise PlatySeekError("Local/private destinations are not allowed.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and (not address.is_global or address.is_multicast):
        raise PlatySeekError("Local/private destinations are not allowed.")
    if port is not None and port not in (80, 443):
        raise PlatySeekError("Only public web ports 80 and 443 are allowed.")
    return url


def validate_vpn(path: str) -> Path:
    selected = Path(path).expanduser().resolve(strict=True)
    if not selected.is_file() or selected.stat().st_size > 64 * 1024:
        raise PlatySeekError("Select a small WireGuard .conf file.")
    text = selected.read_text(encoding="utf-8")
    if not all(field in text for field in ("[Interface]", "PrivateKey", "[Peer]", "PublicKey", "Endpoint")):
        raise PlatySeekError("A complete WireGuard configuration is required.")
    if re.search(r"(?im)^\s*(PreUp|PostUp|PreDown|PostDown)\s*=", text):
        raise PlatySeekError("WireGuard hook commands are forbidden.")
    match = re.search(r"(?im)^\s*Endpoint\s*=\s*([0-9.]+):([0-9]+)\s*$", text)
    if not match:
        raise PlatySeekError("Use a public IPv4 VPN endpoint, not a hostname or LAN address.")
    address = ipaddress.ip_address(match.group(1))
    if not address.is_global or address.is_multicast or not 1 <= int(match.group(2)) <= 65535:
        raise PlatySeekError("The VPN endpoint must be a public IPv4 address.")
    return selected


def sample_iso(data: bytes, destination: Path) -> None:
    if not data or len(data) > MAX_SAMPLE:
        raise PlatySeekError("Samples must be non-empty and at most 64 MiB.")
    image = pycdlib.PyCdlib()
    image.new(interchange_level=3, joliet=3, vol_ident="PLATYSEEK")
    try:
        image.add_fp(io.BytesIO(data), len(data), iso_path="/SAMPLE.BIN;1", joliet_path="/sample.bin")
        image.write(str(destination))
    finally:
        image.close()


def qemu_command(disk: Path, kind: str, gateway_port: int | None = None,
                 sample: Path | None = None, install_iso: Path | None = None,
                 bootstrap: bool = False, seed: Path | None = None,
                 headless: bool = False, windows_relay_qemu: Path | None = None) -> list[str]:
    if kind not in ("linux", "windows", "browse"):
        raise PlatySeekError("Unknown VM profile.")
    if bootstrap and (gateway_port is not None or sample is not None or kind == "windows"):
        raise PlatySeekError("Research sessions cannot use setup networking.")
    qemu = Path(executable("qemu-system-x86_64"))
    if os.name == "nt" and gateway_port is not None and windows_relay_qemu is None:
        raise PlatySeekError("The verified Windows VM network relay is unavailable.")
    args = [str(windows_relay_qemu or qemu), "-name", f"PlatySeek-{kind}", "-machine", "q35",
            "-accel", "whpx" if os.name == "nt" else "kvm", "-accel", "tcg",
            "-m", "4096", "-smp", "2", "-nodefaults", "-no-user-config",
            "-device", "VGA", "-device", "qemu-xhci", "-device", "usb-tablet",
            "-drive", f"file={str(disk).replace(',', ',,')},format=qcow2,if=ide",
            "-monitor", "none", "-serial", "none", "-parallel", "none"]
    if windows_relay_qemu is not None:
        args += ["-L", str(qemu.parent / "share")]
    if headless:
        args += ["-display", "none"]
    else:
        args += ["-display", "sdl" if os.name == "nt" else "gtk"]
        args += ["-audiodev", ("dsound" if os.name == "nt" else "pa") + ",id=audio",
                 "-device", "ich9-intel-hda", "-device", "hda-output,audiodev=audio"]
    if gateway_port is None and not bootstrap:
        args += ["-nic", "none"]
    else:
        netdev = "user,id=net0,ipv6=off"
        if bootstrap:
            netdev += ",restrict=off"
        else:
            if os.name == "nt":
                relay_text = f"platyseek-loopback:{gateway_port}"
            else:
                if getattr(sys, "frozen", False):
                    relay = [str(Path(sys.executable).with_name("platyseek-relay")), str(gateway_port)]
                else:
                    relay = [sys.executable, str(Path(__file__).parent.parent / "relay.py"), str(gateway_port)]
                relay_text = shlex.join(relay)
            guest_port = 9050 if kind == "browse" else 8118
            netdev += f",restrict=on,guestfwd=tcp:10.0.2.100:{guest_port}-cmd:{relay_text.replace(',', ',,')}"
        args += ["-netdev", netdev, "-device", "e1000,netdev=net0"]
    for index, optical in enumerate((sample, install_iso, seed)):
        if optical is not None:
            args += ["-drive", f"file={str(optical).replace(',', ',,')},format=raw,media=cdrom,readonly=on,index={index + 1}"]
    if install_iso is not None:
        args += ["-boot", "d"]
    return args


class Manager:
    def __init__(self, root: Path | None = None) -> None:
        if root is None:
            if os.name == "nt":
                root = Path(os.environ["LOCALAPPDATA"]) / "PlatySeek"
            else:
                root = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "platyseek"
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = (self.root / "instance.lock").open("a+b")
        if (self.root / "instance.lock").stat().st_size == 0:
            self._lock.write(b"0")
            self._lock.flush()
        self._lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self._lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            self._lock.close()
            raise PlatySeekError("Another PlatySeek instance is using this data directory.") from error
        identity = self.root / "identity"
        if not identity.exists():
            private_write(identity, uuid.uuid4().hex)
        self.identity = identity.read_text().strip()
        if not re.fullmatch(r"[a-f0-9]{32}", self.identity):
            raise PlatySeekError("Invalid local instance identity.")
        self.project = "platyseek-" + self.identity[:16]
        self.vm: subprocess.Popen | None = None
        self.vm_kind = ""
        self.vm_log = None
        self.browser_url = ""
        self.password = ""
        self.gateway_ports: dict[str, int] = {}
        self.compose_files: dict[str, Path] = {}
        for folder in ("templates", "sessions", "runtime"):
            (self.root / folder).mkdir(exist_ok=True, mode=0o700)

    def status(self) -> str:
        vm_state = self.vm_kind if self.vm and self.vm.poll() is None else "stopped"
        templates = [kind for kind in ("linux", "windows", "browse")
                     if (self.root / "templates" / f"{kind}.qcow2").exists()]
        return (f"Browser: {'running (Tor mandatory)' if self.browser_url else 'stopped'}\n"
                f"VM: {vm_state}\nTemplates: {', '.join(templates) or 'none'}\n"
                f"Data: {self.root}\n"
                "No shared folders, clipboard, USB passthrough or unrestricted analysis networking.\n"
                "Bookmarks survive session wipes. Wipe is deletion, not forensic secure erasure.")

    def docker(self, *args: str, timeout: int = 300) -> str:
        return command([executable("docker"), *args], timeout)

    def prepare_browser(self) -> str:
        self._check_docker()
        for component in ("browser", "gateway", "guard"):
            self.docker("build", "--pull", "-t", f"platyseek-{component}:0.1",
                        "-f", str(RESOURCES / component / "Dockerfile"),
                        str(RESOURCES if component == "browser" else RESOURCES / component), timeout=1800)
        return "Chromium, Tor and firewall images prepared. Setup downloads used trusted registries."

    def _check_docker(self) -> None:
        if self.docker("info", "--format", "{{.OSType}}") != "linux":
            raise PlatySeekError("Switch Docker Desktop to Linux containers before using PlatySeek.")
        version = self.docker("version", "--format", "{{.Server.Version}}")
        if not re.match(r"^(?:2[89]|[3-9]\d|\d{3,})\.", version):
            raise PlatySeekError("Docker Engine 28+ is required for safe loopback port publishing.")

    def _compose(self, scope: str, *args: str, timeout: int = 300) -> str:
        path = self.compose_files.get(scope, self.root / "runtime" / f"{scope}.json")
        if not path.exists():
            raise PlatySeekError(f"No {scope} environment exists.")
        return self.docker("compose", "-p", f"{self.project}-{scope}", "-f", str(path), *args, timeout=timeout)

    def _manifest(self, scope: str, vpn_config: str = "", browser: bool = False,
                  tor_transport: str = "ordinary") -> tuple[dict[str, Any], int, int]:
        if tor_transport not in ("ordinary", "snowflake"):
            raise PlatySeekError("Select Ordinary Tor or Snowflake; no direct browsing option exists.")
        proxy_port, view_port = free_port(), free_port()
        while view_port == proxy_port:
            view_port = free_port()
        subnet = f"172.30.{secrets.randbelow(256)}"
        tor_ip = subnet + ".2"
        common: dict[str, Any] = {
            "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"],
            "read_only": True, "pids_limit": 256, "mem_limit": "512m",
            "cpus": 2,
            "tmpfs": ["/tmp:rw,nosuid,nodev,size=256m,mode=1777", "/run:rw,nosuid,nodev,size=16m,mode=755"],
            "logging": {"driver": "none"}, "restart": "no",
        }
        gateway: dict[str, Any] = {
            **common, "image": "platyseek-gateway:0.1",
            "networks": {"private": {"aliases": ["tor"], "ipv4_address": tor_ip}, "egress": {}},
            "ports": [f"127.0.0.1:{proxy_port}:{9050 if scope == 'browse' else 8118}"],
        }
        if browser:
            gateway["ports"].append(f"127.0.0.1:{view_port}:5800")
            gateway["environment"] = {"VIEW_FORWARD_HOST": subnet + ".3"}
        services: dict[str, Any] = {"gateway": gateway}
        if scope == "browse":
            gateway.setdefault("environment", {})["TOR_TRANSPORT"] = tor_transport
            gateway["environment"]["TOR_ALLOW_IP_SOCKS"] = "0" if browser else "1"
            gateway["healthcheck"] = {
                "test": ["CMD", "test", "-s", "/tmp/tor/control_auth_cookie"],
                "interval": "1s", "timeout": "1s", "retries": 30,
            }
        if vpn_config:
            configuration = validate_vpn(vpn_config)
            self.docker("pull", GLUETUN_IMAGE, timeout=1800)
            pinned = self.docker("image", "inspect", GLUETUN_IMAGE, "--format", "{{index .RepoDigests 0}}")
            if "@sha256:" not in pinned:
                raise PlatySeekError("Could not pin the VPN image to a registry digest.")
            services["vpn"] = {
                "image": pinned, "cap_add": ["NET_ADMIN"], "security_opt": ["no-new-privileges:true"],
                "devices": ["/dev/net/tun:/dev/net/tun"], "pids_limit": 256, "mem_limit": "512m",
                "environment": {"VPN_SERVICE_PROVIDER": "custom", "VPN_TYPE": "wireguard",
                                "FIREWALL_INPUT_PORTS": "9050,8118,5800", "DOT": "off", "DNS_ADDRESS": "1.1.1.1",
                                "BLOCK_MALICIOUS": "off"},
                "volumes": [{"type": "bind", "source": str(configuration),
                             "target": "/gluetun/wireguard/wg0.conf", "read_only": True}],
                "networks": {"private": {"aliases": ["tor"], "ipv4_address": tor_ip}, "egress": {}},
                "ports": gateway.pop("ports"),
                "logging": {"driver": "none"}, "restart": "no",
            }
            gateway.pop("networks")
            gateway["network_mode"] = "service:vpn"
            gateway["depends_on"] = {"vpn": {"condition": "service_healthy"}}
        elif scope != "browse":
            raise PlatySeekError("Analysis internet access requires a VPN configuration.")
        if scope != "browse":
            gateway["environment"] = {"GATEWAY_MODE": "vpn-proxy"}
        if browser:
            services["guard"] = {
                **common, "image": "platyseek-guard:0.1", "cap_add": ["NET_ADMIN"],
                "networks": {"private": {"ipv4_address": subnet + ".3"}}, "environment": {"TOR_IP": tor_ip},
                "healthcheck": {"test": ["CMD", "test", "-f", "/tmp/ready"], "interval": "1s",
                                "timeout": "1s", "retries": 10},
            }
            services["browser"] = {
                **common, "image": "platyseek-browser:0.1", "network_mode": "service:guard",
                "security_opt": ["no-new-privileges:true", "seccomp=" + str(RESOURCES / "browser" / "seccomp.json")],
                "depends_on": {"guard": {"condition": "service_healthy"}},
                "mem_limit": "2g", "shm_size": "512m",
                "tmpfs": ["/tmp:rw,nosuid,nodev,size=1g,mode=1777", "/run:rw,nosuid,nodev,size=16m,mode=755"],
                "environment": {"VIEW_PASSWORD": self.password, "TOR_IP": tor_ip},
            }
        return {"services": services, "networks": {"private": {"internal": True,
                                                   "ipam": {"config": [{"subnet": subnet + ".0/28"}]}},
                                                   "egress": {}}}, proxy_port, view_port

    def _start_gateway(self, scope: str, vpn_config: str, browser: bool,
                       tor_transport: str = "ordinary") -> int:
        self._check_docker()
        manifest, proxy_port, view_port = self._manifest(scope, vpn_config, browser, tor_transport)
        path = self.root / "runtime" / f"{scope}.json"
        private_write(path, json.dumps(manifest))
        self.compose_files[scope] = path
        try:
            self._compose(scope, "up", "-d", "--wait", "--wait-timeout", "90", timeout=600)
            self.gateway_ports[scope] = proxy_port
            if browser:
                self._wait_view(view_port)
            if scope == "browse":
                self._verify_tor(proxy_port)
            else:
                self._wait_port(proxy_port)
            if browser:
                self.browser_url = f"http://127.0.0.1:{view_port}/index.html"
            return proxy_port
        except (PlatySeekError, OSError, ValueError):
            self._stop_scope(scope)
            raise

    @staticmethod
    def _wait_port(port: int) -> None:
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    return
            except OSError:
                time.sleep(1)
        raise PlatySeekError("Gateway failed to start. Check Docker and the VPN configuration.")

    def _verify_tor(self, port: int) -> None:
        container = self._compose("browse", "ps", "-q", "gateway")
        if not re.fullmatch(r"[a-f0-9]{12,64}", container):
            raise PlatySeekError("The Tor gateway is not running.")
        probe = """
from pathlib import Path
import re, socket
with socket.create_connection(('127.0.0.1', 9051), timeout=5) as control:
    control.settimeout(5)
    stream = control.makefile('rb')
    cookie = Path('/tmp/tor/control_auth_cookie').read_bytes().hex()
    control.sendall(('AUTHENTICATE ' + cookie + '\\r\\n').encode())
    if stream.readline().strip() != b'250 OK':
        raise SystemExit('Tor control authentication failed')
    control.sendall(b'GETINFO status/bootstrap-phase\\r\\n')
    phase = stream.readline().decode('ascii')
    match = re.search(r'PROGRESS=(\\d+)', phase)
    if not match:
        raise SystemExit('Tor did not report bootstrap progress')
    print(match.group(1))
"""
        # Check the authenticated Tor control state rather than depending on an
        # external exit-check website, which would wrongly block onion-only circuits.
        deadline = time.monotonic() + 300
        progress = "0"
        while time.monotonic() < deadline:
            progress = self.docker("exec", container, "python3", "-c", probe, timeout=15)
            if progress == "100":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(b"\x05\x01\x00")
                    with sock.makefile("rb") as reply:
                        if reply.read(2) != b"\x05\x00":
                            raise PlatySeekError("The Tor SOCKS listener failed its handshake.")
                return
            if not progress.isdigit() or not 0 <= int(progress) < 100:
                raise PlatySeekError("Tor reported invalid bootstrap progress.")
            time.sleep(3)
        raise PlatySeekError(f"Tor bootstrap stalled at {progress}%. Browsing is blocked; no direct fallback.")

    def _wait_view(self, port: int) -> None:
        token = base64.b64encode(f"researcher:{self.password}".encode()).decode()
        # Ignore host proxy settings for the local viewer; never send credentials to a proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(60):
            try:
                request = urllib.request.Request(f"http://127.0.0.1:{port}/index.html",
                                                 headers={"Authorization": f"Basic {token}"})
                with opener.open(request, timeout=2) as response:
                    if response.status == 200:
                        return
            except OSError:
                time.sleep(1)
        raise PlatySeekError("Authenticated local browser viewer failed to start.")

    def start_browser(self, vpn_config: str = "", tor_transport: str = "ordinary") -> str:
        if self.browser_url:
            raise PlatySeekError("Stop the current browser before changing its network.")
        if "browse" in self.gateway_ports:
            raise PlatySeekError("Stop the browsing VM before starting a container.")
        self.password = secrets.token_urlsafe(24)
        self._start_gateway("browse", vpn_config, browser=True, tor_transport=tor_transport)
        return self.browser_url

    def browser_credentials(self) -> tuple[str, str]:
        if not self.browser_url:
            raise PlatySeekError("No browser is running.")
        return "researcher", self.password

    def open_browser(self) -> str:
        if not self.browser_url or not webbrowser.open(self.browser_url):
            raise PlatySeekError("Could not open the local viewer. Start a browser session first.")
        return "Local viewer opened. Enter the session credentials shown in PlatySeek."

    def _stop_scope(self, scope: str) -> None:
        path = self.root / "runtime" / f"{scope}.json"
        if path.exists():
            self._compose(scope, "down", "--volumes", "--remove-orphans", timeout=120)
            path.unlink()
        self.compose_files.pop(scope, None)
        self.gateway_ports.pop(scope, None)
        if scope == "browse":
            self.browser_url = ""
            self.password = ""

    def stop_browser(self) -> str:
        if self.vm_kind == "browse":
            self.stop_vm()
        self._stop_scope("browse")
        return "Browser stopped and its disposable profile/downloads removed."

    def wipe_browser(self) -> str:
        return self.stop_browser() + " Bookmarks were retained."

    def _container(self) -> str:
        if not self.browser_url:
            raise PlatySeekError("Start the Tor browser container first.")
        value = self._compose("browse", "ps", "-q", "browser")
        if not re.fullmatch(r"[a-f0-9]{12,64}", value):
            raise PlatySeekError("The browser container is not running.")
        return value

    def downloads(self) -> list[str]:
        output = self.docker("exec", self._container(), "find", "/tmp/downloads",
                             "-maxdepth", "1", "-type", "f", "-printf", "%f\\0")
        return sorted(name for name in output.split("\0") if name and not name.endswith(".part"))

    def _sample_bytes(self, name: str) -> bytes:
        if not name or "/" in name or "\\" in name or "\0" in name or name in (".", ".."):
            raise PlatySeekError("Select a download filename, not a path.")
        if name not in self.downloads():
            raise PlatySeekError("Download not found.")
        # A compromised guest controls these bytes. Read them as opaque data,
        # without extracting guest archives or opening host file associations.
        process = subprocess.Popen([executable("docker"), "exec", self._container(), "head",
                                    "-c", str(MAX_SAMPLE + 1), "--", f"/tmp/downloads/{name}"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        received: list[bytes] = []
        failures: list[OSError] = []
        def read_bounded() -> None:
            try:
                received.append(process.stdout.read(MAX_SAMPLE + 1))
            except OSError as error:
                failures.append(error)
        reader = threading.Thread(target=read_bounded, daemon=True)
        reader.start()
        try:
            reader.join(timeout=60)
            if reader.is_alive():
                raise subprocess.TimeoutExpired("sample transfer", 60)
            if failures:
                raise PlatySeekError("Sample transfer stream failed.") from failures[0]
            data = received[0]
            if len(data) > MAX_SAMPLE:
                process.kill()
                raise PlatySeekError("Samples must be at most 64 MiB.")
            process.wait(timeout=5)
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.wait(timeout=5)
            raise PlatySeekError("Sample transfer timed out.") from error
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            reader.join(timeout=1)
            process.stdout.close()
        if process.returncode:
            raise PlatySeekError("Sample could not be read from the browser container.")
        if not data or len(data) > MAX_SAMPLE:
            raise PlatySeekError("Samples must be non-empty and at most 64 MiB.")
        return data

    def _prepare_windows_relay(self) -> tuple[Path, Path]:
        qemu = Path(executable("qemu-system-x86_64")).resolve()
        original_slirp = qemu.parent / "libslirp-0.dll"
        patched_slirp = RESOURCES / "windows_slirp" / "libslirp-0.dll"
        for path, expected in ((qemu, WINDOWS_QEMU_SHA256), (original_slirp, WINDOWS_SLIRP_SHA256),
                               (patched_slirp, PATCHED_SLIRP_SHA256)):
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError as error:
                raise PlatySeekError(f"Cannot read the required Windows VM networking component: {path.name}") from error
            if digest != expected:
                raise PlatySeekError("This Windows QEMU version is not verified for the secure VM relay. "
                                    "VM networking is blocked; offline VMs remain available.")
        directory = self.root / "runtime" / "qemu-relay"
        directory.mkdir(exist_ok=True)
        staged_qemu = directory / qemu.name
        for source, target, expected in ((qemu, staged_qemu, WINDOWS_QEMU_SHA256),
                                         (patched_slirp, directory / "libslirp-0.dll", PATCHED_SLIRP_SHA256)):
            if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != expected:
                shutil.copyfile(source, target)
        return staged_qemu, qemu.parent

    def _spawn_vm(self, args: list[str], kind: str, qemu_directory: Path | None = None) -> None:
        if self.vm is not None:
            raise PlatySeekError("Stop the current VM first.")
        self.vm_log = (self.root / "sessions" / "qemu.log").open("wb")
        try:
            environment = os.environ.copy()
            if qemu_directory is not None:
                environment["PATH"] = str(qemu_directory) + os.pathsep + environment.get("PATH", "")
            self.vm = subprocess.Popen(args, stdout=self.vm_log, stderr=self.vm_log, env=environment)
            self.vm_kind = kind
            time.sleep(2)
            if self.vm.poll() is not None:
                code = self.vm.returncode
                self.vm = None
                self.vm_kind = ""
                self.vm_log.close()
                self.vm_log = None
                raise PlatySeekError(f"QEMU exited ({code}). See the QEMU log in the local sessions directory.")
        except OSError as error:
            self.vm_log.close()
            self.vm_log = None
            raise PlatySeekError(f"QEMU failed to start: {error}") from error

    def start_vm(self, kind: str = "linux", vpn_config: str = "", sample_name: str = "") -> str:
        if kind not in ("linux", "windows"):
            raise PlatySeekError("Analysis requires a Linux or Windows VM.")
        return self._start_vm(kind, vpn_config, sample_name)

    def _start_vm(self, kind: str, vpn_config: str, sample_name: str = "",
                  attach_sample: bool = False, tor_transport: str = "ordinary") -> str:
        if self.vm is not None and self.vm.poll() is not None:
            self.stop_vm()
        if self.vm is not None:
            raise PlatySeekError("Stop the current VM first.")
        template = self.root / "templates" / f"{kind}.qcow2"
        if not template.is_file():
            raise PlatySeekError(f"Prepare the {kind} template in Setup first.")
        disk = self.root / "sessions" / f"{kind}.qcow2"
        if not disk.exists():
            command([executable("qemu-img"), "create", "-f", "qcow2", "-F", "qcow2",
                     "-b", str(template), str(disk)])
        sample_path = self.root / "sessions" / "sample.iso"
        if sample_name:
            sample_iso(self._sample_bytes(sample_name), sample_path)
            attach_sample = True
        gateway = None
        scope = "browse" if kind == "browse" else "analysis"
        try:
            relay_qemu = qemu_directory = None
            if kind == "browse" or vpn_config:
                if os.name == "nt":
                    relay_qemu, qemu_directory = self._prepare_windows_relay()
                if scope in self.gateway_ports:
                    raise PlatySeekError("Stop the existing gateway session before starting this VM.")
                gateway = self._start_gateway(scope, vpn_config, False, tor_transport)
            args = qemu_command(disk, kind, gateway,
                                sample_path if attach_sample and kind != "browse" else None,
                                windows_relay_qemu=relay_qemu)
            self._spawn_vm(args, kind, qemu_directory)
        except (PlatySeekError, OSError):
            if gateway is not None:
                self._stop_scope(scope)
            raise
        return (f"{kind.capitalize()} VM started. "
                + ("Tor-only networking." if kind == "browse" else
                   "VPN proxy only: CONNECT 10.0.2.100:8118; public ports 80/443." if vpn_config else
                   "Offline: no network adapter.")
                + " Samples require manual execution inside the guest.")

    def start_browsing_vm(self, vpn_config: str = "", tor_transport: str = "ordinary") -> str:
        if self.browser_url:
            raise PlatySeekError("Stop the browser container first.")
        return self._start_vm("browse", vpn_config, tor_transport=tor_transport)

    def send_download(self, name: str, kind: str = "linux", vpn_config: str = "") -> str:
        if self.vm_kind == "browse":
            raise PlatySeekError("Stop the browsing VM first.")
        data = self._sample_bytes(name)
        self.stop_vm()
        sample_iso(data, self.root / "sessions" / "sample.iso")
        if kind not in ("linux", "windows"):
            raise PlatySeekError("Samples can only be transferred to an analysis VM.")
        return self._start_vm(kind, vpn_config, attach_sample=True) + " Download attached as read-only sample.bin; not executed."

    def stop_vm(self) -> str:
        if self.vm is not None:
            if self.vm.poll() is None:
                self.vm.kill()
                self.vm.wait(timeout=15)
            self.vm = None
            self.vm_kind = ""
            if self.vm_log is not None:
                self.vm_log.close()
                self.vm_log = None
        self._stop_scope("analysis")
        if not self.browser_url:
            self._stop_scope("browse")
        return "VM stopped. Its disk is retained until Wipe."

    def wipe_vm(self) -> str:
        self.stop_vm()
        for name in ("linux.qcow2", "windows.qcow2", "browse.qcow2", "sample.iso", "qemu.log"):
            (self.root / "sessions" / name).unlink(missing_ok=True)
        return "Disposable VM disks, sample ISO and QEMU log removed. Clean templates retained."

    def bookmarks(self) -> list[dict[str, str]]:
        path = self.root / "bookmarks.json"
        if not path.exists():
            return []
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(entries, list) or any(
                not isinstance(entry, dict) or set(entry) != {"id", "title", "url"}
                or not all(isinstance(value, str) for value in entry.values()) for entry in entries
            ):
                raise ValueError("Invalid bookmark shape")
            return entries
        except (ValueError, OSError) as error:
            raise PlatySeekError("Bookmark storage is damaged or unreadable; nothing was overwritten.") from error

    def add_bookmark(self, title: str, url: str) -> str:
        if not title.strip() or len(title) > 200:
            raise PlatySeekError("Enter a bookmark title of 1 to 200 characters.")
        entries = self.bookmarks()
        entries.append({"id": uuid.uuid4().hex, "title": title.strip(), "url": validate_url(url)})
        private_write(self.root / "bookmarks.json", json.dumps(entries, indent=2))
        return "Bookmark saved locally; no host-side URL request was made."

    def remove_bookmark(self, bookmark_id: str) -> str:
        entries = self.bookmarks()
        filtered = [entry for entry in entries if entry["id"] != bookmark_id]
        if len(filtered) == len(entries):
            raise PlatySeekError("Bookmark not found.")
        private_write(self.root / "bookmarks.json", json.dumps(filtered, indent=2))
        return "Bookmark removed."

    def visit_bookmark(self, bookmark_id: str) -> str:
        for entry in self.bookmarks():
            if entry["id"] == bookmark_id:
                self._open_container_url(entry["url"])
                return "Bookmark opened inside the Tor browser."
        raise PlatySeekError("Bookmark not found.")

    def _open_container_url(self, url: str) -> None:
        self.docker("exec", self._container(), "chromium", "--disable-setuid-sandbox",
                    "--user-data-dir=/tmp/profile", "--new-window", validate_url(url))

    def open_telegram(self) -> str:
        self._open_container_url("https://web.telegram.org/k/")
        return "Telegram Web opened inside the Tor browser. Use the local viewer to sign in."

    def close(self) -> None:
        self.stop_vm()
        self.stop_browser()
        self._lock.close()
