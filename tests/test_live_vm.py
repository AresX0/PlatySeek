"""Opt-in Windows/QEMU guest isolation check; downloads a clean Ubuntu image."""

import hashlib
import io
import os
from contextlib import contextmanager
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest

import pycdlib

from platyseek.backend import Manager, command, executable, qemu_command
from platyseek.setup_service import IMAGE, UBUNTU, download, read_url


GUEST_CHECK = r"""#!/usr/bin/python3
import concurrent.futures
import socket
import time

def fail(message):
    with open('/dev/ttyS0', 'w') as serial:
        print('PLATYSEEK_NETWORK_FAIL: ' + message, file=serial, flush=True)
    raise SystemExit(1)

def direct_blocked():
    for address, port in [('1.1.1.1', 443), ('10.0.2.2', 443), ('10.0.2.3', 53)]:
        try:
            with socket.create_connection((address, port), timeout=3):
                fail('unexpected direct TCP connection')
        except OSError:
            pass

direct_blocked()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
    dns.settimeout(3)
    try:
        dns.sendto(bytes.fromhex('12340100000100000000000003636f6d0000010001'), ('10.0.2.3', 53))
        dns.recv(512)
    except OSError:
        pass
    else:
        fail('unexpected DNS response')

def exact(conn, n):
    data = b''
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise RuntimeError('unexpected EOF')
        data += part
    return data

def check(address, succeeds):
    with socket.create_connection(('10.0.2.100', 9050), timeout=15) as conn:
        conn.settimeout(120)
        conn.sendall(b'\x05\x01\x00')
        greeting = exact(conn, 2)
        if greeting != b'\x05\x00':
            raise RuntimeError('unexpected greeting ' + greeting.hex())
        conn.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(address) + b'\x01\xbb')
        reply = exact(conn, 4)
        if reply[0] != 5 or (reply[1] == 0) != succeeds:
            raise RuntimeError('unexpected SOCKS reply ' + reply.hex())
        if succeeds:
            exact(conn, {1: 6, 4: 18}[reply[3]])
            conn.sendall(bytes.fromhex('1603010000'))
            return True

try:
    check('127.0.0.1', False)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: check('149.154.167.50', True), range(4)))
    if len(results) != 4 or not all(results):
        raise RuntimeError('concurrent connections failed')
except Exception as error:
    fail(type(error).__name__ + ': ' + str(error))
with open('/dev/ttyS0', 'w') as serial:
    print('PLATYSEEK_GATEWAY_STOP_REQUESTED', file=serial, flush=True)
time.sleep(35)
try:
    with socket.create_connection(('10.0.2.100', 9050), timeout=5) as conn:
        conn.settimeout(5)
        conn.sendall(b'\x05\x01\x00')
        if conn.recv(2) == b'\x05\x00':
            fail('SOCKS still reachable after gateway stopped')
except OSError:
    pass
direct_blocked()
with open('/dev/ttyS0', 'w') as serial:
    print('PLATYSEEK_NETWORK_VERIFIED', file=serial, flush=True)
"""


@contextmanager
def temporary_workspace():
    directory = tempfile.TemporaryDirectory(prefix="platyseek-vm-test-")
    try:
        yield Path(directory.name)
    finally:
        for attempt in range(10):
            try:
                directory.cleanup()
                break
            except (PermissionError, NotADirectoryError):
                if attempt == 9:
                    raise
                time.sleep(2)


@unittest.skipUnless(os.name == "nt" and os.environ.get("PLATYSEEK_LIVE_VM") == "1",
                     "Set PLATYSEEK_LIVE_VM=1 on Windows for the isolated guest test")
class LiveWindowsVmTests(unittest.TestCase):
    def test_guest_tor_relay_concurrency_and_fail_closed(self):
        with temporary_workspace() as root:
            image = Path(os.environ["PLATYSEEK_VM_TEST_IMAGE"]) if os.environ.get("PLATYSEEK_VM_TEST_IMAGE") else root / IMAGE
            manifest = read_url(UBUNTU + "SHA256SUMS").decode("ascii")
            hashes = re.findall(r"(?m)^([a-fA-F0-9]{64})\s+\*?" + re.escape(IMAGE) + r"\s*$", manifest)
            self.assertEqual(len(hashes), 1, "Official guest checksum is missing or ambiguous")
            if not image.exists():
                if image != root / IMAGE:
                    self.fail("Provided guest test image does not exist")
                download(UBUNTU + IMAGE, image, hashes[0])
            digest = hashlib.sha256()
            with image.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            self.assertEqual(digest.hexdigest().lower(), hashes[0].lower(), "Guest image checksum mismatch")

            manager = Manager(root / "manager")
            process = None
            try:
                port = manager._start_gateway("browse", "", False, "snowflake")
                disk = root / "test.qcow2"
                command([executable("qemu-img"), "create", "-f", "qcow2", "-F", "qcow2",
                         "-b", str(image.resolve()), str(disk)])
                seed = root / "seed.iso"
                script = "\n".join("      " + line for line in GUEST_CHECK.splitlines())
                user_data = ("#cloud-config\nwrite_files:\n  - path: /tmp/network-check.py\n"
                             "    permissions: '0755'\n    content: |\n" + script +
                             "\nruncmd:\n  - [/tmp/network-check.py]\n  - [poweroff]\n")
                cd = pycdlib.PyCdlib()
                cd.new(interchange_level=3, joliet=3, vol_ident="cidata")
                try:
                    for name, value in (("user-data", user_data), ("meta-data", "instance-id: platyseek-network-check\n")):
                        raw = value.encode()
                        cd.add_fp(io.BytesIO(raw), len(raw), iso_path="/" + name.upper().replace("-", "_") + ";1",
                                  joliet_path="/" + name)
                    cd.write(str(seed))
                finally:
                    cd.close()
                staged, dependencies = manager._prepare_windows_relay()
                args = qemu_command(disk, "browse", port, seed=seed, headless=True, windows_relay_qemu=staged)
                args[args.index("-serial") + 1] = "stdio"
                environment = os.environ.copy()
                environment["PATH"] = str(dependencies) + os.pathsep + environment.get("PATH", "")
                log = root / "guest.log"
                with log.open("wb") as stream:
                    process = subprocess.Popen(args, stdout=stream, stderr=stream, env=environment)
                    stopped = False
                    deadline = time.monotonic() + 600
                    while time.monotonic() < deadline and process.poll() is None:
                        time.sleep(3)
                        output = log.read_text(encoding="utf-8", errors="replace")
                        if "PLATYSEEK_NETWORK_FAIL:" in output:
                            self.fail(output[output.index("PLATYSEEK_NETWORK_FAIL:"):].splitlines()[0])
                        if "PLATYSEEK_GATEWAY_STOP_REQUESTED" in output and not stopped:
                            manager._stop_scope("browse")
                            stopped = True
                        if "PLATYSEEK_NETWORK_VERIFIED" in output:
                            self.assertTrue(stopped)
                            break
                    else:
                        self.fail("Guest verification did not complete: " +
                                  log.read_text(encoding="utf-8", errors="replace")[-2000:])
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    process.wait(timeout=15)
                manager.close()
