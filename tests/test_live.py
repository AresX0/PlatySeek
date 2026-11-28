"""Opt-in harmless integration checks; requires prepared local Docker images."""

import base64
import os
from pathlib import Path
import socket
import tempfile
import unittest
import urllib.error
import urllib.request

from platyseek.backend import Manager


@unittest.skipUnless(os.environ.get("PLATYSEEK_LIVE") == "1", "Set PLATYSEEK_LIVE=1 for Docker/Tor checks")
class LiveBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="platyseek-live-")
        cls.manager = Manager(Path(cls.directory.name))
        try:
            cls.url = cls.manager.start_browser(tor_transport=os.environ.get("PLATYSEEK_TRANSPORT", "snowflake"))
        except Exception:
            cls.manager.close()
            cls.directory.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.manager.close()
        cls.directory.cleanup()

    def test_authenticated_viewer_and_guest_audio(self):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as error:
            opener.open(self.url, timeout=10)
        self.assertEqual(error.exception.code, 401)
        username, password = self.manager.browser_credentials()
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        request = urllib.request.Request(self.url, headers={"Authorization": "Basic " + token})
        with opener.open(request, timeout=10) as response:
            self.assertIn(b"audio", response.read())
        request = urllib.request.Request(self.url.replace("/index.html", "/audio"),
                                         headers={"Authorization": "Basic " + token})
        with opener.open(request, timeout=20) as response:
            self.assertEqual(response.headers["Content-Type"], "audio/mpeg")
            self.assertTrue(response.read(2048))

    def test_browser_cannot_connect_direct_or_to_bridge_gateway(self):
        script = """
import os, socket
tor = os.environ['TOR_IP']
for destination in ('1.1.1.1', tor.rsplit('.', 1)[0] + '.1'):
    try:
        connection = socket.create_connection((destination, 443), timeout=2)
    except OSError:
        continue
    connection.close()
    raise SystemExit('Unexpected non-Tor network connection')
try:
    socket.create_connection(('127.0.0.11', 53), timeout=2)
except OSError:
    pass
else:
    raise SystemExit('Docker DNS was reachable')
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.settimeout(2)
        query = b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x03tor\\x00\\x00\\x01\\x00\\x01'
        dns.sendto(query, ('127.0.0.11', 53))
        dns.recv(512)
except OSError:
    pass
else:
    raise SystemExit('Docker UDP DNS was reachable')
with socket.create_connection((tor, 9050), timeout=5) as proxy:
    proxy.sendall(b'\\x05\\x01\\x00')
    assert proxy.recv(2) == b'\\x05\\x00'
print('Direct, bridge and Docker DNS access blocked; Tor SOCKS reachable')
"""
        output = self.manager.docker("exec", self.manager._container(), "python3", "-c", script)
        self.assertIn("blocked", output)

    def test_download_is_read_as_bounded_opaque_bytes(self):
        self.manager.docker("exec", self.manager._container(), "python3", "-c",
                            "from pathlib import Path; Path('/tmp/downloads/benign.txt').write_bytes(b'harmless fixture')")
        self.assertIn("benign.txt", self.manager.downloads())
        self.assertEqual(self.manager._sample_bytes("benign.txt"), b"harmless fixture")

    def test_public_https_reports_tor_exit_without_exposing_ip(self):
        output = self.manager.docker("exec", self.manager._container(), "python3", "-c", """
import http.client, json, os, socket, ssl
host = b'check.torproject.org'
with socket.create_connection((os.environ['TOR_IP'], 9050), timeout=60) as proxy:
    stream = proxy.makefile('rb')
    proxy.sendall(b'\\x05\\x01\\x00')
    assert stream.read(2) == b'\\x05\\x00', 'SOCKS negotiation failed'
    proxy.sendall(b'\\x05\\x01\\x00\\x03' + bytes([len(host)]) + host + b'\\x01\\xbb')
    reply = stream.read(4)
    assert len(reply) == 4 and reply[:3] == b'\\x05\\x00\\x00', 'Tor destination connection failed'
    if reply[3] == 1:
        stream.read(6)
    elif reply[3] == 4:
        stream.read(18)
    elif reply[3] == 3:
        stream.read(stream.read(1)[0] + 2)
    else:
        raise SystemExit('Invalid SOCKS address type')
    stream.close()
    with ssl.create_default_context().wrap_socket(proxy, server_hostname=host.decode()) as tls:
        tls.sendall(b'GET /api/ip HTTP/1.1\\r\\nHost: ' + host + b'\\r\\nConnection: close\\r\\n\\r\\n')
        response = http.client.HTTPResponse(tls)
        response.begin()
        assert response.status == 200, 'Tor exit-check HTTP request failed'
        assert json.loads(response.read(4096))['IsTor'] is True, 'Exit-check did not identify Tor'
print('HTTPS Tor exit verified; IP address not logged')
""", timeout=120)
        self.assertIn("HTTPS Tor exit verified", output)

    def test_z_tor_outage_cannot_enable_direct_fallback(self):
        self.manager._compose("browse", "stop", "gateway")
        output = self.manager.docker("exec", self.manager._container(), "python3", "-c", """
import socket
try:
    connection = socket.create_connection(('1.1.1.1', 443), timeout=3)
except OSError:
    print('Direct egress remains blocked during Tor outage')
else:
    connection.close()
    raise SystemExit('Unexpected clear-internet fallback')
""")
        self.assertIn("blocked", output)


@unittest.skipUnless(os.environ.get("PLATYSEEK_LIVE") == "1", "Set PLATYSEEK_LIVE=1 for Docker/Tor checks")
class LiveBrowsingVmGatewayTests(unittest.TestCase):
    def test_numeric_telegram_address_uses_tor_and_private_address_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="platyseek-vm-gateway-") as directory:
            manager = Manager(Path(directory))
            try:
                port = manager._start_gateway("browse", "", False, os.environ.get("PLATYSEEK_TRANSPORT", "snowflake"))
                for address, should_connect in (("149.154.167.50", True), ("127.0.0.1", False)):
                    with self.subTest(address=address), socket.create_connection(("127.0.0.1", port), timeout=15) as conn:
                        conn.settimeout(90)
                        conn.sendall(b"\x05\x01\x00")
                        self.assertEqual(conn.recv(2), b"\x05\x00")
                        conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(address) + b"\x01\xbb")
                        reply = conn.recv(10)
                        self.assertGreaterEqual(len(reply), 2)
                        self.assertEqual(reply[0], 5)
                        self.assertEqual(reply[1] == 0, should_connect)
            finally:
                manager.close()


if __name__ == "__main__":
    unittest.main()
