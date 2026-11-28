import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import pycdlib

from platyseek.backend import (Manager, PlatySeekError, MAX_SAMPLE, qemu_command,
                              sample_iso, validate_url, validate_vpn, command)
from platyseek.setup_service import cloud_seed, download, installer_metadata

SPEC = importlib.util.spec_from_file_location(
    "gateway_proxy", Path(__file__).parents[1] / "platyseek" / "resources" / "gateway" / "proxy.py")
PROXY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROXY)


class IsolationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.manager = Manager(self.root)

    def tearDown(self):
        # These tests never launch external services.
        self.manager._lock.close()
        self.directory.cleanup()

    def test_analysis_has_no_nic_and_no_host_integration(self):
        with patch("platyseek.backend.executable", return_value="qemu"):
            args = qemu_command(self.root / "disk.qcow2", "linux")
        self.assertIn("none", args[args.index("-nic") + 1:])
        for forbidden in ("-virtfs", "-fsdev", "-vnc", "-spice", "usb-host", "hostfwd"):
            self.assertFalse(any(forbidden in arg for arg in args), forbidden)

    def test_vm_egress_is_restricted_single_public_proxy_forward(self):
        with patch("platyseek.backend.executable", return_value="qemu"):
            for kind, port in (("browse", 9050), ("linux", 8118), ("windows", 8118)):
                staged = self.root / "qemu-system-x86_64.exe" if os.name == "nt" else None
                args = qemu_command(self.root / "disk.qcow2", kind, 19050, windows_relay_qemu=staged)
                network = args[args.index("-netdev") + 1]
                self.assertIn("restrict=on", network)
                self.assertIn(f"guestfwd=tcp:10.0.2.100:{port}-cmd:", network)
                if os.name == "nt":
                    self.assertIn("-cmd:platyseek-loopback:19050", network)
                self.assertNotIn("hostfwd", network)

    @unittest.skipUnless(os.name == "nt", "Windows relay is only used on Windows")
    def test_windows_network_requires_verified_relay(self):
        with patch("platyseek.backend.executable", return_value="qemu"):
            with self.assertRaises(PlatySeekError):
                qemu_command(self.root / "disk.qcow2", "browse", 19050)

    def test_windows_relay_stages_only_verified_binaries(self):
        qemu_dir = self.root / "qemu"
        resource_dir = self.root / "resources"
        qemu_dir.mkdir()
        (resource_dir / "windows_slirp").mkdir(parents=True)
        qemu = qemu_dir / "qemu-system-x86_64.exe"
        original = qemu_dir / "libslirp-0.dll"
        patched = resource_dir / "windows_slirp" / "libslirp-0.dll"
        for path, content in ((qemu, b"qemu"), (original, b"original"), (patched, b"patched")):
            path.write_bytes(content)
        digest = lambda content: hashlib.sha256(content).hexdigest()
        with patch("platyseek.backend.executable", return_value=str(qemu)), \
                patch("platyseek.backend.RESOURCES", resource_dir), \
                patch("platyseek.backend.WINDOWS_QEMU_SHA256", digest(b"qemu")), \
                patch("platyseek.backend.WINDOWS_SLIRP_SHA256", digest(b"original")), \
                patch("platyseek.backend.PATCHED_SLIRP_SHA256", digest(b"patched")):
            staged, dependencies = self.manager._prepare_windows_relay()
            self.assertEqual(staged.read_bytes(), b"qemu")
            self.assertEqual((staged.parent / "libslirp-0.dll").read_bytes(), b"patched")
            self.assertEqual(dependencies, qemu_dir)
            with patch("platyseek.backend.shutil.copyfile") as copy:
                self.manager._prepare_windows_relay()
                copy.assert_not_called()
            original.write_bytes(b"unexpected")
            with self.assertRaises(PlatySeekError):
                self.manager._prepare_windows_relay()

    def test_setup_networking_cannot_be_combined_with_samples_or_gateway(self):
        with self.assertRaises(PlatySeekError):
            qemu_command(Path("disk"), "linux", sample=Path("sample"), bootstrap=True)
        with self.assertRaises(PlatySeekError):
            qemu_command(Path("disk"), "browse", gateway_port=19050, bootstrap=True)

    def test_force_stop_kills_running_vm_and_retains_disk(self):
        disk = self.root / "sessions" / "browse.qcow2"
        disk.write_bytes(b"session")
        process = Mock()
        process.poll.return_value = None
        self.manager.vm = process
        self.manager.vm_kind = "browse"
        self.manager.stop_vm()
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=15)
        process.terminate.assert_not_called()
        self.assertEqual(disk.read_bytes(), b"session")
        self.assertIsNone(self.manager.vm)

    def test_closed_vm_is_cleaned_before_restart(self):
        (self.root / "templates" / "linux.qcow2").write_bytes(b"template")
        (self.root / "sessions" / "linux.qcow2").write_bytes(b"overlay")
        process = Mock()
        process.poll.return_value = 0
        self.manager.vm = process
        self.manager.vm_kind = "linux"
        self.manager._spawn_vm = Mock()
        with patch("platyseek.backend.executable", return_value="qemu"):
            self.manager.start_vm()
        process.kill.assert_not_called()
        self.manager._spawn_vm.assert_called_once()

    def test_browser_uses_unprivileged_namespace_guard_and_no_clear_network(self):
        self.manager.password = "test-only"
        manifest, _, _ = self.manager._manifest("browse", browser=True)
        browser = manifest["services"]["browser"]
        guard = manifest["services"]["guard"]
        self.assertEqual(browser["network_mode"], "service:guard")
        self.assertNotIn("networks", browser)
        self.assertNotIn("volumes", browser)
        self.assertEqual(browser["cap_drop"], ["ALL"])
        self.assertNotIn("cap_add", browser)
        self.assertTrue(manifest["networks"]["private"]["internal"])
        self.assertEqual(guard["cap_add"], ["NET_ADMIN"])
        self.assertNotIn("ports", guard)
        self.assertTrue(all(port.startswith("127.0.0.1:") for port in manifest["services"]["gateway"]["ports"]))
        self.assertNotEqual(guard["networks"]["private"]["ipv4_address"],
                            manifest["services"]["gateway"]["networks"]["private"]["ipv4_address"])

    def test_analysis_gateway_requires_vpn(self):
        with self.assertRaises(PlatySeekError):
            self.manager._manifest("analysis")

    def test_snowflake_preserves_tor_only_namespace_and_rejects_direct_mode(self):
        manifest, _, _ = self.manager._manifest("browse", browser=True, tor_transport="snowflake")
        self.assertEqual(manifest["services"]["gateway"]["environment"]["TOR_TRANSPORT"], "snowflake")
        self.assertEqual(manifest["services"]["gateway"]["environment"]["TOR_ALLOW_IP_SOCKS"], "0")
        self.assertEqual(manifest["services"]["browser"]["network_mode"], "service:guard")
        with self.assertRaises(PlatySeekError):
            self.manager._manifest("browse", tor_transport="direct")

    def test_browsing_vm_allows_numeric_socks_requests_without_direct_network(self):
        manifest, _, _ = self.manager._manifest("browse", browser=False, tor_transport="snowflake")
        self.assertEqual(manifest["services"]["gateway"]["environment"]["TOR_ALLOW_IP_SOCKS"], "1")
        self.assertTrue(manifest["networks"]["private"]["internal"])
        self.assertTrue(all(port.startswith("127.0.0.1:") for port in manifest["services"]["gateway"]["ports"]))
        with patch("platyseek.backend.executable", return_value="qemu"):
            staged = self.root / "qemu-system-x86_64.exe" if os.name == "nt" else None
            args = qemu_command(self.root / "disk.qcow2", "browse", 19050, windows_relay_qemu=staged)
        network = args[args.index("-netdev") + 1]
        self.assertIn("restrict=on", network)
        self.assertIn("ipv6=off", network)

    def test_snowflake_with_vpn_keeps_transport_in_vpn_namespace(self):
        self.manager.docker = Mock(side_effect=["", "qmcgaw/gluetun@sha256:" + "a" * 64])
        with patch("platyseek.backend.validate_vpn", return_value=self.root / "vpn.conf"):
            manifest, _, _ = self.manager._manifest("browse", "vpn.conf", True, "snowflake")
        gateway = manifest["services"]["gateway"]
        self.assertEqual(gateway["network_mode"], "service:vpn")
        self.assertNotIn("networks", gateway)
        self.assertNotIn("ports", gateway)
        self.assertEqual(gateway["environment"]["TOR_TRANSPORT"], "snowflake")

    def test_gateway_unknown_transport_fails_before_starting_tor(self):
        with patch.dict(PROXY.os.environ, {"TOR_TRANSPORT": "direct"}, clear=True), \
                patch.object(PROXY.subprocess, "Popen") as spawn:
            with self.assertRaises(ValueError):
                PROXY.main()
        spawn.assert_not_called()

    def test_gateway_enables_numeric_socks_only_for_explicit_vm_setting(self):
        for value, expected in (("0", []), ("1", ["--SafeSocks", "0"])):
            with self.subTest(value=value), \
                    patch.dict(PROXY.os.environ, {"TOR_ALLOW_IP_SOCKS": value}, clear=True), \
                    patch.object(PROXY.subprocess, "Popen") as spawn:
                spawn.return_value.wait.return_value = 0
                with self.assertRaises(SystemExit):
                    PROXY.main()
                self.assertEqual(spawn.call_args.args[0], ["tor", "-f", "/etc/tor/torrc", *expected])
        with patch.dict(PROXY.os.environ, {"TOR_ALLOW_IP_SOCKS": "unexpected"}, clear=True), \
                patch.object(PROXY.subprocess, "Popen") as spawn:
            with self.assertRaises(ValueError):
                PROXY.main()
            spawn.assert_not_called()

    def test_tor_verification_failure_removes_gateway_no_fallback(self):
        self.manager._check_docker = Mock()
        self.manager._compose = Mock()
        self.manager._wait_view = Mock()
        self.manager._verify_tor = Mock(side_effect=PlatySeekError("Tor failed"))
        with self.assertRaises(PlatySeekError):
            self.manager.start_browser()
        self.assertEqual(self.manager.browser_url, "")
        self.assertFalse(self.manager.gateway_ports)
        self.assertTrue(any(call.args[1:] == ("down", "--volumes", "--remove-orphans")
                            for call in self.manager._compose.call_args_list))

    def test_bookmarks_survive_wipe_and_never_open_on_host(self):
        self.manager.add_bookmark("Research", "https://example.onion/")
        self.manager.docker = Mock(return_value="")
        self.manager._container = Mock(return_value="container")
        with patch("platyseek.backend.webbrowser.open") as host_open:
            bookmark = self.manager.bookmarks()[0]
            self.manager.visit_bookmark(bookmark["id"])
            self.manager.wipe_vm()
        host_open.assert_not_called()
        self.manager.docker.assert_called_once_with(
            "exec", "container", "chromium", "--disable-setuid-sandbox", "--user-data-dir=/tmp/profile",
            "--new-window", "https://example.onion/")
        self.assertEqual(self.manager.bookmarks()[0], bookmark)
        self.manager.remove_bookmark(bookmark["id"])
        self.assertEqual(self.manager.bookmarks(), [])

    def test_telegram_opens_only_in_running_isolated_browser(self):
        self.manager.docker = Mock()
        with patch("platyseek.backend.webbrowser.open") as host_open:
            with self.assertRaises(PlatySeekError):
                self.manager.open_telegram()
            self.manager.docker.assert_not_called()
            self.manager.browser_url = "http://127.0.0.1:5800/index.html"
            self.manager._compose = Mock(return_value="a" * 64)
            self.manager.open_telegram()
            host_open.assert_not_called()
        self.manager.docker.assert_called_once_with(
            "exec", "a" * 64, "chromium", "--disable-setuid-sandbox",
            "--user-data-dir=/tmp/profile", "--new-window", "https://web.telegram.org/k/")

    def test_url_rejects_lan_credentials_and_non_web_schemes(self):
        for url in ("http://127.0.0.1", "http://192.168.1.2", "http://[::1]",
                    "file:///x", "http://admin:secret@example.com", "http://router.local",
                    "http://example.com:445", "http://example.com\\@localhost", "http://example.com\n"):
            with self.subTest(url=url), self.assertRaises(PlatySeekError):
                validate_url(url)

    def test_proxy_rejects_private_multicast_and_mixed_dns_results(self):
        for addresses in (["127.0.0.1"], ["10.2.3.4"], ["169.254.169.254"], ["::1"],
                          ["224.0.0.1"], ["::ffff:8.8.8.8"], ["8.8.8.8", "192.168.1.1"]):
            results = [(2, 1, 6, "", (address, 443)) for address in addresses]
            with patch.object(PROXY.socket, "getaddrinfo", return_value=results):
                with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                    PROXY.public_addresses("test.example", 443)

    def test_proxy_returns_validated_numeric_address_without_second_lookup(self):
        results = [(2, 1, 6, "", ("8.8.8.8", 443))]
        with patch.object(PROXY.socket, "getaddrinfo", return_value=results) as lookup:
            self.assertEqual(PROXY.public_addresses("test.example", 443), results)
            lookup.assert_called_once()

    def test_sample_iso_has_only_fixed_name_and_exact_bytes(self):
        target = self.root / "sample.iso"
        raw = b"MZ\x00untrusted-but-not-executed"
        sample_iso(raw, target)
        image = pycdlib.PyCdlib()
        image.open(str(target))
        try:
            output = io.BytesIO()
            image.get_file_from_iso_fp(output, joliet_path="/sample.bin")
            self.assertEqual(output.getvalue(), raw)
        finally:
            image.close()
        with self.assertRaises(PlatySeekError):
            sample_iso(b"", target)

    def test_wipe_only_removes_named_sessions_not_templates_or_bookmarks(self):
        for relative in ("templates/linux.qcow2", "sessions/linux.qcow2", "sessions/sample.iso"):
            (self.root / relative).write_bytes(b"x")
        self.manager.add_bookmark("Research", "https://example.org")
        self.manager.wipe_vm()
        self.assertTrue((self.root / "templates" / "linux.qcow2").exists())
        self.assertFalse((self.root / "sessions" / "linux.qcow2").exists())
        self.assertFalse((self.root / "sessions" / "sample.iso").exists())
        self.assertEqual(len(self.manager.bookmarks()), 1)

    def test_vpn_rejects_hooks_and_lan_endpoints(self):
        path = self.root / "vpn.conf"
        base = "[Interface]\nPrivateKey=test\n[Peer]\nPublicKey=test\nEndpoint={}\n"
        for endpoint in ("192.168.1.1:51820", "localhost:51820", "vpn.example.com:51820"):
            path.write_text(base.format(endpoint))
            with self.assertRaises(PlatySeekError):
                validate_vpn(str(path))
        path.write_text(base.format("8.8.8.8:51820") + "PostUp=echo something\n")
        with self.assertRaises(PlatySeekError):
            validate_vpn(str(path))

    def test_malformed_bookmarks_are_not_silently_overwritten(self):
        path = self.root / "bookmarks.json"
        path.write_text("{}")
        with self.assertRaises(PlatySeekError):
            self.manager.add_bookmark("New", "https://example.com")
        self.assertEqual(path.read_text(), "{}")

    def test_checksum_failure_never_promotes_download(self):
        response = Mock()
        response.url = "https://example.com/file"
        response.read.side_effect = [b"modified", b""]
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        path = self.root / "download"
        with patch("platyseek.setup_service.urllib.request.urlopen", return_value=response):
            with self.assertRaises(PlatySeekError):
                download(response.url, path, "0" * 64)
        self.assertFalse(path.exists())
        self.assertFalse(path.with_suffix(".partial").exists())

    def test_cloud_seed_has_guest_success_verification_and_no_sample(self):
        target = self.root / "seed.iso"
        cloud_seed(target)
        image = pycdlib.PyCdlib()
        image.open(str(target))
        try:
            output = io.BytesIO()
            image.get_file_from_iso_fp(output, joliet_path="/user-data")
            text = output.getvalue().decode()
            self.assertIn("cloud-init status --wait --format json", text)
            self.assertIn("PLATYSEEK_TEMPLATE_READY", text)
            self.assertIn("systemctl disable platyseek-verify.service", text)
            self.assertIn("/etc/cloud/cloud-init.disabled", text)
            self.assertIn('for app in chromium telegram-desktop; do', text)
            self.assertIn("snap list telegram-desktop", text)
            self.assertIn("Exec=/snap/bin/telegram-desktop", text)
            self.assertIn("/etc/xdg/autostart/light-locker.desktop", text)
            self.assertIn("/etc/xdg/autostart/xscreensaver.desktop", text)
            self.assertIn("Hidden=true", text)
            self.assertIn("SOCKS5 proxy as 10.0.2.100 port 9050", text)
            self.assertNotIn("lock_passwd: false", text)
        finally:
            image.close()

    def test_start_without_transfer_does_not_reattach_stale_sample(self):
        (self.root / "templates" / "linux.qcow2").write_bytes(b"template")
        (self.root / "sessions" / "linux.qcow2").write_bytes(b"overlay")
        (self.root / "sessions" / "sample.iso").write_bytes(b"old sample")
        self.manager._spawn_vm = Mock()
        with patch("platyseek.backend.executable", return_value="qemu"):
            self.manager.start_vm()
        args = self.manager._spawn_vm.call_args.args[0]
        self.assertFalse(any("sample.iso" in argument for argument in args))

    def test_two_managers_cannot_share_runtime(self):
        with self.assertRaises(PlatySeekError):
            Manager(self.root)

    def test_command_makes_adjacent_docker_credential_helper_discoverable(self):
        result = Mock(returncode=0, stdout="ok", stderr="")
        binary = str(self.root / "Docker" / "docker.exe")
        with patch("platyseek.backend.subprocess.run", return_value=result) as run:
            self.assertEqual(command([binary, "build"]), "ok")
        self.assertTrue(run.call_args.kwargs["env"]["PATH"].startswith(str(Path(binary).parent)))


if __name__ == "__main__":
    unittest.main()
