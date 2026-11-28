"""Trusted bootstrap operations, kept separate from research networking."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import time
import urllib.request
from urllib.parse import urlsplit
import uuid

import pycdlib

from platyseek.backend import Manager, PlatySeekError, command, executable, private_write, qemu_command

UBUNTU = "https://cloud-images.ubuntu.com/noble/current/"
IMAGE = "noble-server-cloudimg-amd64.img"
GITHUB = "https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/"
PACKAGES = {"Docker": "d/Docker/DockerDesktop", "QEMU": "s/SoftwareFreedomConservancy/QEMU"}
TRUSTED_HOSTS = {"desktop.docker.com", "qemu.weilnetz.de"}


def read_url(url: str, limit: int = 2 * 1024 * 1024) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "PlatySeek-Setup/0.1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise PlatySeekError("Trusted setup metadata exceeded its size limit.")
    return data


def download(url: str, destination: Path, expected_sha256: str) -> None:
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
        raise PlatySeekError("Invalid expected SHA256 checksum.")
    digest = hashlib.sha256()
    partial = destination.with_suffix(destination.suffix + ".partial")
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "PlatySeek-Setup/0.1"})
        with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as stream:
            if urlsplit(response.url).scheme != "https":
                raise PlatySeekError("Refusing an unencrypted setup download.")
            while block := response.read(1024 * 1024):
                digest.update(block)
                stream.write(block)
        if digest.hexdigest().lower() != expected_sha256.lower():
            raise PlatySeekError("Download checksum mismatch. The file will not be installed or booted.")
        partial.replace(destination)
    finally:
        partial.unlink(missing_ok=True)


def installer_metadata(package: str) -> tuple[str, str]:
    folder = PACKAGES[package]
    entries = json.loads(read_url(GITHUB + folder))
    versions = [entry["name"] for entry in entries if entry["type"] == "dir"
                and re.fullmatch(r"\d+(?:\.\d+){1,3}", entry["name"])]
    if not versions:
        raise PlatySeekError(f"No stable {package} installer is available.")
    version = max(versions, key=lambda value: tuple(int(part) for part in value.split(".")))
    identifier = "Docker.DockerDesktop" if package == "Docker" else "SoftwareFreedomConservancy.QEMU"
    url = f"https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/{folder}/{version}/{identifier}.installer.yaml"
    manifest = read_url(url).decode("utf-8")
    # Only read scalar metadata from the official manifest; never evaluate YAML tags.
    for stanza in re.split(r"(?m)^-\s+Architecture:\s*", manifest)[1:]:
        if stanza.splitlines()[0].strip() != "x64":
            continue
        link = re.search(r"(?m)^\s*InstallerUrl:\s*(https://\S+)\s*$", stanza)
        checksum = re.search(r"(?m)^\s*InstallerSha256:\s*([a-fA-F0-9]{64})\s*$", stanza)
        if link and checksum:
            selected = link.group(1)
            if urlsplit(selected).hostname not in TRUSTED_HOSTS:
                raise PlatySeekError("Installer host is not on the trusted allowlist.")
            return selected, checksum.group(1)
    raise PlatySeekError(f"Official {package} manifest did not contain a supported x64 installer.")


def elevated(program: Path, arguments: list[str]) -> None:
    def quote(value: str) -> str:
        return "'" + value.replace("'", "''") + "'"
    script = (f"$p = Start-Process -FilePath {quote(str(program))} -ArgumentList "
              f"@({','.join(quote(arg) for arg in arguments)}) -Verb RunAs -Wait -PassThru; exit $p.ExitCode")
    command(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=1800)


def cloud_seed(path: Path) -> None:
    # No account credential or research destination is present in the seed.
    user_data = """#cloud-config
hostname: platyseek-clean
users:
  - name: researcher
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
ssh_pwauth: false
package_update: true
packages: [xfce4, lightdm, xorg, dbus-x11]
write_files:
  - path: /etc/lightdm/lightdm.conf.d/50-platyseek.conf
    content: |
      [Seat:*]
      autologin-user=researcher
      autologin-user-timeout=0
      user-session=xfce
  - path: /etc/xdg/autostart/light-locker.desktop
    content: |
      [Desktop Entry]
      Type=Application
      Name=Light Locker
      Hidden=true
  - path: /etc/xdg/autostart/xscreensaver.desktop
    content: |
      [Desktop Entry]
      Type=Application
      Name=XScreenSaver
      Hidden=true
  - path: /etc/chromium/policies/managed/platyseek.json
    content: |
      {"ProxySettings":{"ProxyMode":"fixed_servers","ProxyServer":"socks5://10.0.2.100:9050","ProxyBypassList":"<-loopback>"},"DnsOverHttpsMode":"off","WebRtcIPHandlingPolicy":"disable_non_proxied_udp","BrowserSignin":0,"SyncDisabled":true}
  - path: /home/researcher/Desktop/Browser.desktop
    owner: researcher:researcher
    defer: true
    permissions: '0755'
    content: |
      [Desktop Entry]
      Type=Application
      Name=PlatySeek Chromium (Tor)
      Exec=/snap/bin/chromium --proxy-server=socks5://10.0.2.100:9050 --proxy-bypass-list=<-loopback> --disable-quic --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 10.0.2.100" https://check.torproject.org/
      Terminal=false
  - path: /home/researcher/Desktop/Telegram.desktop
    owner: researcher:researcher
    defer: true
    permissions: '0755'
    content: |
      [Desktop Entry]
      Type=Application
      Name=Telegram Desktop
      Exec=/snap/bin/telegram-desktop
      Terminal=false
  - path: /home/researcher/Desktop/README.txt
    owner: researcher:researcher
    defer: true
    content: |
      PlatySeek: this guest never has general-purpose research networking.
      Browsing profile: Tor SOCKS proxy 10.0.2.100:9050.
      Telegram Desktop: configure its custom SOCKS5 proxy as 10.0.2.100 port 9050;
      leave username and password empty. Other guest network routes are blocked.
      Proxy support and Telegram calls may be limited by Tor.
      Analysis profile: OFFLINE, or public HTTP CONNECT VPN proxy 10.0.2.100:8118.
      Samples appear on a read-only CD as sample.bin. Nothing auto-runs.
      Use only disposable copies; never run samples in this clean template.
  - path: /etc/systemd/system/platyseek-verify.service
    content: |
      [Unit]
      After=cloud-final.service
      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/platyseek-verify
      [Install]
      WantedBy=multi-user.target
  - path: /usr/local/sbin/platyseek-verify
    permissions: '0755'
    content: |
      #!/bin/sh
      set -eu
      cloud-init status --wait --format json > /var/log/platyseek-cloud-status.json
      test -x /usr/bin/startxfce4
      test -x /usr/sbin/lightdm
      snap list chromium
      snap list telegram-desktop
      test -x /snap/bin/telegram-desktop
      mkdir -p /var/snap/chromium/current/policies/managed
      cp /etc/chromium/policies/managed/platyseek.json /var/snap/chromium/current/policies/managed/platyseek.json
      systemctl disable platyseek-verify.service
      touch /etc/cloud/cloud-init.disabled
      echo PLATYSEEK_TEMPLATE_READY > /dev/ttyS0
      systemctl poweroff
  - path: /usr/local/sbin/platyseek-install-apps
    permissions: '0755'
    content: |
      #!/bin/sh
      for app in chromium telegram-desktop; do
        installed=false
        for attempt in 1 2 3; do
          if snap install "$app"; then
            installed=true
            break
          fi
          echo "$app snap installation attempt $attempt failed" >&2
          sleep 10
        done
        if [ "$installed" != true ]; then
          exit 1
        fi
      done
runcmd:
  - [systemctl, disable, --now, ssh.socket, ssh.service]
  - [/usr/local/sbin/platyseek-install-apps]
  - [systemctl, set-default, graphical.target]
  - [systemctl, daemon-reload]
  - [systemctl, enable, platyseek-verify.service]
  - [systemctl, start, --no-block, platyseek-verify.service]
"""
    # cloud-init itself reports provisioning errors to the serial setup log.
    image = pycdlib.PyCdlib()
    image.new(interchange_level=3, joliet=3, vol_ident="cidata")
    try:
        for name, data in (("user-data", user_data), ("meta-data", f"instance-id: {uuid.uuid4().hex}\nlocal-hostname: platyseek-clean\n")):
            raw = data.encode("utf-8")
            image.add_fp(io.BytesIO(raw), len(raw), iso_path="/" + name.upper().replace("-", "_") + ";1",
                         joliet_path="/" + name)
        image.write(str(path))
    finally:
        image.close()


class SetupService:
    def __init__(self, manager: Manager) -> None:
        self.manager = manager

    def diagnostics(self) -> str:
        lines = [f"Host: {platform.system()} {platform.machine()}",
                 "Windows/Linux x86-64 supported. Hardware acceleration requires virtualization enabled in firmware."]
        for name in ("docker", "qemu-system-x86_64", "qemu-img"):
            try:
                lines.append(f"{name}: {executable(name)}")
            except PlatySeekError as error:
                lines.append(str(error))
        try:
            self.manager.docker("info")
            lines.append("Docker daemon responsive.")
        except PlatySeekError as error:
            lines.append(str(error))
        lines.append("Docker Desktop may require admin approval, license acceptance, WSL2 setup and reboot.")
        return "\n".join(lines)

    def install_prerequisites(self) -> str:
        if os.name != "nt":
            raise PlatySeekError("On Debian/Ubuntu install: sudo apt install qemu-system-x86 qemu-utils python3-tk; "
                                "install Docker Engine + Compose v2 from docs.docker.com/engine/install. "
                                "Then run Diagnostics. PlatySeek does not elevate Linux package managers.")
        if platform.machine().lower() not in ("amd64", "x86_64"):
            raise PlatySeekError("This release requires an x86-64 host.")
        cache = self.manager.root / "runtime"
        results = []
        for package, tool in (("QEMU", "qemu-img"), ("Docker", "docker")):
            try:
                executable(tool)
                results.append(f"{package} already installed.")
                continue
            except PlatySeekError:
                pass  # Missing prerequisite is the reason this explicit installation is requested.
            url, checksum = installer_metadata(package)
            path = cache / f"{package}-setup.exe"
            download(url, path, checksum)
            if package == "QEMU":
                elevated(path, ["/S"])
            else:
                command([str(path), "install", "--user", "--quiet", "--accept-license", "--backend=wsl-2"],
                        timeout=1800)
            path.unlink()
            results.append(f"{package} installer completed.")
        results.append("Start Docker Desktop and complete its WSL2/virtualization prompts. "
                       "Reboot if requested, then rerun Diagnostics. WHPX is optional; QEMU can use slower TCG.")
        return "\n".join(results)

    def prepare_linux(self, rebuild: bool = False) -> str:
        manager = self.manager
        if manager.vm is not None or manager.browser_url:
            raise PlatySeekError("Stop VM and browser sessions before preparing a clean template.")
        if not rebuild and any((manager.root / "templates" / f"{kind}.qcow2").exists() for kind in ("linux", "browse")):
            raise PlatySeekError("Linux templates already exist. Do not overwrite a known-clean template in place.")
        if shutil.disk_usage(manager.root).free < 20 * 1024 ** 3:
            raise PlatySeekError("At least 20 GiB of free space is required for Linux guest preparation.")
        image = manager.root / "runtime" / IMAGE
        manifest = read_url(UBUNTU + "SHA256SUMS").decode("ascii")
        matches = re.findall(r"(?m)^([a-fA-F0-9]{64})\s+\*?" + re.escape(IMAGE) + r"\s*$", manifest)
        if len(matches) != 1:
            raise PlatySeekError("Official Ubuntu image checksum is missing or ambiguous.")
        download(UBUNTU + IMAGE, image, matches[0])
        pending = manager.root / "runtime" / "linux-preparing.qcow2"
        seed = manager.root / "runtime" / "cloud-seed.iso"
        log = manager.root / "runtime" / "linux-setup.log"
        command([executable("qemu-img"), "convert", "-f", "qcow2", "-O", "qcow2", str(image), str(pending)])
        command([executable("qemu-img"), "resize", str(pending), "40G"])
        cloud_seed(seed)
        args = qemu_command(pending, "linux", bootstrap=True, seed=seed, headless=True)
        # The serial console is captured only during trusted clean-image provisioning.
        args[args.index("-serial") + 1] = "stdio"
        with log.open("wb") as output:
            process = subprocess.Popen(args, stdout=output, stderr=output)
            try:
                deadline = time.monotonic() + 3600
                while time.monotonic() < deadline:
                    try:
                        code = process.wait(timeout=5)
                        break
                    except subprocess.TimeoutExpired:
                        text = log.read_text(encoding="utf-8", errors="replace")
                        if re.search(r"Running module .+ failed", text):
                            raise PlatySeekError("Linux cloud-init failed. See linux-setup.log; no template was promoted.")
                else:
                    raise PlatySeekError("Linux preparation timed out. See linux-setup.log; no template was promoted.")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=15)
        text = log.read_text(encoding="utf-8", errors="replace")
        if code or "PLATYSEEK_TEMPLATE_READY" not in text:
            raise PlatySeekError("Linux preparation did not prove success. See linux-setup.log; template was not promoted.")
        # Avoid retaining a dependency on the original download or setup overlay.
        for kind in ("linux", "browse"):
            target = manager.root / "templates" / f"{kind}.new.qcow2"
            command([executable("qemu-img"), "convert", "-f", "qcow2", "-O", "qcow2", str(pending), str(target)],
                    timeout=600)
        for kind in ("linux", "browse"):
            (manager.root / "sessions" / f"{kind}.qcow2").unlink(missing_ok=True)
            (manager.root / "templates" / f"{kind}.new.qcow2").replace(
                manager.root / "templates" / f"{kind}.qcow2")
        for path in (image, pending, seed):
            path.unlink()
        return "Clean Linux analysis and Tor-browsing templates prepared. Research copies are disposable."

    def rebuild_linux(self) -> str:
        return self.prepare_linux(rebuild=True)

    def create_windows(self, iso: str) -> str:
        if self.manager.vm is not None:
            raise PlatySeekError("Stop the current VM before installing Windows.")
        path = Path(iso).expanduser().resolve(strict=True)
        if not path.is_file() or path.suffix.lower() != ".iso":
            raise PlatySeekError("Select your official licensed Windows x64 ISO.")
        disk = self.manager.root / "runtime" / "windows-installing.qcow2"
        if (self.manager.root / "templates" / "windows.qcow2").exists():
            raise PlatySeekError("A Windows template already exists. Do not overwrite it.")
        if not disk.exists():
            command([executable("qemu-img"), "create", "-f", "qcow2", str(disk), "64G"])
        self.manager._spawn_vm(qemu_command(disk, "windows", install_iso=path), "windows-install")
        return ("Windows installer opened OFFLINE. Install and shut down the guest, then Seal Windows. "
                "Activate your license inside the guest, not in PlatySeek or chat. "
                "This release uses BIOS without TPM; use compatible Windows media, not a Windows 11 bypass.")

    def seal_windows(self) -> str:
        if self.manager.vm is not None and self.manager.vm.poll() is None:
            raise PlatySeekError("Shut Windows down inside the guest before sealing; forced shutdown is not a clean template.")
        source = self.manager.root / "runtime" / "windows-installing.qcow2"
        target = self.manager.root / "templates" / "windows.qcow2"
        if not source.exists() or target.exists():
            raise PlatySeekError("No unsealed Windows installation is available.")
        self.manager.stop_vm()
        command([executable("qemu-img"), "check", str(source)])
        command([executable("qemu-img"), "convert", "-f", "qcow2", "-O", "qcow2", str(source), str(target)], timeout=600)
        source.unlink()
        return "Windows template sealed. Only disposable overlays will be used for analysis."
