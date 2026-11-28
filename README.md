# PlatySeek

Desktop research launcher for **Windows and Linux x86-64**. Windows builds produce a
per-user MSI containing the application, Python/Tk runtime and ISO-writing library.
QEMU, Docker and Linux guests are prepared by the desktop Setup tab, not hidden MSI
custom actions. Their downloads are large and may need administrator consent,
Docker license acceptance, firmware virtualization, WSL2 setup and a reboot.

The desktop header, window icon, executable and MSI use the supplied project logo.

**This is an initial implementation, not a certified malware sandbox or an
anonymity guarantee. Do not detonate live malware on your everyday workstation.**
Use dedicated, patched research hardware for high-risk samples.

## Choices and boundaries

| Mode | Isolation | Internet |
| --- | --- | --- |
| Browser container | Unprivileged sandboxed Chromium, disposable RAM-backed profile, separate network firewall sidecar | Tor only; optional WireGuard VPN underneath Tor |
| Browsing VM | QEMU, disposable overlay on a separate clean Linux template | Restricted virtual network with only a Tor SOCKS forward |
| Linux/Windows analysis VM | QEMU, disposable overlay, read-only sample CD | Offline by default; optional public-destination VPN CONNECT proxy |

There is **no direct-internet research browsing choice** and **no LAN-scanning
choice**. Trusted installer, image and package downloads during Setup are a
separate, explicitly approved clear-internet bootstrap operation.

Choose **ordinary** Tor or **snowflake** in Browse. Snowflake (the desktop default)
uses Tor Project's published bridge configuration and a pinned Snowflake client
to traverse Tor-blocking networks; its public broker/STUN traffic is connection
setup, not direct research browsing. This is a client, **not** a volunteer relay
or host browser extension. If Tor cannot complete authenticated bootstrap, the app
blocks browsing without any clear-internet fallback. Bridges are not an anonymity
guarantee and can also be blocked.

Chromium is **not Tor Browser**: it routes through Tor but does not
provide Tor Browser's fingerprinting protections. Tor does not hide account
identity, timing correlations, browser exploits or information you voluntarily
disclose. Telegram Web runs inside the research browser; logging into a personal
Telegram account still identifies you. Native Telegram clients are not bundled.
Tor exits may be blocked by sites and can observe unencrypted HTTP.

## Windows setup

Download the unsigned MSI from the
[GitHub prerelease](https://github.com/AresX0/PlatySeek/releases/tag/v0.1.0).
The accompanying SHA256 file lets you verify the download with `Get-FileHash`.

1. Build or obtain the MSI and double-click it. Launch **PlatySeek** from Start.
2. In **Setup**, run **Install prerequisites**. The wizard downloads current stable
   x64 QEMU and Docker Desktop installers using Microsoft's official winget
   manifests, checks SHA256 before execution, and asks Windows for elevation.
   You must be entitled to Docker Desktop's license; review its terms before
   accepting the confirmation.
3. Start Docker Desktop. Follow its WSL2/virtualization prompts and reboot if
   requested. Run **Diagnostics** again. Docker must be in Linux-container mode.
   The app deliberately does not silently enable host OS features.
4. Choose **Prepare Tor browser** to build the patched Debian-based browser,
   Tor gateway and namespace guard images.
5. Choose **Prepare Linux analysis template**. This downloads the official Ubuntu
   24.04 LTS cloud image, verifies its SHA256 against the official HTTPS manifest,
   installs XFCE, Chromium and Telegram Desktop in a trusted provisioning VM, and waits for an
   explicit guest success marker before promoting two independent clean templates.
   Allow up to one hour and at least 20 GiB free space. Software emulation can be slow.
6. Start a Tor browser container, then **Open local browser**. Use the random
   username/password shown on Browse. The host opens only the local viewer, never
   research URLs. Press **Play** in the viewer for guest audio. Video is
   software-rendered; DRM, low latency and high frame rates are not guaranteed.
   To use Telegram, select **Open Telegram Web** on Browse after starting the
   container, then sign in inside the local viewer. The shortcut opens the
   official WebK client in the Tor browser, not a native host application.
   The Linux browsing VM also includes Telegram Desktop. In its connection/proxy
   settings select **SOCKS5**, server `10.0.2.100`, port `9050`, with username
   and password blank. The guest network is restricted to the Tor gateway; there is no
   direct fallback. Telegram Desktop requires a Telegram account, and calls may
   not work over Tor. Alternatively open `https://web.telegram.org/k/` in the VM.
   Newly prepared Linux guests use passwordless automatic login and disable the
   automatic screen lockers. Existing templates and session disks are not updated
   by installing the app; in an existing guest, disable both Light Locker and
   XScreenSaver in XFCE's Session and Startup application autostart settings.
   Anyone with access to the VM window can use the guest. The
   **Force stop VM** button immediately stops QEMU and retains its disk, but
   unsaved guest work can be lost.
   The browsing VM permits numeric-IP SOCKS requests for Telegram; Tor's
   SafeSocks restriction remains enabled for the container browser. The VM's
   restricted QEMU network blocks direct traffic, including DNS, so this is not
   a direct connection or a general-purpose routed network.
   Windows VM networking requires the specifically verified QEMU and libslirp
   binaries; unverified versions are blocked rather than weakening isolation.
   The patched library's source, changes and licenses are in
   `platyseek/resources/windows_slirp`. Offline VMs do not use this relay.
   Existing Linux templates must be rebuilt to add Telegram Desktop. Rebuilding
   requires confirmation and deletes existing Linux and browsing VM session disks.
   The shared clean base also includes Telegram in the separate offline analysis VM;
   it remains offline unless the restricted analysis VPN proxy is configured.

Optional Windows analysis: supply your own official, licensed, still-supported
BIOS-compatible x64 ISO, install offline, shut down the guest cleanly, then
**Seal installed Windows template**. Activate Windows inside the guest when
appropriate; do not paste a product key into chat or host settings. Eligible LTSC
or Server editions may suit this workflow. TPM/UEFI provisioning for Windows 11
is **not implemented**; no requirement bypass is supplied. Offline Windows
installation is interactive, not unattended.

## Linux setup / development

On Debian/Ubuntu, install `python3-venv`, `python3-tk`, `qemu-system-x86` and
`qemu-utils` using your system package manager. Install Docker Engine and Compose
v2 using the [official instructions](https://docs.docker.com/engine/install/).
Docker access grants root-equivalent host privileges; restrict that access.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python launcher.py
```

The initial Linux delivery is a source launcher, **not a one-click Linux installer**.
QEMU uses KVM where available, with TCG fallback. Browsing-VM playback uses the
host PulseAudio-compatible service; Windows uses DirectSound. Neither enables a
microphone. Container audio is one-way MP3 from a virtual PulseAudio sink.

Windows MSI build (Python 3.10-3.12 x64 with Tk):

```powershell
.\packaging\build-msi.ps1
```

MSI output is in `dist`. The initial build is unsigned: enterprise rollout should
add organizational Authenticode signing and an approved distribution channel.
There is no background auto-updater. Keep the app, host OS, hypervisor and Docker
patched; stop sessions and rerun browser preparation to rebuild images. Existing
VM templates are never automatically overwritten. **Rebuild/update Linux
templates** provisions fresh images before replacing the old Linux templates and
deleting their disposable session disks; stop all sessions and confirm first.
Windows templates and bookmarks are preserved. Windows template maintenance is
still an administrator-managed clean reinstall.

## Bookmarks and transfer

**Bookmarks** stores a title and HTTP(S)/onion URL in the host management layer.
Add, refresh, visit and delete them through the GUI. Visiting sends the URL into
the running Tor container; there is no host preview, DNS lookup or metadata fetch.
Enter the address manually to save it; automatic active-tab capture is not
implemented. Bookmarks intentionally survive browser/VM wipes.

For a downloaded sample:

1. In the container browser, download the file normally.
2. In **Analysis**, leave VPN empty for offline analysis, choose Linux or Windows,
   and **Refresh downloads**.
3. Select the file and **Transfer selected download to VM**.
4. Confirm. The app reads at most **64 MiB** as opaque bytes and puts them in a
   read-only ISO as `sample.bin`. It stops the current analysis VM, attaches that
   ISO to a disposable analysis overlay, and launches the guest.
5. Execute or examine the sample **manually inside the guest**. The host never
   opens a file association, extracts the sample archive, or executes the sample.
   There is no automatic execution or behavioral-reporting engine.

Stopping an analysis VM retains its disposable disk for later work; **Wipe**
removes all disposable VM disks, attached sample ISO and QEMU log. Browser stop
removes its RAM-backed profile/downloads; bookmark storage remains. Wipe means
filesystem deletion, **not forensic erasure**: SSDs, host swap, backups,
crash dumps and display/audio remnants can retain data.

## Optional VPN

Choose a provider-issued WireGuard `.conf` file. It must specify a **public IPv4
endpoint**, with no `PreUp`/`PostUp`/shutdown hooks. The trusted Gluetun container
reads only that selected file; do not use a corporate/LAN VPN. VPN configuration
is not copied into the guest or printed into the activity output.

Browsing still traverses Tor, even with VPN selected. Analysis has only a
restricted QEMU forward to **10.0.2.100:8118**, serving HTTP **CONNECT** for TCP
ports **80/443**. Configure proxy-aware research tools accordingly. This is not a
general routed NIC or a conventional HTTP forward proxy: some applications will
not work. Malware ignoring it stays offline.

The VPN proxy rejects non-global, private, loopback, link-local, multicast and
IPv4-mapped IPv6 addresses. It validates **all** DNS answers and connects to the
validated numeric address, preventing DNS-rebinding into a local target.
The guest cannot contact the host, LAN, DNS servers or arbitrary ports directly.
Gluetun supplies the VPN tunnel kill switch; a functioning provider configuration
and live failover validation are necessary before enabling real sample traffic.

## Safeguards and limits

- Browser traffic is constrained by a separate firewall namespace: only the Tor
  gateway's SOCKS port is permitted; Docker DNS and direct IPv4/IPv6 egress are
  blocked. The browser does not have `NET_ADMIN`; the trusted guard does.
- Viewer ports bind only to `127.0.0.1` and require random per-session HTTP Basic
  credentials. Loopback traffic is not encrypted; local malware/admins can still
  access it. Do not publish these ports or run PlatySeek on a multi-tenant host.
- Browser root filesystem is read-only, capabilities dropped, no-new-privileges
  enabled, with CPU-process/memory limits. No Docker socket or host directory is
  mounted into the browser. VPN alone needs `/dev/net/tun` and `NET_ADMIN`.
- Chromium retains its user-namespace sandbox. A pinned Playwright seccomp profile
  permits namespace creation plus Chromium's namespace-local `chroot` while all
  host capabilities remain dropped; it is not `seccomp=unconfined`. The setuid sandbox
  helper is disabled in favor of the namespace sandbox, never `--no-sandbox`.
  If the host cannot support it, startup fails rather than disabling sandboxing.
- VMs have no host folder mounts, clipboard integration, USB/GPU passthrough,
  SPICE service, remote monitor or externally listening VNC.
- Research VM networking is QEMU `restrict=on`, IPv6 off, with one explicitly
  permitted per-connection proxy forward. Offline analysis has **no NIC**.
- VM/hypervisor escapes and container/kernel escapes remain possible. Tor/VPN
  protect routing, not the host isolation boundary.
- One app instance owns the data directory. Normal close stops owned sessions;
  crashes/power loss may leave Docker/QEMU processes or sensitive data behind.
  Restart and use Stop/Wipe; orphaned QEMU processes require administrator
  inspection. The app never kills a PID read from untrusted persisted state.
- Host data lives in `%LOCALAPPDATA%\PlatySeek` or
  `$XDG_DATA_HOME/platyseek` (default `~/.local/share/platyseek`). Credentials and
  research bookmarks are sensitive local data; use full-disk encryption and
  appropriate ACLs. A host administrator can inspect Docker environment variables.
- The generated browser is not a hardened anonymity distribution; use dedicated
  hardware and purpose-built analysis tools for advanced threats.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe launcher.py --smoke-test
```

Focused tests cover proxy destination rejection/rebinding protection, Tor startup
failure cleanup, restricted QEMU commands, safe sample ISO shape, wipe scope,
bookmark persistence/host-fetch prevention, download checksum failure, GUI
confirmation, transport selection and worker lifecycle. The Windows validation
included **5 live Docker/Snowflake checks**: authenticated
viewer/audio, blocked direct/bridge/Docker DNS access, bounded harmless download
transfer, a public HTTPS Tor-exit check, and blocked direct egress during a Tor
outage. Test environments are removed afterward; exit IPs are not logged.
Ordinary Tor stalled on this network; Snowflake completed bootstrap successfully.
The clean Linux templates also passed disk checks and an offline boot check.
VPN routing/kill-switch, a licensed Windows guest, and native Linux-host operation
remain **unverified**. These checks are not proof of sandbox containment.
An isolated Windows QEMU guest test additionally verified concurrent Telegram-IP
SOCKS connections, blocked direct TCP and DNS, private-target rejection, and no
direct fallback after the Tor gateway stopped.

Run the harmless live checks after preparing the images:

```powershell
$env:PLATYSEEK_LIVE = "1"
$env:PLATYSEEK_TRANSPORT = "snowflake" # Or "ordinary" on an unblocked network.
.\.venv\Scripts\python.exe -m unittest tests.test_live -v
```

For the Windows guest test, set `PLATYSEEK_LIVE_VM=1` and run
`.\.venv\Scripts\python.exe -m unittest tests.test_live_vm -v`. It downloads a
checksum-verified Ubuntu image and starts a separate disposable VM and gateway.

Before live research, validate on a dedicated host that direct/LAN/DNS access
fails, a Tor outage does not fall back, VPN outage blocks analysis traffic, and
both offline templates boot with no NIC. Never use a live sample as a smoke test.

Sources: [QEMU networking](https://www.qemu.org/docs/master/system/invocation.html),
[Ubuntu images](https://cloud-images.ubuntu.com/noble/current/),
[winget manifests](https://github.com/microsoft/winget-pkgs),
[Gluetun WireGuard](https://github.com/qdm12/gluetun-wiki/blob/main/setup/options/wireguard.md),
[Chromium seccomp baseline](https://github.com/microsoft/playwright/blob/v1.64.1/utils/docker/seccomp_profile.json),
[Snowflake client/configuration](https://pkg.go.dev/gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/client),
[websockify](https://github.com/novnc/websockify). Third-party components retain
their own licenses.
