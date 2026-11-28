"""PlatySeek's desktop interface. All Tk work stays on the main thread."""

from __future__ import annotations

import queue
import re
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable
from platyseek.backend import PlatySeekError


def error_summary(exc: Exception) -> str:
    if not isinstance(exc, PlatySeekError):
        return type(exc).__name__ + ": unexpected failure; no sensitive details displayed."
    text = str(exc)
    return re.sub(r"(?i)((?:private[_ -]?key|password|preshared[_ -]?key|token|secret)\s*[:=]\s*)\S+",
                  r"\1[redacted]", text)


class PlatySeekApp:
    def __init__(self, root: tk.Tk, manager, setup_service):
        self.root = root
        self.manager = manager
        self.setup_service = setup_service
        self._events: queue.Queue = queue.Queue()
        self._controls = []
        self._busy = False
        self._closing = False
        self._credentials = ("", "")
        self.browse_vpn = tk.StringVar()
        self.tor_transport = tk.StringVar(value="snowflake")
        self.analysis_vpn = tk.StringVar()
        self.sample = tk.StringVar()
        self.kind = tk.StringVar(value="linux")
        self.browser_url = tk.StringVar(value="Not running")
        self.browser_user = tk.StringVar()
        self.browser_password = tk.StringVar()
        self.show_password = tk.BooleanVar(value=False)
        self.activity = tk.StringVar(value="Ready")
        self.bookmark_title = tk.StringVar()
        self.bookmark_url = tk.StringVar()
        self._bookmarks = []

        root.title("PlatySeek")
        root.geometry("860x720")
        root.minsize(720, 560)
        root.protocol("WM_DELETE_WINDOW", self._request_close)
        logo_path = Path(__file__).parent / "resources" / "branding" / "logo.png"
        self._logo_full = None
        if logo_path.exists():
            self._logo_full = tk.PhotoImage(file=str(logo_path))
            self._logo = self._logo_full.subsample(8)
            root.iconphoto(True, self._logo_full)
            header = ttk.Frame(root)
            header.pack(fill="x", padx=12, pady=(8, 0))
            ttk.Label(header, image=self._logo).pack(side="left")
            ttk.Label(header, text="PlatySeek", font=("Segoe UI", 22, "bold")).pack(side="left", padx=16)
        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)
        self._setup_tab(self._tab(notebook, "Setup"))
        self._browse_tab(self._tab(notebook, "Browse"))
        self._bookmarks_tab(self._tab(notebook, "Bookmarks"))
        self._analysis_tab(self._tab(notebook, "Analysis"))
        self._status_tab(self._tab(notebook, "Status"))
        ttk.Label(root, textvariable=self.activity, anchor="w").pack(
            fill="x", padx=12, pady=(0, 8)
        )
        self._poll_id = root.after(100, self._drain_events)

    @staticmethod
    def _tab(notebook, title):
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text=title)
        return frame

    @staticmethod
    def _text(parent, text):
        label = ttk.Label(parent, text=text, wraplength=790, justify="left")
        label.pack(fill="x", pady=(0, 9))
        return label

    def _button(self, parent, text, command):
        button = ttk.Button(parent, text=text, command=command)
        button.pack(anchor="w", pady=3)
        self._controls.append(button)
        return button

    def _vpn_picker(self, parent, variable):
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=5)
        ttk.Label(row, text="Optional WireGuard file:").pack(side="left")
        entry = ttk.Entry(row, textvariable=variable, state="readonly")
        entry.pack(side="left", fill="x", expand=True, padx=6)
        button = ttk.Button(
            row, text="Choose…",
            command=lambda: self._choose_file(variable, "WireGuard configuration", [("WireGuard config", "*.conf"), ("All files", "*.*")]),
        )
        button.pack(side="left")
        self._controls.append(button)
        clear = ttk.Button(row, text="Clear", command=lambda: variable.set(""))
        clear.pack(side="left", padx=(5, 0))
        self._controls.append(clear)

    def _choose_file(self, variable, title, filetypes):
        path = filedialog.askopenfilename(parent=self.root, title=title, filetypes=filetypes)
        if path:
            variable.set(path)

    def _setup_tab(self, frame):
        self._text(frame, "Setup downloads trusted packages and official VM images. These operations can take a long time; Linux provisioning may take 30 minutes or more.")
        self._button(frame, "Run diagnostics", lambda: self._run("Running diagnostics", self.setup_service.diagnostics))
        self._button(frame, "Install prerequisites", self._install_prerequisites)
        self._button(frame, "Prepare Tor browser", lambda: self._run("Preparing browser", self.manager.prepare_browser))
        self._button(frame, "Prepare Linux analysis template", self._prepare_linux)
        self._button(frame, "Rebuild/update Linux templates", self._rebuild_linux)
        self._text(frame, "Windows: bring licensed, still-supported BIOS-compatible x64 media (such as eligible LTSC/Server editions). Windows 11's TPM/UEFI requirements are not implemented. Install and activate Windows inside the guest; never paste a license key into chat or PlatySeek.")
        self._button(frame, "Create Windows installation VM…", self._create_windows)
        self._button(frame, "Seal installed Windows template", self._seal_windows)

    def _browse_tab(self, frame):
        self._text(frame, "Browsing always uses Tor. An optional WireGuard VPN runs underneath Tor; there is no direct Internet browsing mode. Browser containers share the host kernel; a VM offers a stronger boundary, but neither is risk-free.")
        self._vpn_picker(frame, self.browse_vpn)
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=4)
        ttk.Label(row, text="Tor connection:").pack(side="left")
        transport = ttk.Combobox(row, textvariable=self.tor_transport, state="readonly",
                                 values=("ordinary", "snowflake"))
        transport.pack(side="left", padx=8)
        self._controls.append(transport)
        self._text(frame, "Snowflake uses public brokers/STUN to reach Tor on blocked networks. Research browsing still uses Tor. Neither choice permits direct Internet browsing.")
        launch = ttk.Frame(frame)
        launch.pack(fill="x")
        self._button(launch, "Start Tor browser container", self._start_browser).pack(side="left", padx=(0, 6))
        self._button(launch, "Open local browser", lambda: self._run("Opening browser", self.manager.open_browser)).pack(side="left", padx=(0, 6))
        self._button(launch, "Open Telegram Web", lambda: self._run("Opening Telegram Web", self.manager.open_telegram)).pack(side="left")
        self._button(frame, "Start Tor browsing VM", self._start_browsing_vm)
        self._text(frame, "Browsing VM: Chromium and Telegram Desktop use Tor SOCKS 10.0.2.100:9050. Configure Telegram's custom SOCKS5 proxy in the guest. VM profiles are separate.")
        self._text(frame, "The local viewer supports software-rendered video and guest audio. Press Play in its audio control. DRM/high frame rates are not guaranteed; host microphone and clipboard remain disabled.")
        stop = ttk.Frame(frame)
        stop.pack(fill="x")
        self._button(stop, "Stop browser session", self._stop_browser).pack(side="left", padx=(0, 6))
        self._button(stop, "Force stop VM", self._stop_vm).pack(side="left", padx=(0, 6))
        self._button(stop, "Wipe browser data", self._wipe_browser).pack(side="left")
        for label, variable, secret in (
            ("Local browser URL:", self.browser_url, False),
            ("Username:", self.browser_user, False),
            ("Password:", self.browser_password, True),
        ):
            row = ttk.Frame(frame)
            row.pack(fill="x", pady=2)
            ttk.Label(row, text=label, width=19).pack(side="left")
            entry = ttk.Entry(row, textvariable=variable, state="readonly", show="*" if secret else "")
            entry.pack(side="left", fill="x", expand=True)
            if secret:
                self.password_entry = entry
        reveal = ttk.Checkbutton(
            frame, text="Show session password (enter it in the local viewer)",
            variable=self.show_password,
            command=lambda: self.password_entry.configure(show="" if self.show_password.get() else "*"),
        )
        reveal.pack(anchor="w", pady=4)
        self._controls.append(reveal)

    def _analysis_tab(self, frame):
        self._text(frame, "Malware analysis runs only in disposable Linux or Windows VMs, offline by default. Optional VPN access is limited to the public HTTP(S) proxy 10.0.2.100:8118 (CONNECT ports 80/443 only). Apps ignoring the proxy remain offline; no LAN scanning. VMs reduce, but do not eliminate, risk.")
        self._vpn_picker(frame, self.analysis_vpn)
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=5)
        ttk.Label(row, text="Analysis guest:").pack(side="left")
        for value, label in (("linux", "Linux"), ("windows", "Windows")):
            control = ttk.Radiobutton(row, text=label, variable=self.kind, value=value)
            control.pack(side="left", padx=5)
            self._controls.append(control)
        self._button(frame, "Start/resume analysis VM (no sample CD)", self._start_vm)
        self._button(frame, "Force stop VM", self._stop_vm)
        self._button(frame, "Wipe analysis data", self._wipe_vm)
        self._text(frame, "Transfer only a named browser download into an analysis VM. This stops the current analysis session, attaches a sample ISO, and starts a disposable VM; the sample is not executed on the host or automatically in the guest.")
        row = ttk.Frame(frame)
        row.pack(fill="x")
        self.samples = ttk.Combobox(row, textvariable=self.sample, state="readonly")
        self.samples.pack(side="left", fill="x", expand=True)
        self._controls.append(self.samples)
        refresh = ttk.Button(row, text="Refresh downloads", command=self._refresh_downloads)
        refresh.pack(side="left", padx=5)
        self._controls.append(refresh)
        self._button(frame, "Transfer selected download to VM", self._send_download)

    def _bookmarks_tab(self, frame):
        self._text(frame, "Bookmarks are stored locally and can reveal sensitive research history. They survive session wipes until deleted. Visiting opens the URL only inside the running Tor browser; PlatySeek does not preview or fetch bookmarks on the host.")
        for label, variable in (("Title:", self.bookmark_title), ("URL:", self.bookmark_url)):
            row = ttk.Frame(frame)
            row.pack(fill="x", pady=3)
            ttk.Label(row, text=label, width=8).pack(side="left")
            ttk.Entry(row, textvariable=variable).pack(side="left", fill="x", expand=True)
        self._button(frame, "Save bookmark", self._add_bookmark)
        self.bookmark_list = tk.Listbox(frame, height=10, exportselection=False)
        self.bookmark_list.pack(fill="both", expand=True, pady=5)
        self._controls.append(self.bookmark_list)
        self._button(frame, "Refresh bookmarks", self._refresh_bookmarks)
        self._button(frame, "Visit selected in Tor browser", self._visit_bookmark)
        self._button(frame, "Delete selected bookmark", self._remove_bookmark)

    def _refresh_bookmarks(self):
        def show(bookmarks):
            self._bookmarks = bookmarks
            self.bookmark_list.delete(0, "end")
            for bookmark in bookmarks:
                self.bookmark_list.insert("end", f"{bookmark['title']} — {bookmark['url']}")
            self._write(f"Found {len(bookmarks)} bookmark(s).")
        self._run("Listing bookmarks", self.manager.bookmarks, show)

    def _add_bookmark(self):
        title, url = self.bookmark_title.get().strip(), self.bookmark_url.get().strip()
        if not title or not url:
            messagebox.showwarning("Bookmark", "Enter a title and URL.", parent=self.root)
            return
        def done(_result):
            self.bookmark_title.set("")
            self.bookmark_url.set("")
            self._write("Bookmark saved.")
            self._refresh_bookmarks()
        self._run("Saving bookmark", lambda: self.manager.add_bookmark(title, url), done)

    def _selected_bookmark(self):
        selection = self.bookmark_list.curselection()
        if not selection:
            messagebox.showwarning("Bookmark", "Select a bookmark first.", parent=self.root)
            return None
        return self._bookmarks[selection[0]]["id"]

    def _visit_bookmark(self):
        bookmark_id = self._selected_bookmark()
        if bookmark_id is not None:
            self._run("Opening bookmark in Tor browser", lambda: self.manager.visit_bookmark(bookmark_id),
                      lambda _result: self._write("Bookmark opened in the Tor browser."))

    def _remove_bookmark(self):
        bookmark_id = self._selected_bookmark()
        if bookmark_id is not None and self._confirm("Delete bookmark", "Permanently delete the selected bookmark?"):
            def done(_result):
                self._bookmarks = []
                self.bookmark_list.delete(0, "end")
                self._write("Bookmark deleted.")
                self._refresh_bookmarks()
            self._run("Deleting bookmark", lambda: self.manager.remove_bookmark(bookmark_id), done)

    def _status_tab(self, frame):
        self._text(frame, "Operation results and diagnostics appear here. Credentials are shown only on the Browse tab, not in this activity output.")
        self._button(frame, "Refresh status", lambda: self._run("Refreshing status", self.manager.status))
        self.output = tk.Text(frame, wrap="word", state="disabled", height=20)
        self.output.pack(fill="both", expand=True, pady=8)

    def _confirm(self, title, text):
        return messagebox.askyesno(title, text, parent=self.root, icon="warning")

    def _install_prerequisites(self):
        if self._confirm("Install prerequisites", "Download verified QEMU and Docker Desktop installers and install them with administrator approval? This accepts Docker's license and may require WSL2 setup or a reboot. Review Docker Desktop licensing for your organization before continuing."):
            self._run("Installing prerequisites", self.setup_service.install_prerequisites)

    def _prepare_linux(self):
        if self._confirm("Prepare Linux", "Download and provision official Linux templates using trusted setup networking? This can take up to an hour. Existing templates will not be overwritten."):
            self._run("Preparing Linux template", self.setup_service.prepare_linux)

    def _rebuild_linux(self):
        if self._confirm("Rebuild Linux templates", "Download fresh Linux templates and delete existing Linux/browsing VM session disks after successful provisioning? Stop all sessions first. Windows templates and bookmarks are preserved."):
            self._run("Rebuilding Linux templates", self.setup_service.rebuild_linux)

    def _create_windows(self):
        iso = filedialog.askopenfilename(parent=self.root, title="Select supported Windows x64 ISO", filetypes=[("ISO images", "*.iso"), ("All files", "*.*")])
        if iso and self._confirm("Create Windows VM", "Create an offline Windows installation VM? Existing templates will not be overwritten. Install and activate inside the guest; never paste a license key into chat."):
            self._run("Creating Windows installation VM", lambda: self.setup_service.create_windows(iso))

    def _seal_windows(self):
        if self._confirm("Seal Windows template", "Promote the Windows installation disk to a clean template? Shut the guest down cleanly first. Never seal a disk that has run samples."):
            self._run("Sealing Windows template", self.setup_service.seal_windows)

    def _start_browser(self):
        vpn = self.browse_vpn.get()
        transport = self.tor_transport.get()

        def start():
            url = self.manager.start_browser(vpn, transport)
            return url, self.manager.browser_credentials()

        def show(result):
            url, credentials = result
            self._credentials = credentials
            self.browser_url.set(url)
            self.browser_user.set(credentials[0])
            self.browser_password.set(credentials[1])
            self._write("Tor browser started. Local connection details are on the Browse tab.")

        self._run("Starting Tor browser", start, show)

    def _start_browsing_vm(self):
        vpn = self.browse_vpn.get()
        transport = self.tor_transport.get()
        if self._confirm("Start browsing VM", "Start a Tor-only browsing VM? A running VM may be stopped or replaced."):
            self._run("Starting browsing VM", lambda: self.manager.start_browsing_vm(vpn, transport))

    def _clear_credentials(self):
        self._credentials = ("", "")
        self.browser_url.set("Not running")
        self.browser_user.set("")
        self.browser_password.set("")

    def _stop_browser(self):
        if self._confirm("Stop browser", "Stop the browser session? Unsaved session work may be lost."):
            def done(result):
                self._write(result)
                self._clear_credentials()
            self._run("Stopping browser", self.manager.stop_browser, done)

    def _wipe_browser(self):
        if self._confirm("Wipe browser", "Permanently wipe browser data and downloads? This cannot be undone."):
            def done(result):
                self._write(result)
                self._clear_credentials()
                self.samples["values"] = ()
                self.sample.set("")
            self._run("Wiping browser data", self.manager.wipe_browser, done)

    def _start_vm(self):
        kind, vpn = self.kind.get(), self.analysis_vpn.get()
        if self._confirm("Start analysis VM", "Start a disposable analysis VM? A running VM may be stopped and its unsaved work lost."):
            self._run("Starting analysis VM", lambda: self.manager.start_vm(kind, vpn))

    def _stop_vm(self):
        if self._confirm("Force stop VM", "Force stop the current VM? Unsaved guest work may be lost. The VM disk is retained."):
            self._run("Stopping VM", self.manager.stop_vm)

    def _wipe_vm(self):
        if self._confirm("Wipe analysis", "Permanently wipe analysis data? This cannot be undone."):
            self._run("Wiping analysis data", self.manager.wipe_vm)

    def _refresh_downloads(self):
        def show(names):
            self.samples["values"] = names
            if self.sample.get() not in names:
                self.sample.set("")
            self._write(f"Found {len(names)} browser download(s).")
        self._run("Listing downloads", self.manager.downloads, show)

    def _send_download(self):
        name, kind, vpn = self.sample.get(), self.kind.get(), self.analysis_vpn.get()
        if not name or name not in self.samples["values"]:
            messagebox.showwarning("Select a download", "Refresh downloads and select a listed browser download.", parent=self.root)
            return
        if self._confirm("Transfer download", "Stop the current analysis session and transfer the selected download to a new disposable VM? The sample will not be executed on the host or automatically in the guest."):
            self._run("Transferring download", lambda: self.manager.send_download(name, kind, vpn))

    def _write(self, value):
        text = str(value)
        for secret in (*self._credentials, self.browse_vpn.get(), self.analysis_vpn.get()):
            if secret:
                text = text.replace(secret, "[redacted]")
        text = re.sub(r"(?im)^(\s*(?:private[_ -]?key|password|preshared[_ -]?key|token|secret)\s*[:=]\s*).*$", r"\1[redacted]", text)
        self.output.configure(state="normal")
        self.output.insert("end", text + "\n\n")
        self.output.see("end")
        self.output.configure(state="disabled")

    def _set_busy(self, busy):
        self._busy = busy
        for control in self._controls:
            if isinstance(control, ttk.Combobox):
                control.configure(state="disabled" if busy else "readonly")
            else:
                control.configure(state="disabled" if busy else "normal")

    def _run(self, description: str, operation: Callable, success=None):
        if self._busy or self._closing:
            return
        self._set_busy(True)
        self.activity.set(description + "…")

        def worker():
            try:
                result = operation()
            except Exception as exc:
                self._events.put(("error", error_summary(exc), success))
            else:
                self._events.put(("success", result, success))

        threading.Thread(target=worker, daemon=False).start()

    def _drain_events(self):
        try:
            while True:
                state, result, callback = self._events.get_nowait()
                if state == "closed":
                    self._clear_credentials()
                    self.root.destroy()
                    return
                if state == "close_error":
                    self._closing = False
                    self._set_busy(False)
                    self.activity.set("Could not stop all sessions")
                    self._write(f"Cleanup failed ({result}). Retry closing to stop sessions.")
                    messagebox.showerror("Cleanup failed", f"Could not stop all sessions ({result}). Retry closing.", parent=self.root)
                    continue
                self._set_busy(False)
                if state == "error":
                    self.activity.set("Operation failed")
                    self._write(f"Operation failed: {result}")
                    messagebox.showerror("PlatySeek error", str(result), parent=self.root)
                else:
                    self.activity.set("Ready")
                    if callback:
                        callback(result)
                    elif result is not None:
                        self._write(result)
                if self._closing:
                    self._start_close()
                    self._poll_id = self.root.after(100, self._drain_events)
                    return
        except queue.Empty:
            pass
        self._poll_id = self.root.after(100, self._drain_events)

    def _request_close(self):
        if self._closing:
            return
        if self._confirm("Close PlatySeek", "Stop all sessions and close? Unsaved guest or browser work may be lost."):
            was_busy = self._busy
            self._closing = True
            self._set_busy(True)
            self.activity.set("Waiting for current operation before stopping sessions…" if was_busy else "Stopping sessions…")
            if not was_busy:
                self._start_close()

    def _start_close(self):
        self._set_busy(True)
        self.activity.set("Stopping sessions…")

        def worker():
            try:
                self.manager.close()
            except Exception as exc:
                self._events.put(("close_error", error_summary(exc), None))
            else:
                self._events.put(("closed", None, None))

        threading.Thread(target=worker, daemon=False).start()


def main():
    from platyseek.backend import Manager
    from platyseek.setup_service import SetupService

    root = tk.Tk()
    try:
        manager = Manager()
    except PlatySeekError as error:
        root.withdraw()
        messagebox.showerror("PlatySeek", str(error), parent=root)
        root.destroy()
        return
    PlatySeekApp(root, manager, SetupService(manager))
    root.mainloop()
