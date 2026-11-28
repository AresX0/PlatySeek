import threading
import time
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from platyseek.gui import PlatySeekApp


class GuiTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.manager = Mock()
        self.setup = Mock()
        self.app = PlatySeekApp(self.root, self.manager, self.setup)
        self.destroyed = False

    def tearDown(self):
        if not self.destroyed:
            self.root.after_cancel(self.app._poll_id)
            self.root.destroy()

    def pump_until(self, predicate):
        deadline = time.monotonic() + 3
        while not predicate() and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.assertTrue(predicate())

    def test_worker_disables_buttons_and_closes_after_completion(self):
        started = threading.Event()
        release = threading.Event()
        order = []

        def operation():
            started.set()
            release.wait(2)
            order.append("operation")
            return "finished"

        self.manager.close.side_effect = lambda: order.append("close")
        self.app._run("Working", operation)
        self.assertTrue(started.wait(1))
        self.assertTrue(all(str(control["state"]) == "disabled" for control in self.app._controls))
        with patch("platyseek.gui.messagebox.askyesno", return_value=True):
            self.app._request_close()
        self.assertFalse(self.manager.close.called)
        with patch.object(self.root, "destroy", wraps=self.root.destroy) as destroy:
            release.set()
            self.pump_until(lambda: destroy.called)
            self.destroyed = True
        self.assertEqual(order, ["operation", "close"])

    def test_transfer_requires_confirmation_and_uses_selected_download(self):
        self.app.samples["values"] = ("sample.bin",)
        self.app.sample.set("sample.bin")
        self.app.kind.set("windows")
        with patch("platyseek.gui.messagebox.askyesno", return_value=False):
            self.app._send_download()
        self.manager.send_download.assert_not_called()
        with patch("platyseek.gui.messagebox.askyesno", return_value=True):
            self.app._send_download()
        self.pump_until(lambda: not self.app._busy)
        self.manager.send_download.assert_called_once_with("sample.bin", "windows", "")

    def test_tor_transport_choice_reaches_container_and_vm_workers(self):
        self.manager.start_browser.return_value = "http://127.0.0.1:5800/index.html"
        self.manager.browser_credentials.return_value = ("researcher", "test-only")
        for transport in ("ordinary", "snowflake"):
            with self.subTest(transport=transport):
                self.app.tor_transport.set(transport)
                self.app._start_browser()
                self.pump_until(lambda: not self.app._busy)
                self.manager.start_browser.assert_called_with("", transport)
                with patch("platyseek.gui.messagebox.askyesno", return_value=True):
                    self.app._start_browsing_vm()
                self.pump_until(lambda: not self.app._busy)
                self.manager.start_browsing_vm.assert_called_with("", transport)

    def test_bookmark_visit_uses_manager_and_delete_requires_confirmation(self):
        self.manager.bookmarks.return_value = [{"id": "id1", "title": "Research", "url": "http://example.onion"}]
        self.app._refresh_bookmarks()
        self.pump_until(lambda: not self.app._busy)
        self.app.bookmark_list.selection_set(0)
        self.app._visit_bookmark()
        self.pump_until(lambda: not self.app._busy)
        self.manager.visit_bookmark.assert_called_once_with("id1")
        with patch("platyseek.gui.messagebox.askyesno", return_value=False):
            self.app._remove_bookmark()
        self.manager.remove_bookmark.assert_not_called()
        with patch("platyseek.gui.messagebox.askyesno", return_value=True):
            self.app._remove_bookmark()
        self.pump_until(lambda: not self.app._busy)
        self.manager.remove_bookmark.assert_called_once_with("id1")

    def test_telegram_button_opens_inside_browser(self):
        button = next(control for control in self.app._controls
                      if isinstance(control, tk.ttk.Button) and control["text"] == "Open Telegram Web")
        button.invoke()
        self.pump_until(lambda: not self.app._busy)
        self.manager.open_telegram.assert_called_once_with()

    def test_force_stop_vm_button_confirms_and_stops_vm(self):
        buttons = [control for control in self.app._controls
                   if isinstance(control, tk.ttk.Button) and control["text"] == "Force stop VM"]
        self.assertEqual(len(buttons), 2)
        with patch("platyseek.gui.messagebox.askyesno", return_value=False):
            buttons[0].invoke()
        self.manager.stop_vm.assert_not_called()
        with patch("platyseek.gui.messagebox.askyesno", return_value=True):
            buttons[0].invoke()
        self.pump_until(lambda: not self.app._busy)
        self.manager.stop_vm.assert_called_once_with()

    def test_worker_failure_is_reported_without_secret_details(self):
        self.manager.status.side_effect = ValueError("password=my-secret")
        with patch("platyseek.gui.messagebox.showerror") as error:
            self.app._run("Status", self.manager.status)
            self.pump_until(lambda: not self.app._busy)
        error.assert_called_once()
        self.assertNotIn("my-secret", self.app.output.get("1.0", "end"))
        self.assertIn("ValueError", self.app.output.get("1.0", "end"))

    def test_close_failure_keeps_window_open_and_allows_retry(self):
        self.manager.close.side_effect = [RuntimeError("secret details"), None]
        with patch("platyseek.gui.messagebox.askyesno", return_value=True), \
                patch("platyseek.gui.messagebox.showerror") as error:
            self.app._request_close()
            self.pump_until(lambda: not self.app._closing)
            error.assert_called_once()
            self.assertFalse(self.app._busy)
            with patch.object(self.root, "destroy", wraps=self.root.destroy) as destroy:
                self.app._request_close()
                self.pump_until(lambda: destroy.called)
                self.destroyed = True
        self.assertEqual(self.manager.close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
