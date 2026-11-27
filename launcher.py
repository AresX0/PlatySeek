"""Desktop executable entry point."""

import sys


def main():
    if sys.argv[1:] == ["--smoke-test"]:
        import tkinter as tk

        import platyseek.backend
        import platyseek.gui
        import platyseek.setup_service

        root = tk.Tk()
        root.withdraw()
        root.update_idletasks()
        root.destroy()
        return

    from platyseek.gui import main as gui_main

    gui_main()


if __name__ == "__main__":
    main()
