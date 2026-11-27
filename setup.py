"""cx_Freeze configuration for the Windows desktop installer."""

import sys
import os
import stat
from pathlib import Path


if not {"bdist_msi", "build_exe"}.intersection(sys.argv):
    # Installing .[build] must work before cx_Freeze itself is installed.
    from setuptools import setup

    setup()
else:
    from cx_Freeze import Executable, setup

    ROOT = Path(__file__).resolve().parent
    if os.name == "nt":
        for output in (ROOT / "build").glob("exe.*"):
            if output.resolve().parent != (ROOT / "build").resolve():
                raise RuntimeError("Refusing to alter a build directory outside this project.")
            for directory in [output, *output.rglob("*")]:
                if directory.is_dir() and not directory.is_symlink():
                    directory.chmod(directory.stat().st_mode | stat.S_IWRITE)
    readable_paths = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        try:
            if entry and Path(entry).is_dir():
                readable_paths.append(entry)
        except PermissionError:
            print("Skipping an inaccessible DLL-search directory for this build.")
    os.environ["PATH"] = os.pathsep.join(readable_paths)
    resource_files = [
        (str(path), str(Path("lib") / "platyseek" / path.relative_to(ROOT / "platyseek")))
        for path in (ROOT / "platyseek" / "resources").rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    ]
    setup(
        name="PlatySeek",
        version="0.1.0",
        description="Tor browsing and isolated research desktop",
        options={
            "build_exe": {
                "packages": ["platyseek", "pycdlib", "tkinter"],
                "replace_paths": [("*", "")],
                "zip_exclude_packages": ["platyseek"],
                "include_files": [
                    *resource_files,
                    (str(ROOT / "README.md"), "README.md"),
                ],
            },
            "bdist_msi": {
                "all_users": False,
                "install_icon": str(ROOT / "platyseek" / "resources" / "branding" / "logo.ico"),
                "initial_target_dir": r"[LocalAppDataFolder]Programs\PlatySeek",
                "upgrade_code": "{E7ABF2B1-5BF3-4A90-989B-1A2BA6B17A69}",
                "add_to_path": False,
            },
        },
        executables=[
            Executable(
                "launcher.py",
                base="gui",
                icon=str(ROOT / "platyseek" / "resources" / "branding" / "logo.ico"),
                target_name="PlatySeek.exe",
                shortcut_name="PlatySeek",
                shortcut_dir="ProgramMenuFolder",
            ),
            Executable(
                "relay.py",
                base="console",
                target_name="platyseek-relay.exe",
            ),
        ],
    )
