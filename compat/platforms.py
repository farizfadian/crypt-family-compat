"""What machine the matrix runs on, and how to start programs there."""

from __future__ import annotations

import os
import platform
import shutil
import sys

_ARCH = {"amd64": "x86_64", "x86_64": "x86_64", "x64": "x86_64", "aarch64": "arm64", "arm64": "arm64"}


def os_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def arch() -> str:
    machine = platform.machine().lower()
    return _ARCH.get(machine, machine)


def platform_key() -> str:
    """``linux-x86_64``, ``windows-x86_64``, ``darwin-arm64`` and so on."""
    return f"{os_name()}-{arch()}"


def exe_suffix() -> str:
    return ".exe" if os_name() == "windows" else ""


def child_locale(env: dict[str, str] | None = None) -> str:
    """The locale a child process (a JVM in particular) will see, e.g. ``C.UTF-8``."""
    env = os.environ if env is None else env
    for name in ("LC_ALL", "LC_CTYPE", "LANG"):
        value = env.get(name)
        if value:
            return value
    return ""


def is_authoritative(env: dict[str, str] | None = None) -> bool:
    """Linux with a UTF-8 locale is the environment whose results count.

    Elsewhere a CLI may receive its arguments, or write its output, in a
    legacy code page. That is worth knowing, but it is not the wire format.
    """
    loc = child_locale(env).lower().replace("-", "")
    return os_name() == "linux" and "utf8" in loc


def resolve_program(name: str) -> str:
    """Find ``name`` on PATH, including ``.exe``/``.cmd`` wrappers on Windows.

    Only used for build tools (npm, composer, git, ...). Participants are
    always started through a real executable, never through a ``.cmd``
    wrapper: cmd.exe would reinterpret quotes, ``%`` and ``^`` in the values.
    """
    if os.path.dirname(name):
        return name
    found = shutil.which(name)
    return found or name


def describe() -> dict[str, str]:
    return {
        "platform": platform_key(),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "locale": child_locale() or "(not set)",
        "authoritative": "yes" if is_authoritative() else "no",
    }
