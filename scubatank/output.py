"""Local output boundaries shared by the CLI and report writers."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess

from .evidence import local_path

ROOT = Path(__file__).resolve().parents[1]


def prepare_output(path: str | Path, *, allow_tracked_output: bool = False) -> Path:
    """Reject links before resolution and require Git-ignored output by default.

    git check-ignore is a local repository query; no remote or hook is invoked.
    The override affects Git tracking protection only, never local-path/link checks.
    """
    raw = local_path(path)
    if ".." in raw.parts:
        raise ValueError("Output paths cannot contain parent traversal")
    raw = raw.absolute()
    # Inspect ancestors from the root down so a link is rejected before querying
    # any child through it. Windows junctions can redirect output just like links.
    for part in reversed((raw, *raw.parents)):
        if part.is_symlink() or (hasattr(part, "is_junction") and part.is_junction()):
            raise ValueError("Output cannot follow a symbolic link or junction")
    resolved = local_path(raw.resolve())
    if not allow_tracked_output:
        if not resolved.is_relative_to(ROOT):
            raise ValueError("Output must be ignored by Git in this repository; use --allow-tracked-output explicitly to override")
        checked = subprocess.run(
            ["git", "-C", str(ROOT), "check-ignore", "--quiet", "--", str(resolved)],
            capture_output=True, text=True, check=False, timeout=10,
        )
        if checked.returncode != 0:
            raise ValueError("Output must be ignored by Git; use --allow-tracked-output explicitly to override")
    return resolved


def write_text(path: str | Path, text: str, *, allow_tracked_output: bool = False) -> Path:
    """Write UTF-8 locally, with mode 0600 on POSIX (including existing files)."""
    target = prepare_output(path, allow_tracked_output=allow_tracked_output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target = prepare_output(target, allow_tracked_output=allow_tracked_output)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags, 0o600)
    try:
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
            descriptor = None
            stream.write(text)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return target
