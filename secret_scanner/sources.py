"""Where lines come from: the working tree, the staged changes or the git history."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path

from .rules import Finding, scan_line

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".dart_tool"}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pubspec.lock", "Cargo.lock"}
MAX_SIZE = 2_000_000
HUNK = re.compile(r"^@@ -\S+ \+(\d+)")


class SourceError(Exception):
    """The files or the repository could not be read."""


def scan_tree(root: Path) -> Iterator[Finding]:
    if not root.exists():
        raise SourceError(f"{root} does not exist")
    if root.is_file():
        yield from scan_file(root, root.name)
        return
    for folder, directories, names in os.walk(root):
        directories[:] = sorted(d for d in directories if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder, name)
            if name not in SKIP_NAMES and path.is_file() and not path.is_symlink():
                yield from scan_file(path, path.relative_to(root).as_posix())


def scan_file(path: Path, label: str) -> Iterator[Finding]:
    try:
        if path.stat().st_size > MAX_SIZE:
            return
        data = path.read_bytes()
    except OSError:
        return
    if b"\0" in data[:8192]:
        return
    for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        yield from scan_line(line, label, number)


def _git(repo: Path, *args: str) -> Iterator[str]:
    command = ["git", "-C", str(repo), *args]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          encoding="utf-8", errors="replace") as process:
        yield from (line.rstrip("\n") for line in process.stdout)
        message = process.stderr.read()
    if process.returncode:
        raise SourceError(message.strip() or "git failed")


def scan_diff(lines: Iterator[str]) -> Iterator[Finding]:
    """Scan added lines of a patch. Deleted secrets are found in the commit that added them."""
    commit, path, number, in_hunk = "", "", 0, False
    for line in lines:
        if line.startswith("commit:"):
            commit, in_hunk = line[7:19], False
        elif line.startswith("diff --git "):
            in_hunk = False
        elif not in_hunk and line.startswith("+++ "):
            path = line[4:].removeprefix("b/")
        elif match := HUNK.match(line):
            number, in_hunk = int(match[1]), True
        elif in_hunk and line.startswith("+"):
            if Path(path).name not in SKIP_NAMES:
                yield from scan_line(line[1:], path, number, commit)
            number += 1


DIFF_OPTIONS = ("--unified=0", "--no-color", "--no-ext-diff", "--no-renames")


def scan_history(repo: Path) -> Iterator[Finding]:
    yield from scan_diff(_git(repo, "log", "--all", "-p", "--format=commit:%H", *DIFF_OPTIONS))


def scan_staged(repo: Path) -> Iterator[Finding]:
    yield from scan_diff(_git(repo, "diff", "--cached", *DIFF_OPTIONS))
