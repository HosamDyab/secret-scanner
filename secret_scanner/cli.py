"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .sources import SourceError, scan_history, scan_staged, scan_tree


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secret-scanner", description="Find credentials in source code and git history.",
        epilog="Exit codes: 0 nothing found, 1 secrets found, 2 error.")
    parser.add_argument("path", nargs="?", type=Path, default=Path("."))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="scan every commit on every branch")
    mode.add_argument("--staged", action="store_true", help="scan staged changes, for a pre-commit hook")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    scan = scan_history if args.history else scan_staged if args.staged else scan_tree
    try:
        # One leaked value often appears in many commits. The last one listed is the oldest.
        unique = {(f.rule, f.path, f.secret): f for f in scan(args.path)}
    except (SourceError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = list(unique.values())

    if args.json:
        print(json.dumps([{"rule": f.rule, "severity": f.severity, "path": f.path, "line": f.line,
                           "commit": f.commit, "secret": f.masked} for f in findings], indent=2))
    else:
        for f in findings:
            where = f"{f.path}:{f.line}" + (f" @ {f.commit}" if f.commit else "")
            print(f"{f.severity.upper():<7}{f.rule:<17}{where}  {f.masked}")
        print(f"{len(findings)} secret(s) found")
    return int(bool(findings))
