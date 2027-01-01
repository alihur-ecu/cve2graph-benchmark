#!/usr/bin/env python3
"""Run the core public diagnostic, then optional dependence checks if files exist.

CIRCL and CVE2ATT-CK are not required. Frozen scripts and frozen artifacts
are not modified.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(script: str) -> None:
    subprocess.run([sys.executable, str(HERE / script)], check=True)


def main() -> int:
    run("run_core_diagnostic.py")
    run("analyze_core_patterns.py")
    run("run_optional_dependence.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
