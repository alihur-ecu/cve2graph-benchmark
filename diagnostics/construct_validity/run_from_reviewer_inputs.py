#!/usr/bin/env python3
"""Prepare hashed reviewer inputs, then run the frozen diagnostic scripts.

This wrapper does not change frozen diagnostic hashes, locked scores, or
scientific claims. CTID remains a curated comparator, not operational ground
truth. Re-running writes new artifacts with a new generated_at timestamp.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(script: str) -> None:
    subprocess.run([sys.executable, str(HERE / script)], check=True)


def main() -> int:
    run("prepare_reviewer_inputs.py")
    run("run_diagnostic.py")
    run("analyze_patterns.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
