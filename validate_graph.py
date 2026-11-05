"""Command entry point for Neo4j graph validation checks."""

from cvekg.config import Settings
from cvekg.validate import run_validation


if __name__ == "__main__":
    raise SystemExit(run_validation(Settings.from_env()))
