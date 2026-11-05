"""Command entry point for the modular CVE knowledge graph ETL pipeline."""

from cvekg.config import Settings
from cvekg.pipeline import run_pipeline


def main() -> None:
    run_pipeline(Settings.from_env())


if __name__ == "__main__":
    main()
