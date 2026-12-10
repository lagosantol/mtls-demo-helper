# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point (platform start-up is implemented in phase 1)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from mtls_demo_helper import __version__

DEFAULT_CONFIG = Path("mtls-demo-helper.yaml")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mtls-demo-helper",
        description="Offline mutual-TLS demonstration platform.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG,
        help=f"YAML configuration file (default: {DEFAULT_CONFIG})",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    build_parser().parse_args(argv)
    raise SystemExit("The platform is not implemented yet; see RELEASE_NOTES.md")
