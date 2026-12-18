# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point."""

from __future__ import annotations

import argparse
import logging
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from mtls_demo_helper import __version__

if TYPE_CHECKING:
    from mtls_demo_helper.app import DemoPlatform

DEFAULT_CONFIG = Path("mtls-demo-helper.yaml")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mtls-demo-helper",
        description="Offline mutual-TLS demonstration platform.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-D", "--debug", action="store_true", help="enable debug logging")
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG,
        help=f"YAML configuration file (default: {DEFAULT_CONFIG})",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create the configuration file and the server CAs, then exit")
    run = commands.add_parser("run", help="start the platform (creates the configuration file if missing)")
    run.add_argument("-D", "--debug", action="store_true", default=argparse.SUPPRESS, help="enable debug logging")
    commands.add_parser("reset-password", help="generate and store a new admin password")
    return parser


def _announce(platform: DemoPlatform) -> None:
    if platform.generated_password:
        print(f"Admin account: {platform.settings.console.username}")
        print(f"Admin password (also stored in the YAML): {platform.generated_password}")
        print(f"Configuration written to {platform.config_path}")
    print("Server CA SHA-256 fingerprints:")
    for profile, fingerprint in platform.ca_fingerprints().items():
        print(f"  {profile}: {fingerprint}")


def main(argv: Sequence[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logger = logging.getLogger(__name__)
    logger.info("Loading platform modules and configuration...")
    from mtls_demo_helper.app import DemoPlatform
    from mtls_demo_helper.config.passwords import generate_password
    from mtls_demo_helper.config.settings import ConfigError, save_settings

    try:
        platform = DemoPlatform(args.config)
    except ConfigError as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc
    if args.command == "reset-password":
        password = generate_password()
        platform.settings.console.password = password
        save_settings(platform.config_path, platform.settings)
        print(f"New password for {platform.settings.console.username} (also stored in the YAML): {password}")
        return
    logger.info("Preparing client certificate authorities...")
    platform.store.ensure_default_client_cas()
    logger.info("Preparing server certificate authorities...")
    _announce(platform)
    if args.command == "init":
        return
    try:
        failures = platform.start_enabled_services()
        try:
            logger.info("Starting web interfaces...")
            platform.start_web()
        except OSError as exc:
            raise SystemExit(f"Cannot start the web interfaces: {exc}") from exc
        settings = platform.settings
        print(f"Console: https://{settings.console.bind}:{settings.console.port}/ (login {settings.console.username})")
        print(f"Server CA download (HTTP, educational): http://{settings.ca_download.bind}:{settings.ca_download.port}/ca/<profile>")
        for spec in platform.settings.services:
            if spec.name not in failures and spec.enabled:
                print(f"Service {spec.name}: {spec.type} on port {spec.port} ({spec.profile}, TLS {spec.tls_version})")
        for name, error in failures.items():
            print(f"Service {name} failed: {error}")
        print("Press Ctrl+C to stop.")
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        platform.shutdown()
