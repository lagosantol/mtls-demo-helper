# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The demo platform: configuration, PKI, service manager and web front ends."""

from __future__ import annotations

import logging
import threading
from pathlib import Path

from mtls_demo_helper.config.settings import ServiceSpec, load_or_create_settings, save_settings
from mtls_demo_helper.pki.authority import fingerprint_sha256
from mtls_demo_helper.pki.store import PKIStore
from mtls_demo_helper.profiles import PROFILES
from mtls_demo_helper.services.manager import ServiceManager

LOGGER = logging.getLogger(__name__)


class DemoPlatform:
    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)
        self.settings, self.generated_password = load_or_create_settings(self.config_path)
        self.store = PKIStore(self.settings.data_dir)
        self.manager = ServiceManager(self.store, self.settings.server_names)
        self.lock = threading.RLock()
        self._web: list[tuple[object, threading.Thread]] = []

    def ca_fingerprints(self) -> dict[str, str]:
        return {
            profile.id: fingerprint_sha256(self.store.server_ca(profile).certificate)
            for profile in PROFILES.values()
        }

    def start_enabled_services(self) -> dict[str, str]:
        """Start every enabled service; return the failures by service name."""
        failures: dict[str, str] = {}
        for spec in self.settings.services:
            if spec.enabled:
                try:
                    self.manager.start(spec)
                except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
                    LOGGER.error("Service %s failed to start: %s", spec.name, exc)
                    failures[spec.name] = str(exc)
        return failures

    def spec(self, name: str) -> ServiceSpec:
        for spec in self.settings.services:
            if spec.name == name:
                return spec
        raise KeyError(f"Unknown service {name!r}")

    def add_service(self, spec: ServiceSpec, *, start: bool = True) -> None:
        with self.lock:
            self.settings.services.append(spec)
            try:
                self.settings.validate()
            except ValueError:
                self.settings.services.remove(spec)
                raise
            save_settings(self.config_path, self.settings)
            if start and spec.enabled:
                self.manager.start(spec)

    def remove_service(self, name: str) -> None:
        with self.lock:
            spec = self.spec(name)
            try:
                self.manager.stop(name)
            except KeyError:
                pass
            self.manager.forget(name)
            self.settings.services.remove(spec)
            save_settings(self.config_path, self.settings)

    def start_service(self, name: str) -> None:
        with self.lock:
            spec = self.spec(name)
            self.manager.start(spec)
            if not spec.enabled:
                spec.enabled = True
                save_settings(self.config_path, self.settings)

    def stop_service(self, name: str) -> None:
        with self.lock:
            spec = self.spec(name)
            self.manager.stop(name)
            if spec.enabled:
                spec.enabled = False
                save_settings(self.config_path, self.settings)

    def start_web(self) -> None:
        """Start the CA download endpoint and the HTTPS console in background threads."""
        from mtls_demo_helper.web.ca_download import create_ca_download_server
        from mtls_demo_helper.web.console import create_console_server

        servers = [
            ("CA download", self.settings.ca_download.bind, self.settings.ca_download.port),
            ("console", self.settings.console.bind, self.settings.console.port),
        ]
        created = []
        try:
            created.append(create_ca_download_server(servers[0][1], servers[0][2], self.store))
            created.append(create_console_server(self))
        except OSError as exc:
            for server in created:
                server.server_close()
            failing = servers[len(created)]
            raise OSError(
                f"Cannot listen on {failing[1]}:{failing[2]} for the {failing[0]} ({exc}); "
                "is another program using this port? Change it in the YAML file."
            ) from exc
        for server in created:
            thread = threading.Thread(target=server.serve_forever, daemon=True, name="web")
            thread.start()
            self._web.append((server, thread))

    def shutdown(self) -> None:
        for server, thread in self._web:
            server.shutdown()  # type: ignore[attr-defined]
            server.server_close()  # type: ignore[attr-defined]
            thread.join(timeout=5)
        self._web.clear()
        self.manager.stop_all()
