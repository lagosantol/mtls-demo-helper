# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The demo platform: configuration, PKI, service manager and web front ends."""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from mtls_demo_helper.config.settings import ServiceSpec, load_or_create_settings, save_settings
from mtls_demo_helper.pki.authority import fingerprint_sha256
from mtls_demo_helper.pki.store import PKIStore, ServerIdentity
from mtls_demo_helper.profiles import PROFILES
from mtls_demo_helper.services.manager import ServiceManager
from mtls_demo_helper.web.api_keys import APIKeys

LOGGER = logging.getLogger(__name__)
STARTUP_WORKERS = 16


class DemoPlatform:
    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)
        self.settings, self.generated_password = load_or_create_settings(self.config_path)
        self.store = PKIStore(self.settings.data_dir)
        self.lock = threading.RLock()
        self.api_keys = APIKeys(self)
        self.manager = ServiceManager(self.store, self.settings.server_names)
        self._web: list[tuple[object, threading.Thread]] = []

    def ca_fingerprints(self) -> dict[str, str]:
        fingerprints = {}
        for profile in PROFILES.values():
            LOGGER.info("Preparing server CA: %s", profile.id)
            fingerprints[profile.id] = fingerprint_sha256(self.store.server_ca(profile).certificate)
        return fingerprints

    def start_enabled_services(self) -> dict[str, str]:
        """Start every enabled service; return the failures by service name."""
        failures: dict[str, str] = {}
        identities: dict[str, ServerIdentity] = {}
        enabled = [spec for spec in self.settings.services if spec.enabled]
        if not enabled:
            return failures
        profile_locks = {spec.profile: threading.Lock() for spec in enabled}

        def start_one(index: int, spec: ServiceSpec) -> None:
            LOGGER.info("Starting service %d/%d: %s (%s)", index, len(enabled), spec.name, spec.profile)
            started = time.monotonic()
            try:
                with profile_locks[spec.profile]:
                    if spec.profile not in identities:
                        LOGGER.debug("Preparing server identity: %s", spec.profile)
                        identities[spec.profile] = self.store.ensure_server_identity(
                            spec.profile, self.settings.server_names
                        )
                    identity = identities[spec.profile]
                self.manager.start(spec, identity=identity)
                LOGGER.debug("Service %s is ready", spec.name)
            finally:
                LOGGER.debug("Service %s startup took %.2f seconds", spec.name, time.monotonic() - started)

        executor = ThreadPoolExecutor(max_workers=min(STARTUP_WORKERS, len(enabled)), thread_name_prefix="startup")
        try:
            futures = {executor.submit(start_one, index, spec): spec for index, spec in enumerate(enabled, 1)}
            for future in as_completed(futures):
                spec = futures[future]
                try:
                    future.result()
                except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
                    LOGGER.error("Service %s failed to start: %s", spec.name, exc)
                    failures[spec.name] = str(exc)
        except BaseException:
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True)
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
                save_settings(self.config_path, self.settings)
            except Exception:
                self.settings.services.remove(spec)
                raise
            if start and spec.enabled:
                self.manager.start(spec)

    def remove_service(self, name: str) -> None:
        with self.lock:
            spec = self.spec(name)
            index = self.settings.services.index(spec)
            self.settings.services.pop(index)
            try:
                save_settings(self.config_path, self.settings)
            except Exception:
                self.settings.services.insert(index, spec)
                raise
            try:
                self.manager.stop(name)
            except KeyError:
                pass
            self.manager.forget(name)

    def start_service(self, name: str) -> None:
        with self.lock:
            spec = self.spec(name)
            self.manager.start(spec)
            if not spec.enabled:
                spec.enabled = True
                try:
                    save_settings(self.config_path, self.settings)
                except Exception:
                    spec.enabled = False
                    try:
                        self.manager.stop(name)
                    except Exception:
                        LOGGER.exception("Could not roll back service start")
                    raise

    def stop_service(self, name: str) -> None:
        with self.lock:
            spec = self.spec(name)
            self.manager.stop(name)
            if spec.enabled:
                spec.enabled = False
                try:
                    save_settings(self.config_path, self.settings)
                except Exception:
                    spec.enabled = True
                    try:
                        self.manager.start(spec)
                    except Exception:
                        LOGGER.exception("Could not roll back service stop")
                    raise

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
