# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""API credentials stored in the platform configuration."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from mtls_demo_helper.config.settings import _config_lock, save_settings, validate_api_key_metadata

LOGGER = logging.getLogger(__name__)

if TYPE_CHECKING:
    from mtls_demo_helper.app import DemoPlatform


class APIKeys:
    def __init__(self, platform: DemoPlatform) -> None:
        self.platform = platform

    def create(self) -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        identifier = secrets.token_hex(16)
        entry = {
            "id": identifier,
            "secret": token,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        with self.platform.lock:
            keys = self.platform.settings.api_keys
            keys.append(entry)
            try:
                save_settings(self.platform.config_path, self.platform.settings)
            except Exception:
                keys.remove(entry)
                raise
        return identifier, token

    def list(self) -> list[tuple[str, str]]:
        with self.platform.lock:
            return [(entry["id"], entry["created"]) for entry in self.platform.settings.api_keys]

    def details(self) -> list[tuple[str, str, str, str, str]]:
        with self.platform.lock:
            return [
                (entry["id"], entry["created"], entry.get("name", ""), entry.get("description", ""),
                 entry["secret"])
                for entry in self.platform.settings.api_keys
            ]

    def edit(self, identifier: str, name: str | None, description: str) -> bool:
        validate_api_key_metadata(name if name is not None else "", description)
        with self.platform.lock:
            for entry in self.platform.settings.api_keys:
                if entry["id"] == identifier:
                    old_entry = entry.copy()
                    if name is not None:
                        entry["name"] = name
                    entry["description"] = description
                    try:
                        save_settings(self.platform.config_path, self.platform.settings)
                    except Exception:
                        entry.clear()
                        entry.update(old_entry)
                        raise
                    return True
            return False

    def revoke(self, identifier: str) -> bool:
        with self.platform.lock:
            keys = self.platform.settings.api_keys
            for index, entry in enumerate(keys):
                if entry["id"] == identifier:
                    keys.pop(index)
                    try:
                        save_settings(self.platform.config_path, self.platform.settings)
                    except Exception:
                        keys.insert(index, entry)
                        raise
                    return True
            return False

    def valid(self, token: str) -> bool:
        with self.platform.lock, _config_lock(self.platform.config_path):
            return self._valid(token)

    def _valid(self, token: str) -> bool:
        try:
            current = hashlib.sha256(self.platform.config_path.read_bytes()).digest()
        except OSError:
            LOGGER.error("Cannot read the configuration to verify API credentials", exc_info=True)
            return False
        if current != self.platform.settings._file_digest:
            LOGGER.warning("Configuration changed externally; restart the platform before using API credentials")
            return False
        if not isinstance(token, str):
            return False
        candidate = token.encode("utf-8", "surrogatepass")
        return any(
            isinstance(secret := entry.get("secret"), str)
            and hmac.compare_digest(secret.encode("utf-8", "surrogatepass"), candidate)
            for entry in self.platform.settings.api_keys
        )

    @contextmanager
    def authorized(self, token: str):
        with self.platform.lock, _config_lock(self.platform.config_path):
            yield self._valid(token)
