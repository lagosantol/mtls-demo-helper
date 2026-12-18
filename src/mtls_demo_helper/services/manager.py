# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Run each service instance in its own worker process and track its state."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict
from typing import Any

from mtls_demo_helper.config.settings import ServiceSpec
from mtls_demo_helper.pki.store import PKIStore, ServerIdentity
from mtls_demo_helper.profiles import get_profile
from mtls_demo_helper.services.mqtt_broker import MAX_ADMIN_PAYLOAD, _IDENTITY
from mtls_demo_helper.services.processjob import ProcessTreeJob
from mtls_demo_helper.services.server import ServerConfig
from mtls_demo_helper.tls import openssl_config_for

LOGGER = logging.getLogger(__name__)
HISTORY = 1000
START_TIMEOUT = 30.0
STOP_TIMEOUT = 10.0
MQTT_PUBLISH_TIMEOUT = 5.0
MQTT_MESSAGE_HISTORY = 100

CONNECTION_EVENTS = {"attempt", "connect", "denied", "disconnect"}


class ServiceRuntime:
    """Observable state of one running (or finished) service instance."""

    def __init__(self, spec: ServiceSpec) -> None:
        self.spec = spec
        self.status = "starting"
        self.error: str | None = None
        self.started_at = time.time()
        self.logs: deque[dict[str, Any]] = deque(maxlen=HISTORY)
        self.events: deque[dict[str, Any]] = deque(maxlen=HISTORY)
        self.mqtt_messages: deque[dict[str, Any]] = deque(maxlen=MQTT_MESSAGE_HISTORY)
        self.mqtt_pending: dict[str, dict[str, Any] | None] = {}
        self.clients: dict[int, dict[str, Any]] = {}
        self.process: subprocess.Popen[str] | None = None
        self.job: ProcessTreeJob | None = None
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.changed = threading.Condition(self.lock)

    def apply(self, record: dict[str, Any]) -> None:
        event = record.get("event")
        with self.changed:
            if event == "listening":
                self.status = "running"
            elif event == "log":
                self.logs.append(
                    {"time": record.get("time"), "level": record.get("level", "info"), "message": record.get("message", "")}
                )
            elif event == "error":
                self.error = str(record.get("message", "error"))
                self.status = "failed"
                self.logs.append({"time": record.get("time"), "level": "error", "message": self.error})
            elif event == "stopped":
                self.status = "stopped"
            elif event == "mqtt_message":
                self.mqtt_messages.append(record)
            elif event == "mqtt_publish_result":
                request_id = record.get("request_id")
                if request_id in self.mqtt_pending:
                    self.mqtt_pending[request_id] = record
            if event in CONNECTION_EVENTS:
                self.events.append(record)
                if event == "connect":
                    self.clients[record["id"]] = {
                        key: record.get(key) for key in ("id", "peer", "common_name", "tls_version", "cipher", "time")
                    }
                elif event == "disconnect":
                    self.clients.pop(record["id"], None)
            self.changed.notify_all()

    def finish(self, returncode: int | None) -> None:
        with self.changed:
            if self.status != "stopped":
                if returncode not in (0, None) or self.status == "failed" or self.status == "starting":
                    self.status = "failed"
                    self.error = self.error or f"Worker exited with code {returncode}"
                else:
                    self.status = "stopped"
            self.clients.clear()
            self.changed.notify_all()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "name": self.spec.name,
                "type": self.spec.type,
                "port": self.spec.port,
                "profile": self.spec.profile,
                "tls_version": self.spec.tls_version,
                "status": self.status,
                "error": self.error,
                "clients": list(self.clients.values()),
                "mqtt_messages": list(self.mqtt_messages),
            }


class ServiceManager:
    """Start, stop and observe service workers."""

    def __init__(self, store: PKIStore, server_names: list[str]) -> None:
        self.store = store
        self.server_names = server_names
        self._runtimes: dict[str, ServiceRuntime] = {}
        self._lock = threading.Lock()

    def runtime(self, name: str) -> ServiceRuntime:
        with self._lock:
            try:
                return self._runtimes[name]
            except KeyError:
                raise KeyError(f"Unknown service {name!r}") from None

    def runtimes(self) -> list[ServiceRuntime]:
        with self._lock:
            return list(self._runtimes.values())

    def forget(self, name: str) -> None:
        """Drop the history of a service that is no longer running."""
        with self._lock:
            runtime = self._runtimes.get(name)
            if runtime is not None and runtime.status not in ("starting", "running"):
                del self._runtimes[name]

    def start(
        self, spec: ServiceSpec, *, timeout: float = START_TIMEOUT, identity: ServerIdentity | None = None
    ) -> ServiceRuntime:
        """Start an instance and wait until it listens or fails."""
        with self._lock:
            existing = self._runtimes.get(spec.name)
            if existing is not None and existing.status in ("starting", "running"):
                raise RuntimeError(f"Service {spec.name!r} is already running")
        profile = get_profile(spec.profile)
        if identity is None:
            identity = self.store.ensure_server_identity(profile, self.server_names)
        elif identity.profile != profile:
            raise ValueError(f"Server identity does not match profile {profile.id}")
        config = ServerConfig(
            name=spec.name, type=spec.type, bind=spec.bind, port=spec.port, profile=profile.id,
            tls_version=spec.tls_version, certificate=str(identity.certificate), key=str(identity.key),
            trusted_dir=str(self.store.trusted_dir), options=spec.options,
        )
        self.store.trusted_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["OPENSSL_CONF"] = str(openssl_config_for(profile))
        env["PYTHONIOENCODING"] = "utf-8"
        runtime = ServiceRuntime(spec)
        job = ProcessTreeJob()
        runtime.job = job
        try:
            process = subprocess.Popen(
                [sys.executable, "-u", "-m", "mtls_demo_helper.services.worker", "--config", json.dumps(asdict(config))],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", **job.popen_kwargs(),
            )
            runtime.process = process
            job.assign(process)
        except Exception:
            job.close()
            raise
        with self._lock:
            self._runtimes[spec.name] = runtime
        threading.Thread(target=self._pump, args=(runtime,), daemon=True, name=f"service-{spec.name}").start()
        deadline = time.monotonic() + timeout
        with runtime.changed:
            while runtime.status == "starting":
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                runtime.changed.wait(remaining)
        if runtime.status == "starting":
            self.stop(spec.name)
            raise TimeoutError(f"Service {spec.name!r} did not start within {timeout:g} seconds")
        if runtime.status == "failed":
            raise RuntimeError(runtime.error or f"Service {spec.name!r} failed to start")
        return runtime

    @staticmethod
    def _pump(runtime: ServiceRuntime) -> None:
        process = runtime.process
        assert process is not None and process.stdout is not None
        try:
            for line in process.stdout:
                try:
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        raise ValueError
                except ValueError:
                    record = {"event": "log", "level": "error", "message": line.rstrip()}
                runtime.apply(record)
        finally:
            returncode = process.wait()
            runtime.finish(returncode)
            if runtime.job is not None:
                try:
                    runtime.job.terminate()
                finally:
                    runtime.job.close()

    def _send(self, runtime: ServiceRuntime, command: dict[str, Any]) -> bool:
        process = runtime.process
        if process is None or process.poll() is not None or process.stdin is None:
            return False
        with runtime.write_lock:
            try:
                process.stdin.write(json.dumps(command) + "\n")
                process.stdin.flush()
            except (OSError, ValueError):
                return False
        return True

    def publish_mqtt(self, name: str, identity: str, payload: str) -> str:
        """Publish a C2D message and wait for the worker's broker acknowledgement."""
        runtime = self.runtime(name)
        if runtime.spec.type != "mqtt":
            raise ValueError(f"Service {name!r} is not an MQTT broker")
        if not isinstance(identity, str) or not _IDENTITY.fullmatch(identity):
            raise ValueError("Invalid MQTT identity")
        if not isinstance(payload, str):
            raise ValueError("MQTT payload must be text")
        try:
            size = len(payload.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ValueError("MQTT payload must be valid UTF-8") from exc
        if size > MAX_ADMIN_PAYLOAD:
            raise ValueError(f"MQTT payload exceeds {MAX_ADMIN_PAYLOAD} bytes")
        request_id = uuid.uuid4().hex
        with runtime.changed:
            if runtime.status != "running":
                raise RuntimeError(f"Service {name!r} is not running")
            runtime.mqtt_pending[request_id] = None
        try:
            if not self._send(runtime, {
                "cmd": "publish_mqtt", "request_id": request_id,
                "identity": identity, "payload": payload,
            }):
                raise RuntimeError(f"Service {name!r} is not running")
            with runtime.changed:
                deadline = time.monotonic() + MQTT_PUBLISH_TIMEOUT
                while runtime.mqtt_pending[request_id] is None:
                    if runtime.status != "running":
                        raise RuntimeError(runtime.error or f"Service {name!r} stopped")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("MQTT publish acknowledgement timed out")
                    runtime.changed.wait(remaining)
                result = runtime.mqtt_pending[request_id]
                assert result is not None
                if result.get("ok") is True and isinstance(result.get("topic"), str):
                    return result["topic"]
                raise RuntimeError(str(result.get("error") or "MQTT publish failed"))
        finally:
            with runtime.changed:
                del runtime.mqtt_pending[request_id]

    def disconnect(self, name: str, client_id: int) -> None:
        runtime = self.runtime(name)
        if not self._send(runtime, {"cmd": "disconnect", "id": client_id}):
            raise RuntimeError(f"Service {name!r} is not running")

    def stop(self, name: str, *, timeout: float = STOP_TIMEOUT) -> None:
        runtime = self.runtime(name)
        process = runtime.process
        if process is None:
            return
        self._send(runtime, {"cmd": "stop"})
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            LOGGER.warning("Service %s did not stop in time; killing it", name)
            if runtime.job is not None:
                try:
                    runtime.job.terminate()
                except OSError:
                    process.kill()
            else:
                process.kill()
            process.wait()
        with runtime.changed:
            while runtime.status in ("starting", "running"):
                if not runtime.changed.wait(timeout):
                    break

    def stop_all(self) -> None:
        for runtime in self.runtimes():
            if runtime.status in ("starting", "running"):
                self.stop(runtime.spec.name)
