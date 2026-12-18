# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import logging
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest
import yaml

from mtls_demo_helper import __version__
from mtls_demo_helper.cli import build_parser, main
from mtls_demo_helper.config.settings import ConfigError, load_settings, save_settings


def test_version():
    assert __version__ == "0.8.0.dev0"


def test_parser_accepts_config_path_and_command(tmp_path):
    args = build_parser().parse_args(["--config", str(tmp_path / "demo.yaml"), "run"])
    assert args.config == tmp_path / "demo.yaml"
    assert args.command == "run"


@pytest.mark.parametrize("arguments", [
    ["run", "-D"], ["-D", "run"], ["run", "--debug"], ["--debug", "run"],
])
def test_parser_accepts_debug_before_or_after_run(arguments):
    assert build_parser().parse_args(arguments).debug is True


def test_parser_defaults_to_info_logging():
    assert build_parser().parse_args(["run"]).debug is False


def test_cli_reports_progress_before_configuration_error(tmp_path):
    config = tmp_path / "invalid.yaml"
    config.write_text("console: [invalid]\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "mtls_demo_helper", "--config", str(config), "run", "-D"],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "Loading platform modules and configuration..." in result.stderr
    assert "Configuration error:" in result.stderr
    assert result.stderr.index("Loading platform modules") < result.stderr.index("Configuration error:")


def test_service_startup_reports_progress_and_reuses_identity(tmp_path, caplog):
    from mtls_demo_helper.app import DemoPlatform
    from mtls_demo_helper.config.settings import ServiceSpec

    platform = DemoPlatform(tmp_path / "demo.yaml")
    platform.settings.services = [
        ServiceSpec(name="first", type="tcp-echo", port=9001, profile="ecdsa-secp256r1"),
        ServiceSpec(name="second", type="tcp-echo", port=9002, profile="ecdsa-secp256r1"),
        ServiceSpec(name="disabled", type="tcp-echo", port=9003, profile="ecdsa-secp256r1", enabled=False),
    ]
    identity = object()
    preparations = []
    starts = []
    starts_lock = threading.Lock()
    start_barrier = threading.Barrier(2)

    def prepare(profile, names):
        preparations.append(profile)
        return identity

    def start(spec, *, identity):
        with starts_lock:
            starts.append((spec.name, identity))
        start_barrier.wait(timeout=5)
        if spec.name == "second":
            raise RuntimeError("test failure")

    platform.store.ensure_server_identity = prepare
    platform.manager = SimpleNamespace(start=start)
    with caplog.at_level(logging.DEBUG):
        failures = platform.start_enabled_services()

    assert preparations == ["ecdsa-secp256r1"]
    assert dict(starts) == {"first": identity, "second": identity}
    assert "disabled" not in dict(starts)
    assert failures == {"second": "test failure"}
    assert "Service first is ready" in caplog.text
    assert "Service second is ready" not in caplog.text
    assert "Service second failed to start: test failure" in caplog.text
    assert "Service first startup took" in caplog.text
    assert "Starting service 1/2: first (ecdsa-secp256r1)" in caplog.text
    assert "Starting service 2/2: second (ecdsa-secp256r1)" in caplog.text
    levels = {record.getMessage(): record.levelno for record in caplog.records}
    assert levels["Preparing server identity: ecdsa-secp256r1"] == logging.DEBUG
    assert levels["Service first is ready"] == logging.DEBUG
    assert levels["Starting service 1/2: first (ecdsa-secp256r1)"] == logging.INFO


def test_different_profile_identities_are_prepared_concurrently(tmp_path):
    from mtls_demo_helper.app import DemoPlatform
    from mtls_demo_helper.config.settings import ServiceSpec

    platform = DemoPlatform(tmp_path / "demo.yaml")
    platform.settings.services = [
        ServiceSpec(name="rsa", type="tcp-echo", port=9001, profile="rsa-2048"),
        ServiceSpec(name="ecdsa", type="tcp-echo", port=9002, profile="ecdsa-secp256r1"),
    ]
    prepare_barrier = threading.Barrier(2)
    preparations = []
    starts = []
    lock = threading.Lock()

    def prepare(profile, names):
        prepare_barrier.wait(timeout=5)
        identity = SimpleNamespace(profile=profile)
        with lock:
            preparations.append((profile, identity))
        return identity

    def start(spec, *, identity):
        with lock:
            starts.append((spec.name, identity))

    platform.store.ensure_server_identity = prepare
    platform.manager = SimpleNamespace(start=start)

    assert platform.start_enabled_services() == {}
    assert {profile for profile, _ in preparations} == {"rsa-2048", "ecdsa-secp256r1"}
    prepared = dict(preparations)
    assert dict(starts) == {"rsa": prepared["rsa-2048"], "ecdsa": prepared["ecdsa-secp256r1"]}


def test_interrupt_during_service_startup_shuts_down_started_services(monkeypatch, tmp_path):
    from mtls_demo_helper import app

    stopped = []

    class FakePlatform:
        generated_password = None
        store = SimpleNamespace(ensure_default_client_cas=lambda: None)

        def __init__(self, path):
            pass

        def ca_fingerprints(self):
            return {}

        def start_enabled_services(self):
            raise KeyboardInterrupt

        def shutdown(self):
            stopped.append(True)

    monkeypatch.setattr(app, "DemoPlatform", FakePlatform)
    main(["--config", str(tmp_path / "demo.yaml"), "run"])
    assert stopped == [True]


def test_init_creates_configuration_and_prints_password_once(tmp_path, capsys):
    config = tmp_path / "demo.yaml"
    main(["--config", str(config), "init"])
    out = capsys.readouterr().out
    assert "Admin password" in out and "ml-dsa-87" in out
    assert config.exists()
    main(["--config", str(config), "init"])
    assert "Admin password" not in capsys.readouterr().out


def test_reset_password_prints_and_persists_the_new_plaintext_password(tmp_path, capsys):
    config = tmp_path / "demo.yaml"
    main(["--config", str(config), "init"])
    before = config.read_text(encoding="utf-8")
    capsys.readouterr()
    main(["--config", str(config), "reset-password"])
    output = capsys.readouterr().out
    assert "New password" in output
    assert config.read_text(encoding="utf-8") != before
    console = yaml.safe_load(config.read_text(encoding="utf-8"))["console"]
    assert console["password"] in output
    assert "password_hash" not in console


def test_console_password_generation_and_legacy_migration(tmp_path, capsys):
    config = tmp_path / "demo.yaml"
    main(["--config", str(config), "init"])
    output = capsys.readouterr().out
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    assert data["console"]["password"] in output
    assert "password_hash" not in data["console"]
    data["console"]["password_hash"] = "old-irrecoverable-hash"
    del data["console"]["password"]
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    before = config.read_bytes()
    with pytest.raises(ConfigError, match="cannot be recovered"):
        load_settings(config)
    assert config.read_bytes() == before
    data["console"]["password"] = "new-demo-password"
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    settings = load_settings(config)
    assert settings.console.password == "new-demo-password"
    assert "new-demo-password" not in repr(settings)
    assert "new-demo-password" not in repr(settings.console)
    save_settings(config, settings)
    assert "password_hash" not in yaml.safe_load(config.read_text(encoding="utf-8"))["console"]


@pytest.mark.parametrize("password", [123, False, None, ["password"]])
def test_console_password_must_be_a_string(password):
    from mtls_demo_helper.config.settings import Settings

    with pytest.raises(ConfigError, match="password must be a string"):
        Settings.from_dict({"console": {"password": password}})


def test_init_creates_a_trusted_client_ca_per_profile_and_default_services(tmp_path):
    from mtls_demo_helper.app import DemoPlatform
    from mtls_demo_helper.profiles import PROFILES

    main(["--config", str(tmp_path / "demo.yaml"), "init"])
    platform = DemoPlatform(tmp_path / "demo.yaml")
    expected = sorted(f"TestClientCA-{p}" for p in PROFILES)
    assert platform.store.list_client_cas() == expected
    assert sorted(p.stem for p in platform.store.trusted_certificates()) == expected
    for name in expected:
        assert platform.store.client_ca(name).common_name == name
    offsets = [
        ("rsa-2048", 2), ("rsa-3072", 3), ("rsa-4096", 4),
        ("ecdsa-secp256r1", 12), ("ecdsa-secp384r1", 13), ("ecdsa-secp521r1", 15),
        ("ecdsa-secp256k1", 22), ("eddsa-ed25519", 31),
        ("ml-dsa-44", 44), ("ml-dsa-65", 65), ("ml-dsa-87", 87),
    ]
    expected_services = [
        (f"{prefix}-{profile}", kind, base + offset, profile, {"mode": mode} if mode else {})
        for prefix, kind, base, mode in [
            ("echo", "tcp-echo", 9000, ""),
            ("http", "http", 9100, ""),
            ("mqtt-generic", "mqtt", 9200, "generic"),
            ("mqtt-aws", "mqtt", 9300, "aws"),
            ("mqtt-azure", "mqtt", 9400, "azure"),
        ]
        for profile, offset in offsets
    ]
    assert [
        (s.name, s.type, s.port, s.profile, s.options) for s in platform.settings.services
    ] == expected_services
    assert len({s.port for s in platform.settings.services}) == 55
    assert all(s.enabled for s in platform.settings.services)
    assert next(s for s in platform.settings.services if s.profile == "ecdsa-secp256k1").tls_version == "1.2"
    assert {
        (s.profile, s.port) for s in platform.settings.services if s.profile.startswith("ml-dsa-")
    } == {
        (profile, base + offset)
        for profile, offset in [("ml-dsa-44", 44), ("ml-dsa-65", 65), ("ml-dsa-87", 87)]
        for base in (9000, 9100, 9200, 9300, 9400)
    }


def test_existing_service_configuration_is_not_expanded_or_rewritten(tmp_path):
    from mtls_demo_helper.config.settings import load_or_create_settings

    path = tmp_path / "existing.yaml"
    original = """console:
  password: existing-password
services:
  - name: old-echo
    type: tcp-echo
    port: 9002
    profile: ecdsa-secp256r1
"""
    path.write_text(original, encoding="utf-8")
    settings, generated_password = load_or_create_settings(path)
    assert generated_password is None
    assert [(s.name, s.port) for s in settings.services] == [("old-echo", 9002)]
    assert path.read_text(encoding="utf-8") == original
