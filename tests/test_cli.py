# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
from mtls_demo_helper import __version__
from mtls_demo_helper.cli import build_parser, main


def test_version_is_a_development_release():
    assert __version__ == "0.1.0.dev0"


def test_parser_accepts_config_path_and_command(tmp_path):
    args = build_parser().parse_args(["--config", str(tmp_path / "demo.yaml"), "run"])
    assert args.config == tmp_path / "demo.yaml"
    assert args.command == "run"


def test_init_creates_configuration_and_prints_password_once(tmp_path, capsys):
    config = tmp_path / "demo.yaml"
    main(["--config", str(config), "init"])
    out = capsys.readouterr().out
    assert "Admin password" in out and "ml-dsa-87" in out
    assert config.exists()
    main(["--config", str(config), "init"])
    assert "Admin password" not in capsys.readouterr().out


def test_reset_password_prints_a_new_password_and_changes_the_hash(tmp_path, capsys):
    config = tmp_path / "demo.yaml"
    main(["--config", str(config), "init"])
    before = config.read_text(encoding="utf-8")
    capsys.readouterr()
    main(["--config", str(config), "reset-password"])
    assert "New password" in capsys.readouterr().out
    assert config.read_text(encoding="utf-8") != before
