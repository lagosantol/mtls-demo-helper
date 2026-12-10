# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import pytest

from mtls_demo_helper import __version__
from mtls_demo_helper.cli import build_parser, main


def test_version_is_a_development_release():
    assert __version__ == "0.1.0.dev0"


def test_parser_accepts_config_path(tmp_path):
    args = build_parser().parse_args(["--config", str(tmp_path / "demo.yaml")])
    assert args.config == tmp_path / "demo.yaml"


def test_main_reports_that_the_platform_is_not_implemented():
    with pytest.raises(SystemExit, match="not implemented"):
        main([])
