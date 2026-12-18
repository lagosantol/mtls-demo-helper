# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Generate passwords for the administration console account."""

from __future__ import annotations

import secrets


def generate_password() -> str:
    return secrets.token_urlsafe(12)
