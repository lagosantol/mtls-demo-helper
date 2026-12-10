# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""HTTP front ends: the CA download endpoint and the administration console."""

import os
import logging
from http.server import ThreadingHTTPServer

LOGGER = logging.getLogger(__name__)


class DemoHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets a second process bind the same port.
    allow_reuse_address = os.name != "nt"

    def handle_error(self, request: object, client_address: object) -> None:
        LOGGER.debug("Connection error from %s", client_address, exc_info=True)
