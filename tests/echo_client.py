# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Standalone mTLS echo client, run in a subprocess so it can use the profile's OpenSSL policy."""

import json
import socket
import ssl
import sys

from mtls_demo_helper.tls import check_policy, create_client_context
from mtls_demo_helper.profiles import get_profile
from pathlib import Path


def main() -> None:
    options = json.loads(sys.argv[1])
    check_policy(get_profile(options["profile"]))
    try:
        if options.get("cert"):
            context = create_client_context(
                Path(options["ca"]), Path(options["cert"]), Path(options["key"]), options["tls"]
            )
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = context.maximum_version = (
                ssl.TLSVersion.TLSv1_3 if options["tls"] == "1.3" else ssl.TLSVersion.TLSv1_2
            )
            context.load_verify_locations(cafile=options["ca"])
        with socket.create_connection(("127.0.0.1", options["port"]), timeout=15) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(options["message"].encode())
                reply = tls.recv(4096).decode()
                print(json.dumps({"ok": True, "reply": reply, "version": tls.version()}))
                if options.get("hold"):
                    sys.stdout.flush()
                    tls.settimeout(30)
                    try:
                        tls.recv(1)
                    except OSError:
                        pass
                    print(json.dumps({"closed": True}))
    except OSError as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))


main()
