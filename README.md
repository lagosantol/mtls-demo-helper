# mTLS Demo Helper

An offline demonstration platform for mutual TLS. It runs configurable
certificate authorities and TLS/mTLS services on separate ports, and is
managed from a web console. It needs no cloud account.

> **Status: 0.1.0 development.** Implemented so far: the PKI, the YAML
> configuration, TCP ECHO services over mTLS in every profile, the HTTPS console
> (`https://127.0.0.1:8443/`, login `admin`, password printed once at first start)
> and the CA download (`http://127.0.0.1:8880/ca/<profile>`). TCP IN, TCP OUT,
> HTTP and MQTT services are **not implemented yet**; see
> [RELEASE_NOTES.md](RELEASE_NOTES.md) and
> [docs/architecture.md](docs/architecture.md).
> This is a rewrite of `mqtts_demo_helper` and is not compatible with it.

## Planned features

- **Administration console** on HTTPS port `8443` (TLS, not mTLS), login
  `admin` with a password generated at first start and shown in the console.
- **CA download** on HTTP port `8880`: `GET /ca/<profile>` returns a server CA
  certificate. It is unauthenticated and **educational only**, not for production;
  verify the CA fingerprint shown in the console through another channel.
- **Certificate authorities**: create server and client CAs, issue server
  certificates, issue client certificates from a CSR or from a public key plus
  the wanted CN, and upload trusted client CAs (one global list).
- **Services**, each instance with its own port and one TLS profile:
  TCP IN, TCP OUT, TCP ECHO, HTTP (`GET /index.html` only, displaying the
  request) and MQTT (subscribe, publish from a device, publish from the server).
- **Per-instance monitoring**: connection events and logs, client
  disconnection and service stop.
- **Configuration** kept in an editable YAML file; services restart with it.

## Profiles

| Profile | TLS versions |
|---|---|
| RSA-2048, RSA-4096 | 1.2, 1.3 |
| ECDSA-secp256r1, ECDSA-secp384r1 | 1.2, 1.3 |
| EdDSA-Ed25519 | 1.2, 1.3 (client support to be verified) |
| ML-DSA-87 | 1.3 only (with ML-KEM-768) |

The signature algorithm of the certificate and the TLS key-exchange group are
separate choices. Unsupported combinations are rejected.

A service accepts TLS `1.2`, `1.3` or `1.2-1.3` (both; the default for classical profiles). ML-DSA-87 services are always TLS 1.3.

## Install and run (from a checkout)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
mtls-demo-helper --version
mtls-demo-helper run   # creates mtls-demo-helper.yaml; prints the admin password once
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing, and
[examples/mtls-demo-helper.example.yaml](examples/mtls-demo-helper.example.yaml) for the
draft configuration format.

## Security

The console and the CA download are demonstration tools. The console binds to
`127.0.0.1` by default; expose it to a network only deliberately. Private keys
of the CAs stay on the host and are never served by the console.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
