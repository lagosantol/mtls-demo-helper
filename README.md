# mTLS Demo Helper

An offline mutual-TLS demonstration platform. It runs configurable certificate
authorities and TCP ECHO and HTTP services on separate ports, managed from an HTTPS
console. It needs no cloud account.

> **Version: 0.5.0.dev0.** Supported interfaces are TCP ECHO and HTTP services over
> mTLS, the HTTPS administration console, and the educational server-CA
> download. See [RELEASE_NOTES.md](RELEASE_NOTES.md) and
> [docs/architecture.md](docs/architecture.md).

## Features

- **Administration console** on HTTPS port `8443` (TLS, not mTLS). On first
  start it generates an `admin` password and prints it once.
- **CA download** on HTTP port `8880`: `GET /ca/<profile>` returns a server CA
  certificate. This is unauthenticated and educational only; verify the CA
  fingerprint shown in the console through another channel.
- **Certificate authorities**: server CAs and certificates, client CAs,
  certificate issuance from a CSR or a public key plus common name, and a
  global list of trusted client CAs.
- **Certificate issuance API** on the HTTPS console port, authenticated with a
  bearer API key managed by the console. Issued client certificates and their
  metadata are retained in `client-certificates.sqlite3` under `data_dir`;
  CSRs and private keys are not stored there.
- **TCP ECHO services**, each on its own port with a selected TLS profile.
  The console can start, stop and delete services, disconnect clients, and show
  connection events and logs.
- **HTTP services** over mTLS display the request, with HTML escaping, and
  support GET requests using HTTP/1.0 or HTTP/1.1.
- **Responsive console** with dashboard summaries and recent events. Optional
  JavaScript enhances name suggestions, copy buttons, action confirmations and
  submission feedback. Forms remain usable without JavaScript; no external
  assets are loaded.
- **Editable YAML configuration**. The demonstration console password and API
  keys are stored in plaintext in this file.

## Profiles

| Profile | TLS versions |
|---|---|
| RSA-2048, RSA-3072, RSA-4096 | 1.2, 1.3 |
| ECDSA-secp256r1, ECDSA-secp384r1, ECDSA-secp521r1 | 1.2, 1.3 |
| ECDSA-secp256k1 | 1.2 only |
| EdDSA-Ed25519 | 1.2, 1.3 (client support to be verified) |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | 1.3 only (with ML-KEM-768) |

The signature algorithm of the certificate and the TLS key-exchange group are
separate choices. A service accepts TLS `1.2`, `1.3`, or `1.2-1.3` where
supported; both versions are the default where available. ML-DSA
requires `cryptography` 47.0 or newer and Python linked with OpenSSL 3.5 or
newer for TLS.

## Default services

A new configuration contains eleven enabled TCP ECHO and eleven HTTP services,
one of each per profile. TCP ECHO ports are 9000 plus the profile offset;
HTTP ports use 9100 plus the same offset.

| Profile | Port |
|---|---:|
| RSA-2048 | 9002 |
| RSA-3072 | 9003 |
| RSA-4096 | 9004 |
| ECDSA-secp256r1 | 9012 |
| ECDSA-secp384r1 | 9013 |
| ECDSA-secp521r1 | 9015 |
| ECDSA-secp256k1 | 9022 |
| EdDSA-Ed25519 | 9031 |
| ML-DSA-44 | 9044 |
| ML-DSA-65 | 9065 |
| ML-DSA-87 | 9087 |

Existing configurations are not overwritten or expanded. One trusted client CA
per profile, named `TestClientCA-<profile>`, is created at startup when missing.

## Install and run

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
mtls-demo-helper --version
mtls-demo-helper run   # creates mtls-demo-helper.yaml; prints the admin password once
```

Startup reports certificate preparation and the progress of each enabled
service. Services start concurrently, with up to 16 startups at a time; each
profile's identity is prepared once. First-run key generation can take time.
Add `-D` or `--debug` before or after `run` to include service startup timings,
for example `mtls-demo-helper run -D`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing,
[examples/mtls-demo-helper.example.yaml](examples/mtls-demo-helper.example.yaml)
for the configuration format, and
[docs/openssl-scenario.md](docs/openssl-scenario.md) for an mTLS walkthrough.

The generated console password is also available as `console.password` in
YAML. For a configuration containing `console.password_hash`, stop the
platform, replace that field with `password: "your-new-demo-password"`, then
restart. The previous password cannot be recovered from its hash.

## Certificate issuance API

Generate an API key on the console's **API keys** page, then reveal and copy its
secret. The page assigns an identifier and supports editing its description and
revocation. API keys are stored in plaintext in YAML so they can be displayed
again: restrict access to the file and its backups. Remove obsolete hash-only
API key entries and create replacement keys in the console. Edit the
configuration only while the platform is stopped; external changes require a
restart.

Requests use `POST /api/v1/certificates` over HTTPS with an
`Authorization: Bearer <key>` header and `Content-Type: application/json`.
Supply either `{"ca": "CA-name", "csr": "<PEM CSR>"}` or
`{"ca": "CA-name", "public_key": "<PEM public key>", "common_name": "device"}`.
The response contains the PEM certificate in the `certificate` JSON property.
Verify the console server's CA; the HTTP CA download is unauthenticated.
Submitting a public key does not prove possession of its private key.

## Security

The console and CA download are demonstration tools. The console binds to
`127.0.0.1` by default; expose it to a network only deliberately. Private CA
keys stay on the host and are never served by the console. The YAML and its
backups contain the console password and API keys in plaintext. Restrict access
to them and do not use production credentials.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
