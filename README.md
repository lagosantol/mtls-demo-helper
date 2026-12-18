# mTLS Demo Helper

An offline demonstration platform for mutual TLS. It runs configurable
certificate authorities and TLS/mTLS services on separate ports, and is
managed from a web console. It needs no cloud account.

> **Version: 0.9.0.dev0.** Implemented so far: the PKI, the YAML
> configuration, TCP ECHO, HTTP and MQTT services over mTLS, the HTTPS console
> (`https://127.0.0.1:8443/`, login `admin`, password printed once at first start)
> and the CA download (`http://127.0.0.1:8880/ca/<profile>`). See
> [RELEASE_NOTES.md](RELEASE_NOTES.md) and
> [docs/architecture.md](docs/architecture.md).

## Features

- **Administration console** on HTTPS port `8443` (TLS, not mTLS), login
  `admin` with a password generated at first start and shown in the console.
  The navigation and About page display the running application version.
- **CA download** on HTTP port `8880`: `GET /ca/<profile>` returns a server CA
  certificate. It is unauthenticated and **educational only**, not for production;
  verify the CA fingerprint shown in the console through another channel.
- **Certificate authorities**: create server and client CAs, issue server
  certificates, issue client certificates from a CSR or from a public key plus
  the wanted CN, and upload trusted client CAs (one global list).
  The Client Certificates page lists and allows downloading client certificates
  issued through the console or API, newest first, in pages of 25. Search matches
  CA, subject, serial number or issuance date without regard to case. The certificates and issuance
  metadata are stored persistently in `client-certificates.sqlite3` in `data_dir`;
  CSRs and private keys are not stored there. Issuances before this persistent
  registry was introduced cannot be recovered from the former in-memory history.
- **Certificate issuance API** on the HTTPS console port, authenticated with a
  bearer API key generated in the console. The named client CA signs a CSR or
  a public key and common name.
- **Services**, each instance with its own port and one TLS profile:
  TCP ECHO, HTTP (`GET /index.html` only, displaying the request), and MQTT.
  MQTT instances support generic, AWS and Azure modes. A new configuration
  creates one instance of each service and mode for each profile.
  The console suggests an editable name based on the type, profile and MQTT
  mode; if the name is left blank, the server generates it on creation.
- **Per-instance monitoring**: connection events and logs, client
  disconnection, and service start/stop from the dashboard or service page.
- **Responsive console** with dashboard summaries and recent events. Optional
  JavaScript provides service name updates, copy buttons, action confirmations and submission feedback;
  the forms and secret reveal remain usable without it. No external assets are
  loaded.
- **Configuration** kept in an editable YAML file; services restart with it.
  The console password and API keys are stored in plaintext for demonstration.

## Profiles

| Profile | TLS versions |
|---|---|
| RSA-2048, RSA-3072, RSA-4096 | 1.2, 1.3 |
| ECDSA-secp256r1, ECDSA-secp384r1, ECDSA-secp521r1 | 1.2, 1.3 |
| ECDSA-secp256k1 | 1.2 only (requires client support for this curve) |
| EdDSA-Ed25519 | 1.2, 1.3 (client support to be verified) |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | 1.3 only (with ML-KEM-768) |

The signature algorithm of the certificate and the TLS key-exchange group are
separate choices. Unsupported combinations are rejected.

A service accepts TLS `1.2`, `1.3` or `1.2-1.3` where supported (both is the
default for profiles supporting both). ML-DSA profiles require TLS 1.3 and
secp256k1 requires TLS 1.2 with this OpenSSL implementation.
ML-DSA requires `cryptography` 47.0 or newer and Python linked with OpenSSL
3.5 or newer for TLS.

## Default services

New configurations contain 55 enabled services, ordered by service type
(TCP ECHO, HTTP, MQTT generic, MQTT AWS, MQTT Azure), then by profile as below.
Each port is the service's base plus the profile's offset:

| Profile | Offset |
|---|---:|
| RSA-2048 | 2 |
| RSA-3072 | 3 |
| RSA-4096 | 4 |
| ECDSA-secp256r1 | 12 |
| ECDSA-secp384r1 | 13 |
| ECDSA-secp521r1 | 15 |
| ECDSA-secp256k1 | 22 |
| EdDSA-Ed25519 | 31 |
| ML-DSA-44 | 44 |
| ML-DSA-65 | 65 |
| ML-DSA-87 | 87 |

The bases are 9000 (echo), 9100 (HTTP), 9200 (MQTT generic), 9300
(MQTT AWS), and 9400 (MQTT Azure). For example, MQTT AWS with ML-DSA-87
uses port 9387; MQTT Azure uses 9487. Names follow `echo-<profile>`,
`http-<profile>` and `mqtt-<mode>-<profile>`. Existing configurations are
not overwritten or expanded; adjust them manually if desired.

## MQTT broker

Create an MQTT service in the console, choosing a TLS profile and a mode.
Each client must present a trusted certificate. Its identity comes from its
first URI SAN (last path component, or final colon-separated component when
there is no path), then DNS SAN, otherwise its common name. Identities must
match `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`. The broker accepts only that
device's publish and subscribe topics:

| Mode | Device publishes | Device subscribes |
|---|---|---|
| Generic | `device/<identity>/d2c` | `device/<identity>/c2d` |
| AWS | `$aws/things/<identity>/shadow/update` | `$aws/things/<identity>/shadow/update/delta` |
| Azure | `devices/<identity>/messages/events/` | `devices/<identity>/messages/devicebound/` |

Messages are echoed unchanged to the subscribe topic after `echo_delay`
seconds (default 3). These modes emulate the previous demo's topic conventions,
not the complete AWS IoT or Azure IoT Hub services.

On a running MQTT service's page, enter the device identity and a text message
to publish to its mode-specific C2D topic. The page also shows recent D2C
messages received by that service. Publishing confirms acceptance by the broker,
not delivery to a device; a device must subscribe to its C2D topic. The console
sends UTF-8 text up to 65,536 bytes and keeps the last 100 D2C messages in
memory per service, showing a preview of up to 200 bytes per message. This
history is cleared when the service restarts.

## Install and run (from a checkout)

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
Add `-D` or `--debug` before
or after `run` to include service startup timings, for example
`mtls-demo-helper run -D`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing, and
[examples/mtls-demo-helper.example.yaml](examples/mtls-demo-helper.example.yaml) for the
configuration format. For a practical mTLS walkthrough, see
[the OpenSSL test scenario](docs/openssl-scenario.md).

The generated console password is also available as `console.password` in
the YAML file. For an older configuration containing `console.password_hash`,
stop the platform, replace that field with `password: "your-new-demo-password"`,
then restart. The previous password cannot be recovered from its hash.

## Certificate APIs

Generate an API key on the web administration console's **API keys** page,
then select the eye to reveal and copy its secret. Keep it secret. The
page assigns an identifier and supports editing its description and
revocation. The YAML stores API keys **in plaintext** so they can be displayed
again: restrict access to the file and its backups. Hash-only API key entries
are no longer supported: remove them from `api_keys` while the platform is
stopped, then generate replacement keys in the console. Edit
the configuration only while the platform is stopped; external changes require
a restart before API authentication or configuration changes can continue. Requests
use `POST /api/v1/certificates` over HTTPS with an `Authorization: Bearer
<api-key>` header and `Content-Type: application/json`. Supply either
`{"ca": "CA-name", "csr": "<PEM CSR>"}` or
`{"ca": "CA-name", "public_key": "<PEM public key>", "common_name": "device"}`.
The response contains the PEM certificate in the `certificate` JSON property.
Verify the console server's CA; the HTTP CA download is unauthenticated.
Submitting a public key does not prove possession of its private key.

### Register a trusted client CA

Use the same API key to send `POST /api/v1/trusted-client-cas` over HTTPS with
`Content-Type: application/json` and a JSON body containing `name` and
`certificate`, for example `{"name": "partner-ca", "certificate": "<PEM CA certificate>"}`.
The certificate must be a single PEM-encoded CA certificate with the
`CA=true` basic constraint and a supported public key. The name must begin
with a letter or digit and contain at most 64 letters, digits, dots,
underscores, or hyphens. JSON must escape the PEM's newlines as `\n`.

On success the response is HTTP 201 with `{"name": "partner-ca"}`. An existing
trusted CA name is not replaced (HTTP 409); invalid input returns HTTP 400.
The JSON request body is limited to 256 KiB (HTTP 413 if exceeded).
The CA is added to the same global trust list as the console and applies to
new mTLS connections without restarting services. Existing connections are not
re-authenticated. All API keys can both issue certificates and add trusted
client CAs, so anyone holding a key can expand client access to every mTLS
service; protect and revoke keys accordingly.

## Security

The console and the CA download are demonstration tools. The console binds to
`127.0.0.1` by default; expose it to a network only deliberately. Private keys
of the CAs stay on the host and are never served by the console. The YAML and
its backups contain the console password and API keys in plaintext. Restrict
access to them and do not use production credentials.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
