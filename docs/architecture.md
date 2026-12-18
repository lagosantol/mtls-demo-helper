# Architecture

Design agreed for 0.1.0. Items marked *open* are not decided.

## Interfaces

| Port | Protocol | Purpose |
|---|---|---|
| 8880 | HTTP | `GET /ca/<profile>`: public server CA certificate. Educational, unauthenticated. |
| 8443 | HTTPS (TLS) | Administration console, login `admin`. Also the launcher. |
| per service | mTLS | One service instance per port, one TLS profile per port. |

## Components

- **Core**: configuration, PKI manager, service manager and event bus.
- **Console**: server-rendered pages with simple refresh, calling the core.
- **Services**: one process per instance (OpenSSL policy is process-wide, so
  ML-KEM/ML-DSA and classical profiles cannot share a process).

## Configuration

An editable YAML file holds the console, CA download and
services. Trusted client CAs are the certificates in `<data_dir>/trusted`. The console rewrites it; services restart from it. The admin password
and API keys are stored in plaintext for this demonstration; restrict access to
the configuration and backups. CA private keys live in a separate data directory with
restricted permissions and are never served. See `examples/mtls-demo-helper.example.yaml`.

## Profiles

RSA-2048/3072/4096, ECDSA-secp256r1/secp384r1/secp521r1/secp256k1,
EdDSA-Ed25519 and ML-DSA-44/65/87. The signature algorithm and key-exchange group
are independent. TLS 1.2, TLS 1.3, or both are selected per instance;
ML-DSA requires TLS 1.3, while secp256k1 requires TLS 1.2.

## Certificate authorities

- **Server CA**: one per profile, signs server certificates.
- **Client CA**: created with its private key, signs client certificates from a
  CSR, or from a public key with the wanted CN (no proof of possession; the UI
  says so).
- **Trusted client CAs**: one global list of uploaded CA certificates, shared by
  all mTLS services.

## Services

TCP ECHO, HTTP (`GET /index.html`, HTTP/1.0 and 1.1 only, shows the request,
headers and parameters) and MQTT in generic, AWS and Azure modes are available.
New configurations contain one instance per profile for each of the five
service/mode combinations; see the default port table in the README. Each instance
exposes client connection events and logs, can disconnect a client and can be
stopped. TCP IN and TCP OUT have been removed; remove those entries from
existing configurations or replace them with TCP ECHO.

## Delivery phases

1. PKI core, service lifecycle, YAML, TCP ECHO.
2. HTTP 8880 and HTTPS 8443 console.
3. HTTP service.
4. MQTT with generic, AWS and Azure modes.

## Open questions

- Web framework: lightweight Python server with server-rendered pages is proposed.
- EdDSA-Ed25519 support on target MCU TLS stacks must be verified.
