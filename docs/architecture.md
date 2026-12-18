# Architecture

Architecture implemented in 0.2.0.dev0.

## Interfaces

| Port | Protocol | Purpose |
|---|---|---|
| 8880 | HTTP | `GET /ca/<profile>`: public server CA certificate. Educational and unauthenticated. |
| 8443 | HTTPS (TLS) | Administration console and certificate issuance API. |
| per service | mTLS | One TCP ECHO instance and TLS profile per port. |

## Components

- **Core**: YAML configuration, PKI store and service manager.
- **Console**: server-rendered administration pages and certificate API.
- **Services**: one worker process per instance. OpenSSL policy is process-wide,
  so ML-DSA and classical profiles cannot share a worker process.

## Configuration

An editable YAML file holds the console, CA download and service definitions.
Trusted client CAs are certificates in `<data_dir>/trusted`. Configuration
updates are written atomically; running services are restarted from their saved
settings. The admin password and API keys are stored in plaintext for this
demonstration; restrict access to the configuration and backups. CA private
keys stay under the data directory and are never served. See
`examples/mtls-demo-helper.example.yaml`.

## Profiles

RSA-2048/4096, ECDSA-secp256r1/secp384r1, EdDSA-Ed25519 and ML-DSA-87 are
available. The certificate signature algorithm and TLS key-exchange group are
independent. TLS 1.2, TLS 1.3, or both are selected per instance; ML-DSA-87
requires TLS 1.3.

## Certificate authorities

- **Server CA**: one per profile, signs server certificates.
- **Client CA**: created with its private key; signs client certificates from a
  CSR or from a public key with a requested common name. A bare public key does
  not prove possession of its private key.
- **Trusted client CAs**: one global list of uploaded CA certificates, shared
  by all mTLS services.

## Services

TCP ECHO is the supported mTLS service. New configurations contain one
instance per profile; each instance exposes client connection events and logs,
supports client disconnection, and can be started or stopped from the console.

## Persistence

Client certificate issuance metadata and certificate PEMs are stored in
`client-certificates.sqlite3` under `data_dir`, enabling searchable history and
downloads after restart. CSRs and private keys are not stored in this database.
