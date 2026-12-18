# Release notes

## 0.8.0.dev0

### Added

- Show the running version in the console navigation and a new About page.

## 0.7.0

### Added

- Register trusted client CA certificates using the bearer-authenticated
  `POST /api/v1/trusted-client-cas` API. Trust applies to new connections
  across all mTLS services without a restart.

### Security note

- Existing API keys can now add trusted client CAs as well as issue client
  certificates. Protect and revoke keys accordingly.

## 0.6.0

### Added

- Responsive console styling, dashboard summaries and recent events, with
  optional copy buttons and action confirmations.
- HTTPS client certificate issuance API using named client CAs and console-managed
  API keys, plus OpenSSL demo commands for PowerShell and POSIX shell.
- mTLS HTTP request-display service and MQTT broker; TCP IN and TCP OUT are removed.
- Project skeleton for `mtls-demo-helper`: package layout, `mtls-demo-helper` command
  placeholder, tests, CI and documentation.
- Design of the platform in `docs/architecture.md`.
- TLS mode `1.2-1.3` (accept both versions) is the default for classical profiles;
  ML-DSA-44, ML-DSA-65 and ML-DSA-87 use TLS 1.3 only.
- Defaults: 55 services (TCP ECHO, HTTP and three MQTT modes for eleven profiles)
  in a new configuration, and one trusted client CA per profile named and issued as
  `CN=TestClientCA-<profile>`, created at start-up when missing.
- Phase 2: HTTPS console (TLS 1.3, password login, CSRF-protected forms, session
  cookie) with dashboard, server CA, client CA (create, issue from a CSR or a public
  key + CN, trust/untrust) and service pages (create, start, stop, delete,
  disconnect a client, connection events, instance log); educational HTTP CA
  download `GET /ca/<profile>` on port 8880.
- Phase 1: the six profiles (RSA-2048/4096, ECDSA secp256r1/secp384r1,
  EdDSA-Ed25519, ML-DSA-87), PKI store, YAML configuration with a generated admin
  password, one worker process per service with the right OpenSSL policy, TCP ECHO
  over mTLS (TLS 1.2/1.3), client disconnection, service stop, and `init`/`run`.

### Notes

- The console password and API keys are stored in plaintext in the YAML for
  demonstration. Older password hashes must be replaced with a new plaintext
  password, and hash-only API key entries must be removed and re-created.
- Existing TCP IN and TCP OUT configuration entries must be removed or replaced
  with TCP ECHO before startup.
- Existing configurations retain their service definitions and ports. New
  configurations use the port ranges and profile offsets listed in the README.
- ML-DSA key support requires `cryptography` 47.0 or newer; TLS requires
  Python linked with OpenSSL 3.5 or newer.
- ECDSA-secp256k1 services require TLS 1.2; compatible client support is needed.


## 0.5.0.dev0

- Add an HTTP request-display service over mTLS, with one default instance
  per profile on ports 9100 plus the profile offset.

## 0.4.0.dev0

- Add ECDSA secp521r1 and secp256k1, and ML-DSA-44 and ML-DSA-65 profiles.
- Add one default TCP ECHO service and trusted client CA for each profile.
  secp256k1 is limited to TLS 1.2; ML-DSA requires TLS 1.3.

## 0.3.0.dev0

- Add RSA-3072 as a certificate and TLS profile, with a default TCP ECHO
  service on port 9003 and a matching trusted client CA.
- Existing configurations retain their service definitions and ports.

## 0.2.0.dev0

### Added

- Responsive administration console with dashboard summaries, recent events,
  form feedback, copy controls and action confirmations.
- Client certificate issuance API protected by console-managed bearer API keys.
- Persistent searchable client-certificate issuance history.
- OpenSSL walkthrough for the supported TCP ECHO profiles, with PowerShell
  and POSIX shell commands.
- Six enabled TCP ECHO services in a new configuration, and one trusted client
  CA per profile created at startup when missing.
- Startup progress and concurrent service startup, reusing one server identity
  per profile.

### Notes

- The console password and API keys are stored in plaintext in YAML for
  demonstration. Replace unrecoverable legacy password hashes with a new
  plaintext password; remove hash-only API key records and create new keys.
- Existing configurations retain their service definitions and ports. New
  configurations create six TCP ECHO instances, one per supported profile.
- ML-DSA-87 key support requires `cryptography` 47.0 or newer; TLS requires
  Python linked with OpenSSL 3.5 or newer.
