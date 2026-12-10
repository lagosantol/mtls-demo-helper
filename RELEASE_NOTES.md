# Release notes

## Unreleased

### Added

- Project skeleton for `mtls-demo-helper`: package layout, `mtls-demo-helper` command
  placeholder, tests, CI and documentation.
- Design of the platform in `docs/architecture.md`.
- TLS mode `1.2-1.3` (accept both versions) is the default for classical profiles;
  ML-DSA-87 stays TLS 1.3 only.
- Defaults: six TCP ECHO services (ports 9001-9006, one per profile) in a new
  configuration, and one trusted client CA per profile named and issued as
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

- This is a rewrite of `mqtts_demo_helper` and is **not compatible** with it.
  The other services (TCP IN, TCP OUT, HTTP, MQTT) come in later phases.
