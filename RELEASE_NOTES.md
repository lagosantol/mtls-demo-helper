# Release notes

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
