# Changelog

All notable changes to shtorka are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.0] — 2026-XX-XX

### Added

- **Key-based authentication** — Ed25519 challenge-response. Clients generate
  a signing key pair on first run and prove possession of the private key by
  signing a server-provided nonce. Passwords are no longer used for login.
- **Replay protection** — each message carries a monotonic counter per peer.
  Clients reject incoming messages whose counter is at or below the last
  accepted value for that peer.
- **Rate limiting** — token bucket per IP and action (`register`, `auth_init`,
  `auth_response`, `msg`). Configurable via `SHTORKA_RATE_*`.
- **Offline queue cap** — `SHTORKA_MAX_QUEUE` (default 10000) limits messages
  stored per recipient. Oldest messages are dropped when the cap is hit.

### Changed

- **Breaking:** `users` table gained a `sign_pubkey` column. Existing
  `shtorka.db` files are not migrated — delete the database and re-register.
- **Breaking:** the `login` message type is removed. Use `auth_init` →
  `auth_challenge` → `auth_response` instead. See `docs/PROTOCOL.md`.
- `~/.shtorka/keys.json` now stores both an X25519 key pair (encryption) and
  an Ed25519 key pair (authentication). Existing files are upgraded on load;
  a new Ed25519 key is generated and saved automatically.
- `server.py` and `client.py` now expose `__version__ = "0.2.0"`.

### Deprecated

- `SHTORKA_MAX_SKIP` — reserved for the future double ratchet, unused in 0.2.0.

### Security

- Passwords are no longer transmitted during login. The password is still
  required at registration time (hashed with scrypt server-side) and kept for
  reference, but authentication now rests on the Ed25519 signature.
- The protocol now requires `auth_response` before any privileged action.
  Unauthenticated connections can only perform `register` and `auth_init`.

## [0.1.0] — 2026-XX-XX

Initial MVP: E2EE (X25519 + XSalsa20-Poly1305), DMs, groups, offline queue,
safety numbers, TLS.
