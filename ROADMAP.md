# shtorka roadmap

## 0.2.0 — Hardened (current)

- [x] Key-based authentication (Ed25519 challenge-response)
- [x] Replay protection (per-peer monotonic counters)
- [x] Rate limiting (token bucket per IP and action)
- [x] Server-side offline queue cap
- [x] Breaking: database schema changed, users must re-register

## 0.2.1 — Polish

- [ ] Read receipts
- [ ] Typing indicators
- [ ] Message edit / delete
- [ ] Reactions

## 0.3.0 — Feature complete

- [ ] TUI (`textual` or `urwid`)
- [ ] Encrypted file transfer
- [ ] Config file (`~/.shtorka/config.toml`)
- [ ] Better reconnect (exponential backoff, resume)
- [ ] Group management: `/gleave`, `/gremove`, `/ginfo`

## 1.0.0 — Forward secret

- [ ] Double ratchet (offline-friendly, `MAX_SKIP = 1000`, TTL+size bounded skipped keys)
- [ ] Key rotation
- [ ] Password-less first boot
- [ ] Federation

## Not planned

- Post-quantum cryptography
- Phone-number-based registration
- Multi-device sync (each device keeps its own key)
