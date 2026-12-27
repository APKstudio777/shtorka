# shtorka wire protocol

Line-delimited JSON over TCP (or TLS).
Every message is a single UTF-8 JSON object terminated by `\n`.
Maximum practical message size: ~64 KB (bounded only by `StreamReader` defaults).

The protocol is intentionally simple. There is no framing header, no version
field — the whole protocol is expected to be **replaced** when forward secrecy
lands.

## Common envelope

Every client → server and server → client message is an object with a `type`
field. Additional fields depend on the type.

```json
{"type": "...", ...}
```

## Authentication

### `register`

Client → server. Creates a new account.

```json
{
  "type": "register",
  "user": "alice",
  "pass": "hunter2",
  "pubkey": "<base64 32-byte X25519 public key>"
}
```

Server → client:

```json
{"type": "ok"}
```

or

```json
{"type": "error", "msg": "user exists"}
```

Usernames are lowercased, trimmed, and must be 1–32 chars.

### `login`

Client → server. Authenticates an existing account.

```json
{"type": "login", "user": "alice", "pass": "hunter2"}
```

Server → client:

```json
{"type": "ok"}
```

followed immediately by **zero or more `msg` frames** for any queued offline
messages, then the connection enters normal operation.

or

```json
{"type": "error", "msg": "bad login"}
```

The password is hashed on the server with scrypt, so the server never stores
the plaintext.

## Public key lookup

### `pubkey`

Client → server.

```json
{"type": "pubkey", "user": "bob"}
```

Server → client:

```json
{"type": "pubkey", "user": "bob", "pubkey": "<base64>"}
```

or

```json
{"type": "error", "msg": "no user bob"}
```

## Direct messages

### `msg` (client → server)

```json
{
  "type": "msg",
  "to": "bob",
  "body": "<base64 ciphertext || poly1305 tag>",
  "pubkey": "<base64 sender's X25519 public key>"
}
```

The server:

1. Checks that the sender is authenticated.
2. If `bob` is online, forwards the packet.
3. Otherwise inserts it into the `messages` table for delivery on next login.

Client → server acknowledgment:

```json
{"type": "msg_sent", "to": "bob"}
```

### `msg` (server → client)

```json
{
  "type": "msg",
  "from": "alice",
  "to": "bob",
  "body": "<base64 ciphertext || poly1305 tag>",
  "pubkey": "<base64 sender's X25519 public key>",
  "ts": 1735000000
}
```

If the message belongs to a group, an extra `group` field is present:

```json
{
  "type": "msg",
  "from": "alice",
  "to": "bob",
  "body": "<base64>",
  "pubkey": "<base64>",
  "ts": 1735000000,
  "group": "team"
}
```

## Groups

### `group_create`

Client → server. The sender becomes the owner.

```json
{"type": "group_create", "name": "team"}
```

Server → client:

```json
{"type": "ok"}
```

or

```json
{"type": "error", "msg": "group exists"}
```

### `group_add`

Client → server. Only the owner may add members.

```json
{"type": "group_add", "name": "team", "user": "bob"}
```

Server → client:

```json
{"type": "ok"}
```

### `group_list`

Client → server.

```json
{"type": "group_list"}
```

Server → client:

```json
{"type": "group_list", "groups": ["team", "ops"]}
```

### `group_info`

Client → server. Returns the current member list with public keys.

```json
{"type": "group_info", "group": "team"}
```

Server → client:

```json
{
  "type": "group_info",
  "name": "team",
  "members": [
    {"user": "alice", "pubkey": "<base64>"},
    {"user": "bob",   "pubkey": "<base64>"}
  ]
}
```

### `group_msg`

Client → server. Each member's ciphertext is delivered as a separate `msg`
frame to that member.

```json
{
  "type": "group_msg",
  "group": "team",
  "pubkey": "<base64 sender's X25519 public key>",
  "payloads": {
    "bob":   "<base64 ciphertext for bob>",
    "carol": "<base64 ciphertext for carol>"
  }
}
```

The sender's own username is not included in `payloads`.

## Utility

### `ping` / `pong`

```json
{"type": "ping"}
```

```json
{"type": "pong"}
```

Currently informational only.

### `error`

Returned by the server for any malformed or rejected request.

```json
{"type": "error", "msg": "not authed"}
```

## Cryptographic details

### Key generation

```python
from nacl.public import PrivateKey
sk = PrivateKey.generate()
pk = sk.public_key
```

Both keys are 32 bytes.

### Encrypting a message

```python
from nacl.public import Box
box = Box(my_sk, peer_pk)
ciphertext = box.encrypt(plaintext.encode())   # returns nonce || ciphertext || tag
```

The `nonce` is prepended automatically by PyNaCl. The whole blob is base64'd
into the `body` field.

### Decrypting

```python
plaintext = Box(my_sk, sender_pk).decrypt(base64.b64decode(body))
```

PyNaCl raises `nacl.exceptions.CryptoError` on authentication failure.

### Safety number

```python
def safety_number(pk_a, pk_b):
    a, b = sorted([bytes(pk_a), bytes(pk_b)])
    h = hashlib.sha256(a + b).digest()[:16]
    return "-".join(h[i:i+4].hex() for i in range(0, 16, 4))
```

The safety number is 16 bytes shown as 4 groups of 4 hex characters separated
by hyphens.

## Compatibility notes

- The protocol is **unversioned**. If you build a compatible client, expect
  breaking changes at any time until a `v` field is added.
- UTF-8 is assumed everywhere. Non-UTF-8 usernames are rejected.
- Fields are not bounded except where noted in the code. Do not send more than
  ~64 KB per frame.
