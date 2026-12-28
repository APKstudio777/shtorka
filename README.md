# shtorka

> A self-hosted private messenger that runs in **Termux**, **Linux**, **macOS** and **Windows**.

[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Termux%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-informational)](#installation)

`shtorka` is a small, self-hostable instant messenger with **end-to-end encryption**.
Your server stores only ciphertext, users, and message metadata (who → whom, when).
Plaintext never leaves the client.

It consists of two files:

- `server.py` — the relay server, single SQLite database, no external services.
- `client.py` — the terminal client, works on any device with Python 3.9+.

Repository: **https://github.com/APKstudio777/shtorka**

---

## Table of contents

- [Features](#features)
- [Security model](#security-model)
- [Installation](#installation)
  - [Termux (Android)](#termux-android)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows](#windows)
- [Quick start](#quick-start)
- [Running a server](#running-a-server)
  - [LAN only](#lan-only)
  - [Public internet](#public-internet)
  - [Behind TLS](#behind-tls)
  - [Persistent hosting on Termux](#persistent-hosting-on-termux)
  - [Persistent hosting on Linux (systemd)](#persistent-hosting-on-linux-systemd)
  - [Persistent hosting on Windows](#persistent-hosting-on-windows)
- [Client usage](#client-usage)
- [Commands](#commands)
- [Groups](#groups)
- [Safety numbers](#safety-numbers)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Features

- **End-to-end encryption** — DMs and groups use libsodium's X25519 + XSalsa20-Poly1305.
- **Self-hosted** — one Python file, one SQLite database, no cloud dependency.
- **Offline queue** — messages are stored by the server until the recipient comes online.
- **Local history** — every client keeps its own SQLite history of decrypted messages.
- **Safety numbers** — Signal-style key fingerprints to detect MITM.
- **Groups** — create, add members, send encrypted messages to everyone.
- **TLS support** — optional, works with self-signed certificates.
- **Terminal UI** — coloured output via `rich`, degrades gracefully without it.
- **Cross-platform** — Termux, Linux, macOS, Windows.

---

## Security model

What **shtorka** protects against:

- ✅ Eavesdropping on the transport layer — when TLS is enabled.
- ✅ A curious server operator — the server sees only ciphertext.
- ✅ Message tampering — Poly1305 authenticator on every message.
- ✅ Man-in-the-middle on the server — detected by safety number changes.

What **shtorka** does *not* protect against (yet):

- ❌ **Metadata analysis** — the server knows who talks to whom and when.
- ❌ **Forward secrecy** — a leaked long-term key decrypts *old* messages.
- ❌ **Compromised endpoints** — if your device is owned, nothing helps.
- ❌ **Replay by an active server** — see [SECURITY.md](SECURITY.md).
- ❌ **Password-based auth** — an attacker with the DB could attempt offline guessing (scrypt raises the cost).

Full discussion, threat model and disclosure policy: **[SECURITY.md](SECURITY.md)**.

---

## Installation

`shtorka` needs **Python 3.9 or newer** and the `pynacl` and `rich` packages.
`pynacl` ships pre-built wheels for all major platforms, so no compiler is required.

### Termux (Android)

```bash
pkg update && pkg upgrade
pkg install python git
pip install pynacl rich

git clone https://github.com/APKstudio777/shtorka.git
cd shtorka
```

Optionally install `tmux` for persistent sessions:

```bash
pkg install tmux
```

Grant Termux the storage permission if you want to keep the database on shared storage:

```bash
termux-setup-storage
```

### Linux

Debian / Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-pip git
pip3 install pynacl rich
git clone https://github.com/APKstudio777/shtorka.git
cd shtorka
```

Fedora / RHEL:

```bash
sudo dnf install python3 python3-pip git
pip3 install pynacl rich
git clone https://github.com/APKstudio777/shtorka.git
cd shtorka
```

Arch:

```bash
sudo pacman -S python python-pip git
pip install pynacl rich
git clone https://github.com/APKstudio777/shtorka.git
cd shtorka
```

If your distribution blocks global pip installs (PEP 668), use a virtualenv:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pynacl rich
```

### macOS

```bash
brew install python git
pip3 install pynacl rich
git clone https://github.com/APKstudio777/shtorka.git
cd shtorka
```

### Windows

1. Install Python 3.9+ from <https://www.python.org/downloads/>.
   **Tick "Add python.exe to PATH"** during installation.
2. Install Git from <https://git-scm.com/download/win> (optional but recommended).

Then in **PowerShell** or **cmd**:

```powershell
pip install pynacl rich
git clone https://github.com/APKstudio777/shtorka.git
cd shtorka
```

`pynacl` has pre-built wheels for Windows, so no Visual Studio is needed.

---

## Quick start

Two terminals — one runs the server, one runs the client.

**Server** (any device, on the same LAN):

```bash
python server.py
```

Default listen address is `0.0.0.0:8888`.

**Client**:

```bash
python client.py 127.0.0.1 8888
```

On first launch:

```
username: alice
password: ********
register? [y/N]: y
```

On the second client (any other device on the same LAN):

```bash
python client.py 192.168.1.42 8888
```

Then from alice's prompt:

```
> /to bob hello from shtorka
```

Bob receives the decrypted message instantly if online, or on next login.

---

## Running a server

### LAN only

This is the simplest setup. Start `server.py` on one machine; every client in the
same network connects to that machine's LAN IP.

Find your LAN IP:

- **Linux / Termux**: `ifconfig` or `ip addr` — look at `wlan0` or `eth0`, the `inet` field.
- **macOS**: `ipconfig getifaddr en0`.
- **Windows**: `ipconfig` — "IPv4 Address".

Then point clients to `python client.py <LAN-IP> 8888`.

**Firewall**: allow TCP 8888 if you have one enabled.

- Linux (ufw): `sudo ufw allow 8888/tcp`
- Windows: Windows Defender Firewall → Inbound rules → New Rule → Port 8888.

### Public internet

Three options, from simplest to most robust.

#### 1. Port forwarding + dynamic DNS

On your router: forward **TCP 8888** to the LAN IP of the server device.
Register a free DDNS name (DuckDNS, No-IP) pointing to your public IP.
Clients connect to `python client.py yourname.duckdns.org 8888`.

Caveats: most mobile carriers use CGNAT, so this often doesn't work from
Android. Fine from a home DSL/cable connection.

#### 2. Cloudflare Tunnel (recommended for Termux)

No port forwarding, no public IP, no router config, free.

```bash
# On the server device (Termux / Linux / macOS)
pkg install cloudflared      # or: brew install cloudflared
cloudflared tunnel --url tcp://localhost:8888
```

`cloudflared` prints a public TCP address such as `shtorka-xyz.trycloudflare.com:12345`.
Clients connect to:

```bash
python client.py <address> <port>
```

Keep the tunnel process running alongside the server. The address changes each
restart unless you create a named tunnel in the Cloudflare dashboard.

#### 3. SSH reverse tunnel through a VPS

Requires: a VPS with a public IP and SSH access.

On the VPS, edit `/etc/ssh/sshd_config`:

```
GatewayPorts yes
```

Restart sshd, then from the server device:

```bash
ssh -N -R 0.0.0.0:8888:localhost:8888 user@your-vps
```

Now `vps-ip:8888` forwards to the server. Clients connect to `python client.py vps-ip 8888`.

### Behind TLS

TLS is **optional but recommended** for any public-internet deployment.

Generate a self-signed certificate (valid 1 year):

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout key.pem -out cert.pem -days 365 \
  -subj "/CN=shtorka"
```

Start the server with TLS enabled:

```bash
SHTORKA_CERT=cert.pem SHTORKA_KEY=key.pem python server.py
```

Clients connect with `--tls`:

```bash
python client.py your-host 8888 --tls
```

The client disables certificate verification for self-signed certs. For
production deployments use a certificate from Let's Encrypt (via
`certbot certonly --standalone`) and point `SHTORKA_CERT` / `SHTORKA_KEY` at it.

### Persistent hosting on Termux

Android will kill background processes aggressively unless you cooperate.

```bash
# Prevent Android from suspending Termux
termux-wake-lock

# Run the server inside tmux so it survives app switches
pkg install tmux
tmux new -s shtorka
cd ~/shtorka
python server.py
```

Detach from tmux with **Ctrl+B**, then **D**. The server keeps running.

Re-attach later:

```bash
tmux attach -t shtorka
```

Check logs (if you launched with `nohup` instead):

```bash
nohup python server.py > ~/shtorka.log 2>&1 &
tail -f ~/shtorka.log
```

Battery optimisation can still kill Termux on some vendors (Xiaomi, Huawei).
Disable battery optimisation for Termux in Android settings.

### Persistent hosting on Linux (systemd)

Create `/etc/systemd/system/shtorka.service`:

```ini
[Unit]
Description=shtorka messenger server
After=network.target

[Service]
Type=simple
User=shtorka
WorkingDirectory=/opt/shtorka
Environment=SHTORKA_HOST=0.0.0.0
Environment=SHTORKA_PORT=8888
Environment=SHTORKA_DB=/var/lib/shtorka/shtorka.db
# Environment=SHTORKA_CERT=/etc/shtorka/cert.pem
# Environment=SHTORKA_KEY=/etc/shtorka/key.pem
ExecStart=/usr/bin/python3 /opt/shtorka/server.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo useradd --system --home /opt/shtorka shtorka
sudo mkdir -p /opt/shtorka /var/lib/shtorka
sudo cp server.py /opt/shtorka/
sudo chown -R shtorka:shtorka /opt/shtorka /var/lib/shtorka

sudo systemctl daemon-reload
sudo systemctl enable --now shtorka
sudo systemctl status shtorka
sudo journalctl -u shtorka -f      # logs
```

### Persistent hosting on Windows

Two options:

**Task Scheduler**

1. Open `taskschd.msc`.
2. Create Task → Trigger: "At startup".
3. Action: Start a program → `pythonw.exe` with arguments `C:\shtorka\server.py`.
4. Set "Run whether user is logged on or not".
5. Enable "Run with highest privileges" if using port < 1024.

**NSSM (as a Windows service)**

```powershell
# Download nssm from https://nssm.cc
nssm install shtorka "C:\Python312\python.exe" "C:\shtorka\server.py"
nssm set shtorka AppDirectory C:\shtorka
nssm start shtorka
```

---

## Client usage

```bash
python client.py <host> <port> [--tls]
```

First run:

```
username: alice
password: ********
register? [y/N]: y
```

The client creates `~/.shtorka/` containing:

- `keys.json` — your X25519 private key (mode `0600` on Unix).
- `history.db` — your local decrypted message history.

**Back up `keys.json`** — losing it means you can no longer decrypt new
messages under the same identity (you'd have to register a new username).

Environment variable `SHTORKA_DIR` overrides the data directory:

```bash
SHTORKA_DIR=/sdcard/shtorka python client.py 192.168.1.42 8888
```

Useful on Termux to keep history on shared storage.

---

## Commands

| Command | Description |
|---|---|
| `/to <user> <msg>` | Send a direct message |
| `/g <group> <msg>` | Send a group message |
| `/gcreate <group>` | Create a group (you become owner) |
| `/gadd <group> <user>` | Add a user to a group (owner only) |
| `/groups` | List your groups |
| `/verify <user>` | Print the safety number with a contact |
| `/h <user>` | Show the last 50 messages with a contact |
| `/who` | Print your username and public key prefix |
| `/q` or `/quit` | Exit |

---

## Groups

Groups are a thin layer on top of the DM transport.

When you send `/g team hello`:

1. The client fetches the member list and each member's public key.
2. It encrypts `hello` separately for every member with a `Box`.
3. It sends one `group_msg` packet containing a map `username -> ciphertext`.
4. The server relays each ciphertext individually.

The server sees only ciphertext and group membership. **Group creation and
membership** are still visible to the server.

Only the group owner (creator) can add members via `/gadd`. Removing members
and leaving a group are not implemented yet — see the [roadmap](#roadmap).

---

## Safety numbers

Each pair of users has a **safety number** derived deterministically from both
public keys:

```
SHA-256( min(pk_a, pk_b) || max(pk_a, pk_b) )[:16 bytes]
```

The client stores the first public key it sees for each contact. If a later
message arrives with a different key, the client prints a **red warning** and
displays the new safety number.

**Best practice**: verify safety numbers with your contacts through a channel
that the server cannot influence (a phone call, a signed email, in person).
Then `/verify bob` on both sides should show the same 16-byte fingerprint.

Example:

```
> /verify bob
safety with bob: a1f3-8b2c-4d5e-9f01-6a7b-8c9d-0e1f-2a3b
verify this out-of-band with bob
```

---

## Configuration

All configuration is via environment variables.

### Server

| Variable | Default | Description |
|---|---|---|
| `SHTORKA_HOST` | `0.0.0.0` | Bind address |
| `SHTORKA_PORT` | `8888` | TCP port |
| `SHTORKA_DB` | `shtorka.db` | Path to SQLite database |
| `SHTORKA_CERT` | *(empty)* | Path to TLS certificate (PEM) |
| `SHTORKA_KEY` | *(empty)* | Path to TLS private key (PEM) |
| `SHTORKA_MAX_SKIP` | `1000` | Reserved for the future double ratchet (see [SECURITY.md](SECURITY.md)) |

TLS is enabled only when **both** `SHTORKA_CERT` and `SHTORKA_KEY` are set.

### Client

| Variable | Default | Description |
|---|---|---|
| `SHTORKA_DIR` | `~/.shtorka` | Directory for `keys.json` and `history.db` |
| `SHTORKA_MAX_SKIP` | `1000` | Reserved for the future double ratchet |

---

## Troubleshooting

**`ModuleNotFoundError: No module named 'nacl'`**
→ `pip install pynacl`. If pip refuses globally, use a virtualenv.

**`ConnectionRefusedError: [Errno 111] Connection refused`**
→ Server isn't running, or the address/port is wrong, or a firewall blocks it.
Test with `nc -vz <host> 8888` (Unix) or `Test-NetConnection <host> -Port 8888` (PowerShell).

**`ssl.SSLError: wrong version number`**
→ You enabled `--tls` on the client but the server is running without TLS.
Either start the server with `SHTORKA_CERT` / `SHTORKA_KEY`, or drop `--tls`.

**`decrypt failed from alice: Decryption failed. Ciphertext failed verification`**
→ Usually because alice's `keys.json` was lost and regenerated. Run `/verify alice`
on both sides to check if the safety number changed.

**Messages don't arrive when the recipient is offline**
→ Expected: the server queues them. They are delivered when the recipient logs in next.

**Termux kills the server when I close the app**
→ `termux-wake-lock` + `tmux` + disable battery optimisation for Termux in
Android settings.

**Windows: `python` is not recognised**
→ Reinstall Python and tick "Add python.exe to PATH", or use `py` instead of `python`.

---

## Roadmap

Ordered roughly by impact.

- [ ] **Double ratchet with offline-friendly handling.** Plan is documented in
      [SECURITY.md](SECURITY.md#planned-double-ratchet-not-yet-implemented):
      `MAX_SKIP = 1000` (configurable via `SHTORKA_MAX_SKIP`), skipped-message-key
      store bounded by both TTL and size, and an explicit session reset when the
      gap exceeds `MAX_SKIP` instead of trying to derive through it. Queue
      trimming on large gaps will be a combination of a hard server-side cap and
      a client-driven `queue_ack` — see the open question in SECURITY.md.
- [ ] **Key-based auth** — challenge-response instead of password login.
- [ ] **Member removal / leave group**.
- [ ] **Read receipts and typing indicators**.
- [ ] **File transfer** — same `Box.encrypt(bytes)` primitive, with chunked framing.
- [ ] **TUI** — rebuild the client with `textual` or `urwid`.
- [ ] **Password-less first boot** — require the user to prove possession of the
      identity key at registration.
- [ ] **Federation** — multiple servers exchanging messages.
- [ ] **Notification support on Termux** via `termux-notification`.
- [ ] **Server-side queue cap** — hard limit on how many offline messages are
      stored per recipient, as a safety net independent of ratchet state.
- [ ] **Replay protection** — sequence numbers / nonce tracking on the server.

---

## Contributing

Pull requests are welcome. For larger changes, open an issue first to discuss
scope and design.

- Code style: PEP 8, 4-space indentation, type hints where cheap.
- Tests: `pytest` — the goal is end-to-end tests via a spawned server.
- Run the linter: `ruff check .` before submitting.

---

## License

MIT — see [LICENSE](LICENSE).
