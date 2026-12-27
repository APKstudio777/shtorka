#!/usr/bin/env python3
"""shtorka client."""
import asyncio, json, sys, os, base64, hashlib, sqlite3, time, ssl, argparse
from pathlib import Path
from nacl.public import PrivateKey, PublicKey, Box

try:
    from rich.console import Console
    console = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    class Console:
        def print(self, *a, **k):
            txt = " ".join(str(x) for x in a)
            txt = txt.replace("[green]", "").replace("[/]", "").replace("[/green]", "")
            txt = txt.replace("[red]", "").replace("[/red]", "")
            txt = txt.replace("[blue]", "").replace("[/blue]", "")
            txt = txt.replace("[cyan]", "").replace("[/cyan]", "")
            txt = txt.replace("[yellow]", "").replace("[/yellow]", "")
            txt = txt.replace("[dim]", "").replace("[/dim]", "")
            print(txt)
    console = Console()

DATA_DIR = Path(os.environ.get("SHTORKA_DIR", os.path.expanduser("~/.shtorka")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
KEYS_FILE = DATA_DIR / "keys.json"
HISTORY_FILE = DATA_DIR / "history.db"

def load_or_create_keys():
    if KEYS_FILE.exists():
        d = json.loads(KEYS_FILE.read_text())
        return PrivateKey(base64.b64decode(d["priv"]))
    sk = PrivateKey.generate()
    KEYS_FILE.write_text(json.dumps({
        "priv": base64.b64encode(bytes(sk)).decode(),
        "pub":  base64.b64encode(bytes(sk.public_key)).decode(),
    }))
    try: KEYS_FILE.chmod(0o600)
    except: pass
    console.print(f"[green]new identity saved to {KEYS_FILE}[/]")
    return sk

def safety_number(pk1_bytes, pk2_bytes):
    a, b = sorted([pk1_bytes, pk2_bytes])
    h = hashlib.sha256(a + b).digest()[:16]
    return "-".join(h[i:i+4].hex() for i in range(0, 16, 4))

class History:
    def __init__(self):
        self.db = sqlite3.connect(str(HISTORY_FILE), check_same_thread=False)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            peer TEXT, direction TEXT, body TEXT, ts INTEGER, group_name TEXT);
        CREATE TABLE IF NOT EXISTS pubkeys(
            username TEXT PRIMARY KEY, pubkey TEXT, safety TEXT, first_seen INTEGER);
        """)
        self.db.commit()

    def add(self, peer, direction, body, ts, group=None):
        self.db.execute("INSERT INTO messages(peer,direction,body,ts,group_name) "
                        "VALUES(?,?,?,?,?)", (peer, direction, body, ts, group))
        self.db.commit()

    def history(self, peer, limit=50):
        rows = self.db.execute(
            "SELECT direction,body,ts FROM messages WHERE peer=? "
            "ORDER BY id DESC LIMIT ?", (peer, limit)).fetchall()
        return rows[::-1]

    def get_pubkey(self, user):
        return self.db.execute(
            "SELECT pubkey,safety FROM pubkeys WHERE username=?", (user,)).fetchone()

    def store_pubkey(self, user, pk_b64, safety):
        cur = self.db.execute(
            "SELECT pubkey FROM pubkeys WHERE username=?", (user,)).fetchone()
        if cur and cur[0] != pk_b64:
            return False
        self.db.execute("INSERT OR REPLACE INTO pubkeys VALUES(?,?,?,?)",
                        (user, pk_b64, safety, int(time.time())))
        self.db.commit()
        return True

class Shtorka:
    def __init__(self, host, port, use_tls=False):
        self.host, self.port, self.use_tls = host, port, use_tls
        self.sk = load_or_create_keys()
        self.pk = self.sk.public_key
        self.username = None
        self.password = None
        self.register = False
        self.reader = self.writer = None
        self.hist = History()
        self.pubkey_waiters = {}
        self.group_info_waiters = {}
        self.group_list_waiters = []
        self.running = True

    async def connect(self):
        ctx = None
        if self.use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.reader, self.writer = await asyncio.open_connection(
            self.host, self.port, ssl=ctx)

    async def send(self, obj):
        try:
            self.writer.write((json.dumps(obj) + "\n").encode())
            await self.writer.drain()
        except Exception as e:
            console.print(f"[red]send error: {e}")

    async def recv_one(self):
        line = await self.reader.readline()
        if not line:
            raise ConnectionError("eof")
        return json.loads(line)

    async def authenticate(self, user, pw, register=False):
        pk_b64 = base64.b64encode(bytes(self.pk)).decode()
        if register:
            await self.send({"type": "register", "user": user, "pass": pw,
                             "pubkey": pk_b64})
            r = await self.recv_one()
            if r.get("type") != "ok":
                raise Exception(r.get("msg", "register failed"))
        await self.send({"type": "login", "user": user, "pass": pw})
        r = await self.recv_one()
        if r.get("type") != "ok":
            raise Exception(r.get("msg", "login failed"))
        self.username = user
        self.password = pw

    async def get_pubkey(self, user):
        fut = asyncio.get_event_loop().create_future()
        self.pubkey_waiters.setdefault(user, []).append(fut)
        await self.send({"type": "pubkey", "user": user})
        try:
            return await asyncio.wait_for(fut, 5.0)
        except asyncio.TimeoutError:
            raise Exception(f"timeout getting pubkey for {user}")

    async def get_group_info(self, group):
        fut = asyncio.get_event_loop().create_future()
        self.group_info_waiters[group] = fut
        await self.send({"type": "group_info", "group": group})
        try:
            return await asyncio.wait_for(fut, 5.0)
        except asyncio.TimeoutError:
            raise Exception(f"timeout getting group {group}")

    async def dm(self, to, text):
        to_pk_b64 = await self.get_pubkey(to)
        to_pk_bytes = base64.b64decode(to_pk_b64)
        safety = safety_number(bytes(self.pk), to_pk_bytes)
        stored = self.hist.get_pubkey(to)
        if stored and stored[0] != to_pk_b64:
            console.print(f"[red bold]WARNING: {to}'s key CHANGED![/]")
            console.print(f"[red]old safety: {stored[1]}[/]")
            console.print(f"[red]new safety: {safety}[/]")
        elif not stored:
            self.hist.store_pubkey(to, to_pk_b64, safety)
            console.print(f"[dim]new contact {to}, safety: {safety}[/]")
        enc = base64.b64encode(
            Box(self.sk, PublicKey(to_pk_bytes)).encrypt(text.encode())).decode()
        await self.send({"type": "msg", "to": to, "body": enc,
                         "pubkey": base64.b64encode(bytes(self.pk)).decode()})
        self.hist.add(to, "out", text, int(time.time()))
        console.print(f"[blue]→ {to}:[/] {text}")

    async def group_send(self, group, text):
        info = await self.get_group_info(group)
        payloads = {}
        for m in info["members"]:
            if m["user"] == self.username: continue
            pk = PublicKey(base64.b64decode(m["pubkey"]))
            payloads[m["user"]] = base64.b64encode(
                Box(self.sk, pk).encrypt(text.encode())).decode()
        await self.send({"type": "group_msg", "group": group,
                         "payloads": payloads,
                         "pubkey": base64.b64encode(bytes(self.pk)).decode()})
        self.hist.add(group, "out", text, int(time.time()), group=group)
        console.print(f"[green]#{group}:[/] {text}")

    async def recv_loop(self):
        while True:
            m = await self.recv_one()
            t = m.get("type")
            if t == "msg":
                self.handle_incoming(m)
            elif t == "pubkey":
                u = m["user"]; pk = m["pubkey"]
                for fut in self.pubkey_waiters.pop(u, []):
                    if not fut.done(): fut.set_result(pk)
            elif t == "group_info":
                fut = self.group_info_waiters.pop(m["name"], None)
                if fut and not fut.done(): fut.set_result(m)
            elif t == "group_list":
                for fut in self.group_list_waiters:
                    if not fut.done(): fut.set_result(m["groups"])
                self.group_list_waiters = []
            elif t == "error":
                msg = m.get("msg", "?")
                for u, futs in list(self.pubkey_waiters.items()):
                    for f in futs:
                        if not f.done(): f.set_exception(Exception(msg))
                self.pubkey_waiters.clear()
                for g, f in list(self.group_info_waiters.items()):
                    if not f.done(): f.set_exception(Exception(msg))
                self.group_info_waiters.clear()
                console.print(f"[red]server: {msg}[/]")
            elif t == "pong":
                pass

    def handle_incoming(self, m):
        sender = m["from"]; body = m["body"]; group = m.get("group")
        try:
            sender_pk_bytes = base64.b64decode(m["pubkey"])
            sender_pk = PublicKey(sender_pk_bytes)
            safety = safety_number(bytes(self.pk), sender_pk_bytes)
            stored = self.hist.get_pubkey(sender)
            if stored and stored[0] != m["pubkey"]:
                console.print(f"[red bold]WARNING: {sender}'s key changed![/]")
                console.print(f"[red]new safety: {safety}[/]")
            elif not stored:
                self.hist.store_pubkey(sender, m["pubkey"], safety)
                console.print(f"[dim]new contact {sender}, safety: {safety}[/]")
            plain = Box(self.sk, sender_pk).decrypt(base64.b64decode(body)).decode()
            if group:
                console.print(f"[green]#{group}[/] [cyan]{sender}:[/] {plain}")
                self.hist.add(sender, "in", plain, m["ts"], group=group)
            else:
                console.print(f"[cyan]{sender}:[/] {plain}")
                self.hist.add(sender, "in", plain, m["ts"])
        except Exception as e:
            console.print(f"[red]decrypt failed from {sender}: {e}[/]")

    async def input_loop(self):
        loop = asyncio.get_event_loop()
        while True:
            try:
                line = await loop.run_in_executor(None, input, "> ")
            except EOFError:
                return
            if line in ("/quit", "/q"): return
            if line == "/who":
                console.print(f"you: {self.username}")
                console.print(f"your safety: {base64.b64encode(bytes(self.pk)).decode()[:16]}...")
                continue
            if line.startswith("/to "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    console.print("[dim]usage: /to <user> <msg>[/]"); continue
                try:
                    await self.dm(parts[1].lower(), parts[2])
                except Exception as e:
                    console.print(f"[red]error: {e}[/]")
                continue
            if line.startswith("/g "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    console.print("[dim]usage: /g <group> <msg>[/]"); continue
                try:
                    await self.group_send(parts[1].lower(), parts[2])
                except Exception as e:
                    console.print(f"[red]error: {e}[/]")
                continue
            if line.startswith("/gcreate "):
                g = line.split(" ", 1)[1].strip().lower()
                await self.send({"type": "group_create", "name": g})
                continue
            if line.startswith("/gadd "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    console.print("[dim]usage: /gadd <group> <user>[/]"); continue
                await self.send({"type": "group_add",
                                 "name": parts[1].lower(),
                                 "user": parts[2].lower()})
                continue
            if line == "/groups":
                fut = asyncio.get_event_loop().create_future()
                self.group_list_waiters.append(fut)
                await self.send({"type": "group_list"})
                try:
                    groups = await asyncio.wait_for(fut, 5)
                    console.print(f"groups: {', '.join(groups) if groups else '(none)'}")
                except Exception as e:
                    console.print(f"[red]error: {e}[/]")
                continue
            if line.startswith("/verify "):
                u = line.split(" ", 1)[1].strip().lower()
                try:
                    pk_b64 = await self.get_pubkey(u)
                    sn = safety_number(bytes(self.pk), base64.b64decode(pk_b64))
                    console.print(f"[cyan]safety with {u}:[/] {sn}")
                    console.print(f"[dim]verify this out-of-band with {u}[/]")
                except Exception as e:
                    console.print(f"[red]error: {e}[/]")
                continue
            if line.startswith("/h "):
                u = line.split(" ", 1)[1].strip().lower()
                for direction, body, ts in self.hist.history(u):
                    who = "→" if direction == "out" else "←"
                    console.print(f"[dim]{time.strftime('%H:%M', time.localtime(ts))}[/] {who} {body}")
                continue
            console.print("[dim]commands: /to /g /gcreate /gadd /groups /verify /h /who /q[/]")

    async def run(self):
        # authenticate once before loop
        await self.connect()
        user = input("username: ").strip().lower()
        pw   = input("password: ")
        reg  = (input("register? [y/N]: ").strip().lower().startswith("y"))
        await self.authenticate(user, pw, register=reg)
        console.print(f"[green]logged in as {self.username}[/]")
        console.print("[dim]/to user msg | /g group msg | /groups | /verify user | /q[/]")

        while self.running:
            try:
                recv = asyncio.create_task(self.recv_loop())
                inp  = asyncio.create_task(self.input_loop())
                done, pending = await asyncio.wait(
                    [recv, inp], return_when=asyncio.FIRST_COMPLETED)
                for t in pending: t.cancel()
                if inp in done:
                    self.running = False; break
                # recv died → reconnect
                console.print("[yellow]connection lost, reconnecting...[/]")
                await asyncio.sleep(3)
                await self.connect()
                await self.authenticate(self.username, self.password)
                console.print(f"[green]reconnected as {self.username}[/]")
            except Exception as e:
                console.print(f"[red]loop error: {e}[/]")
                await asyncio.sleep(3)
                try:
                    await self.connect()
                    await self.authenticate(self.username, self.password)
                    console.print("[green]reconnected[/]")
                except Exception as e2:
                    console.print(f"[red]still failing: {e2}[/]")
                    break
        try: self.writer.close()
        except: pass

def main():
    ap = argparse.ArgumentParser(description="shtorka private messenger")
    ap.add_argument("host", nargs="?", default="127.0.0.1")
    ap.add_argument("port", nargs="?", type=int, default=8888)
    ap.add_argument("--tls", action="store_true", help="connect with TLS")
    args = ap.parse_args()
    try:
        asyncio.run(Shtorka(args.host, args.port, args.tls).run())
    except KeyboardInterrupt:
        console.print("\n[dim]bye[/]")

if __name__ == "__main__":
    main()
