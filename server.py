#!/usr/bin/env python3
"""shtorka server — self-hosted private messenger."""
import asyncio, json, sqlite3, hashlib, secrets, time, ssl, os, logging

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s",
                    datefmt="%H:%M:%S")
log = logging.getLogger("shtorka")

DB_PATH = os.environ.get("SHTORKA_DB", "shtorka.db")
HOST    = os.environ.get("SHTORKA_HOST", "0.0.0.0")
PORT    = int(os.environ.get("SHTORKA_PORT", "8888"))
CERT    = os.environ.get("SHTORKA_CERT", "")
KEY     = os.environ.get("SHTORKA_KEY", "")

db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.executescript("""
CREATE TABLE IF NOT EXISTS users(
    username TEXT PRIMARY KEY, salt TEXT NOT NULL, pw_hash TEXT NOT NULL,
    pubkey TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
    id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, recipient TEXT,
    body TEXT, sender_pubkey TEXT, ts INTEGER, group_name TEXT);
CREATE TABLE IF NOT EXISTS groups(
    name TEXT PRIMARY KEY, owner TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS group_members(
    group_name TEXT, username TEXT, PRIMARY KEY (group_name, username));
""")
db.commit()

db_lock = asyncio.Lock()
clients = {}  # username -> StreamWriter

def hash_pw(pw, salt_hex):
    return hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt_hex),
                          n=2**14, r=8, p=1, dklen=32).hex()

async def send(w, obj):
    try:
        w.write((json.dumps(obj) + "\n").encode())
        await w.drain()
    except Exception:
        pass

async def q(sql, p=()):
    async with db_lock:
        cur = db.execute(sql, p); db.commit(); return cur

async def f(sql, p=()):
    async with db_lock:
        return db.execute(sql, p).fetchall()

async def f1(sql, p=()):
    async with db_lock:
        return db.execute(sql, p).fetchone()

async def deliver(user, msg):
    w = clients.get(user)
    if w:
        await send(w, msg); return True
    return False

async def route_msg(sender, recipient, body, sender_pubkey, group=None):
    msg = {"type": "msg", "from": sender, "to": recipient, "body": body,
           "pubkey": sender_pubkey, "ts": int(time.time())}
    if group: msg["group"] = group
    if not await deliver(recipient, msg):
        await q("INSERT INTO messages(sender,recipient,body,sender_pubkey,ts,group_name) "
                "VALUES(?,?,?,?,?,?)",
                (sender, recipient, body, sender_pubkey, int(time.time()), group))

async def handle(reader, writer):
    username = None
    peer = writer.get_extra_info("peername")
    log.info(f"conn from {peer}")
    try:
        while True:
            line = await reader.readline()
            if not line: break
            try:
                m = json.loads(line)
            except Exception:
                continue
            t = m.get("type")

            if t == "register":
                user = (m.get("user") or "").strip().lower()
                pw   = m.get("pass") or ""
                pk   = m.get("pubkey") or ""
                if not user or not pw or not pk or len(user) > 32:
                    await send(writer, {"type": "error", "msg": "bad fields"}); continue
                if await f1("SELECT 1 FROM users WHERE username=?", (user,)):
                    await send(writer, {"type": "error", "msg": "user exists"}); continue
                salt = secrets.token_hex(16)
                await q("INSERT INTO users VALUES(?,?,?,?,?)",
                        (user, salt, hash_pw(pw, salt), pk, int(time.time())))
                log.info(f"register {user}")
                await send(writer, {"type": "ok"})

            elif t == "login":
                user = (m.get("user") or "").strip().lower()
                pw   = m.get("pass") or ""
                row  = await f1("SELECT salt,pw_hash FROM users WHERE username=?", (user,))
                if not row or hash_pw(pw, row[0]) != row[1]:
                    await send(writer, {"type": "error", "msg": "bad login"}); continue
                username = user
                clients[username] = writer
                await send(writer, {"type": "ok"})
                rows = await f("SELECT sender,recipient,body,sender_pubkey,ts,group_name "
                               "FROM messages WHERE recipient=? ORDER BY id", (user,))
                for s, r, b, p, ts, g in rows:
                    item = {"type": "msg", "from": s, "to": r, "body": b,
                            "pubkey": p, "ts": ts}
                    if g: item["group"] = g
                    await send(writer, item)
                await q("DELETE FROM messages WHERE recipient=?", (user,))
                log.info(f"login {user}")

            elif t == "pubkey":
                user = (m.get("user") or "").lower()
                row = await f1("SELECT pubkey FROM users WHERE username=?", (user,))
                if row:
                    await send(writer, {"type": "pubkey", "user": user, "pubkey": row[0]})
                else:
                    await send(writer, {"type": "error", "msg": f"no user {user}"})

            elif t == "msg":
                if not username:
                    await send(writer, {"type": "error", "msg": "not authed"}); continue
                to = (m.get("to") or "").lower()
                await route_msg(username, to, m["body"], m["pubkey"])
                await send(writer, {"type": "msg_sent", "to": to})

            elif t == "group_create":
                if not username: continue
                g = (m.get("name") or "").strip().lower()
                if not g or len(g) > 32:
                    await send(writer, {"type": "error", "msg": "bad group name"}); continue
                if await f1("SELECT 1 FROM groups WHERE name=?", (g,)):
                    await send(writer, {"type": "error", "msg": "group exists"}); continue
                await q("INSERT INTO groups VALUES(?,?,?)", (g, username, int(time.time())))
                await q("INSERT INTO group_members VALUES(?,?)", (g, username))
                await send(writer, {"type": "ok"})

            elif t == "group_add":
                if not username: continue
                g = (m.get("name") or "").lower()
                target = (m.get("user") or "").lower()
                row = await f1("SELECT owner FROM groups WHERE name=?", (g,))
                if not row or row[0] != username:
                    await send(writer, {"type": "error", "msg": "not owner"}); continue
                if not await f1("SELECT 1 FROM users WHERE username=?", (target,)):
                    await send(writer, {"type": "error", "msg": "no such user"}); continue
                try:
                    await q("INSERT INTO group_members VALUES(?,?)", (g, target))
                except sqlite3.IntegrityError:
                    pass
                await send(writer, {"type": "ok"})

            elif t == "group_list":
                if not username: continue
                rows = await f("SELECT group_name FROM group_members WHERE username=?",
                               (username,))
                await send(writer, {"type": "group_list",
                                    "groups": [r[0] for r in rows]})

            elif t == "group_info":
                if not username: continue
                g = (m.get("group") or "").lower()
                if not await f1("SELECT 1 FROM group_members WHERE group_name=? AND username=?",
                                (g, username)):
                    await send(writer, {"type": "error", "msg": "not in group"}); continue
                rows = await f("""SELECT gm.username, u.pubkey FROM group_members gm
                                  JOIN users u ON gm.username = u.username
                                  WHERE gm.group_name=?""", (g,))
                await send(writer, {"type": "group_info", "name": g,
                                    "members": [{"user": u, "pubkey": p} for u, p in rows]})

            elif t == "group_msg":
                if not username: continue
                g = (m.get("group") or "").lower()
                if not await f1("SELECT 1 FROM group_members WHERE group_name=? AND username=?",
                                (g, username)):
                    await send(writer, {"type": "error", "msg": "not in group"}); continue
                members = await f("SELECT username FROM group_members WHERE group_name=?", (g,))
                payloads = m.get("payloads", {})
                for (member,) in members:
                    if member == username: continue
                    if member in payloads:
                        await route_msg(username, member, payloads[member],
                                        m["pubkey"], group=g)

            elif t == "ping":
                await send(writer, {"type": "pong"})

    except Exception as e:
        log.exception(f"handle error: {e}")
    finally:
        if username and clients.get(username) is writer:
            del clients[username]
            log.info(f"logout {username}")
        try: writer.close()
        except: pass

async def main():
    ssl_ctx = None
    if CERT and KEY:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(CERT, KEY)
        log.info("TLS enabled")
    srv = await asyncio.start_server(handle, HOST, PORT, ssl=ssl_ctx)
    log.info(f"shtorka server on {HOST}:{PORT}")
    async with srv:
        await srv.serve_forever()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("shutdown")
