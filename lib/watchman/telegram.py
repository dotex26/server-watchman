"""Telegram delivery. A message counts as delivered only when Telegram answers ok=true."""
import json, os, ssl, time, urllib.error, urllib.request

API = os.environ.get("WATCHMAN_API", "https://api.telegram.org")
LIMIT = 3900  # Telegram allows 4096 UTF-16 units


def units(s):
    return len(s.encode("utf-16-le")) // 2


def split(text):
    out, cur = [], ""
    for line in text.split("\n"):
        while units(line) > LIMIT:
            out.append((cur + line[:1900]).strip("\n")); cur, line = "", line[1900:]
        if units(cur) + units(line) + 1 > LIMIT:
            out.append(cur.rstrip("\n")); cur = ""
        cur += line + "\n"
    if cur.strip():
        out.append(cur.rstrip("\n"))
    return out


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def post(token, chat, text):
    """Returns (status, message_id, wait_seconds). status: ok, retry, moved, auth or bad."""
    req = urllib.request.Request(f"{API}/bot{token}/sendMessage", method="POST",
                                 data=json.dumps({"chat_id": chat, "text": text, "disable_web_page_preview": True}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "watchman"})
    op = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with op.open(req, timeout=15) as r:
            d = json.loads(r.read(1 << 20))
        return ("ok", d["result"]["message_id"], 0) if d.get("ok") else ("retry", None, 0)
    except urllib.error.HTTPError as e:
        wait = 0
        try:
            par = json.loads(e.read(65536)).get("parameters", {})
            if par.get("migrate_to_chat_id"):       # Telegram gives a group a new ID when it is upgraded
                return "moved", par["migrate_to_chat_id"], 0
            wait = int(par.get("retry_after", 0))
        except Exception:
            pass
        return {401: "auth", 403: "auth", 404: "auth", 400: "bad"}.get(e.code, "retry"), None, wait
    except Exception:
        return "retry", None, 0  # never log the exception text: it can contain the URL and so the token


class Sender:
    """Sends queued messages in priority order. Several waiting SSH logins share one message, each one listed."""

    def __init__(self, c, db, creds, log=print, gap=1.2):
        self.c, self.db, self.creds, self.log, self.gap = c, db, creds, log, gap
        self.pause = 0
        self.last = 0

    def chat_missing(self):
        """True if the chat itself is unreachable (bot removed, wrong ID): keep the messages and retry."""
        chat = self.db.get("moved:" + str(self.creds[1]), self.creds[1])
        return post(self.creds[0], chat, "Checking delivery")[0] == "bad"

    def step(self):
        now = time.time()
        if now < self.pause or now - self.last < self.gap:
            return False
        r = self.db.q("SELECT id,kind,text,tries FROM outbox WHERE state='wait' AND next<=? ORDER BY prio,id LIMIT 1", now)
        if not r:
            return False
        ids, kind, text, tries = [r[0][0]], r[0][1], r[0][2], r[0][3]
        if kind == "ssh":
            more = self.db.q("SELECT id,text FROM outbox WHERE state='wait' AND kind='ssh' AND id>? ORDER BY id LIMIT 40", ids[0])
            if more:
                parts = [text]
                for i, t in more:
                    if units("\n\n".join(parts + [t])) > LIMIT:
                        break
                    parts.append(t); ids.append(i)
                text = "\n\n———\n\n".join(parts)
                while units(text) > LIMIT:
                    parts.pop(); ids.pop(); text = "\n\n———\n\n".join(parts)
        marks = ",".join("?" * len(ids))
        self.last = now
        if self.c["DRY_RUN"] == "1":
            self.log(f"[dry-run] would send: {text}")
            self.db.q(f"UPDATE outbox SET state='dry',done=? WHERE id IN ({marks})", now, *ids)
            return True
        chunks = split(text)
        mid = None
        for n, ch in enumerate(chunks):
            if n:
                time.sleep(self.gap)
            chat = self.db.get("moved:" + str(self.creds[1]), self.creds[1])
            st, mid, wait = post(self.creds[0], chat, ch)
            if st == "moved":
                self.log("The Telegram group has a new ID; using it from now on")
                self.db.put("moved:" + str(self.creds[1]), mid)
                st, mid, wait = post(self.creds[0], mid, ch)
            if st != "ok":
                break
        now = time.time()
        if st == "ok":
            self.db.q(f"UPDATE outbox SET state='sent',done=?,msgid=? WHERE id IN ({marks})", now, mid, *ids)
            self.db.put("telegram_ok", now)
        elif st == "bad" and not self.chat_missing():
            self.log("Telegram rejected a message as invalid; it was not delivered")
            self.db.q(f"UPDATE outbox SET state='rejected',done=? WHERE id IN ({marks})", now, *ids)
        else:
            delay = wait or min(900, 5 * 2 ** min(tries, 8))
            if st in ("auth", "bad"):
                delay = 900
                self.log("Telegram refused the bot token or chat; check /etc/watchman/secrets.env")
            else:
                self.log(f"Telegram not reachable or busy; next try in {delay}s")
            self.pause = now + delay
            self.db.put("telegram_fail", now)
            # A long multi-part message may repeat its first part after a retry; nothing is lost.
            self.db.q(f"UPDATE outbox SET tries=tries+1,next=? WHERE id IN ({marks})", self.pause, *ids)
        return True
