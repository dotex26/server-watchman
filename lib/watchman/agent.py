"""The one always-on process. Runs as the unprivileged 'watchman' user."""
import glob, json, os, queue, select, signal, socket, ssl, subprocess, sys, threading, time, urllib.error, urllib.request
from .common import DB, PROBE, Alerts, clean, header, ist, load_conf, pairs, secrets, words
from .activity import listen
from .ssh import IDS, SSH
from .telegram import Sender


def log(*a):
    print(*a, flush=True)


def notify(msg):
    a = os.environ.get("NOTIFY_SOCKET")
    if a:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + a[1:] if a[0] == "@" else a); s.send(msg.encode())


class Rules:
    """Evaluates the probe's readings."""

    def __init__(self, c, db, al):
        self.c, self.db, self.al = c, db, al
        self.prev = None
        self.n = db.get("streak", {})

    def sustained(self, key, bad, good, need, sev, title, body, note=""):
        """Alert after `need` bad minutes; recover after `need` clearly good minutes (hysteresis)."""
        s = self.n.get(key, 0)
        s = max(1, s + 1) if bad else (min(-1, s - 1) if good else (0 if s > 0 else s))
        self.n[key] = s
        if s >= need:
            self.al.open(key, sev, title, body)
        elif s <= -need:
            self.al.close(key, note)

    def feed(self, p):
        s, ts = p["sys"], p["ts"]
        prev, self.prev = self.prev, p
        old = self.db.get("boot")
        if old and old != s["boot"]:
            self.db.event("reboot", "CRITICAL", "", {}, ts)
            self.al.once("CRITICAL", "SERVER REBOOTED", f"The server restarted at about {ist(ts - s['up'], '%d %b %I:%M %p IST')}.\n\n"
                         "If nobody planned this, check the provider's console and the logs.", "alert")
        if old != s["boot"]:
            self.db.put("boot", s["boot"]); prev = None
            # Everything starts again with the server; one reboot message is enough.
            self.db.put("svc", {}); self.db.put("pids", {})
            self.db.put("docker", {n: None for n in self.db.get("docker", {})})
        self.services(p); self.security(p); self.webstats(p)
        for jail, act, ip in p["f2b"]["events"]:
            self.db.event("ban" if act == "Ban" else "unban" if act == "Unban" else "reban", "INFO", clean(ip, 60), {"jail": clean(jail, 40)}, ts)
        self.db.put("f2b", dict(jails=p["f2b"]["jails"], installed=p["f2b"]["installed"]))
        for mnt, u, i, free in s["fs"]:
            sev = "CRITICAL" if u >= float(self.c["DISK_CRIT"]) else "WARNING"
            self.sustained("disk:" + mnt, u >= float(self.c["DISK_WARN"]), u < float(self.c["DISK_WARN"]) - 2, 3, sev, "DISK SPACE LOW",
                           f"Filesystem {mnt} is {u}% full ({free / 2**30:.1f} GB free).\n\nFind what is growing before it fills up.")
            self.sustained("inode:" + mnt, i >= float(self.c["INODE_HIGH"]), i < float(self.c["INODE_HIGH"]) - 2, 3, "WARNING", "FILE COUNT LIMIT NEAR",
                           f"Filesystem {mnt} has used {i}% of its file entries.")
        self.db.put("fs", s["fs"]); self.db.put("up", s["up"]); self.db.put("cores", s["cores"])
        if prev and 0 < ts - prev["ts"] < 600:
            self.perf(p, prev)
        self.db.put("streak", self.n)
        self.db.put("last_probe", ts)

    def perf(self, p, prev):
        s, o, dt = p["sys"], prev["sys"], p["ts"] - prev["ts"]
        d = [max(0, a - b) for a, b in zip(s["cpu"], o["cpu"])]
        tot = sum(d) or 1
        cpu, wait, steal = 100 * (tot - d[3] - d[4]) / tot, 100 * d[4] / tot, 100 * d[7] / tot
        mt, ma, st, sf = s["mem"]
        mem, swap = 100 * (1 - ma / max(1, mt)), 100 * (1 - sf / st) if st else 0
        rate = [max(0, (a - b) / dt) for a, b in zip(s["io"] + s["net"], o["io"] + o["net"])]
        l1, l5, l15 = s["load"]
        conn = p["db"][1] if isinstance(p["db"], list) else None
        base = self.db.q("SELECT avg(cpu),avg(mem),avg(l1),avg(iowait),count(*) FROM samples WHERE ts>?", p["ts"] - 86400)[0]
        self.db.q("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", int(p["ts"]), cpu, steal, wait, mem, ma // 1024, swap,
                  l1, l5, l15, *rate, p["procs"], max([f[1] for f in s["fs"]] or [0]), max([f[2] for f in s["fs"]] or [0]), conn)
        ticks = os.sysconf("SC_CLK_TCK") * dt
        top = ", ".join(f"{clean(n, 24)} {100 * t / ticks:.0f}%" for t, _, n in p["topcpu"][:3])
        topm = ", ".join(f"{clean(n, 24)} {m} MB" for _, m, n in p["topmem"][:3])
        need = int(self.c["SUSTAIN_MIN"])

        def body(name, val, b, unit, tip):
            return (f"{name}: {val:.1f}{unit}\nUsual (24h average): " + (f"{b:.1f}{unit}" if base[4] >= 30 else "not enough history yet")
                    + f"\nDuration: at least {need} min\nCPU {cpu:.0f}% | RAM {mem:.0f}% | Load {l1:.2f}/{l5:.2f}/{l15:.2f} on {s['cores']:g} cores"
                    f"\nTop CPU: {top}\nTop memory: {topm}\n\nSuggested check: {tip}")
        hi = float(self.c["CPU_HIGH"])
        self.sustained("cpu", cpu >= hi, cpu < hi - 15, need, "WARNING", "HIGH CPU", body("CPU", cpu, base[0] or 0, "%", "look at the top processes and recent deployments or traffic."), f"CPU now {cpu:.0f}%")
        hi = float(self.c["MEM_HIGH"])
        self.sustained("mem", mem >= hi, mem < hi - 5, need, "WARNING", "HIGH MEMORY", body("Memory", mem, base[1] or 0, "%", "check the top memory users for a leak."), f"Memory now {mem:.0f}%")
        hi = float(self.c["IOWAIT_HIGH"])
        self.sustained("iowait", wait >= hi, wait < hi / 2, need, "WARNING", "SLOW DISK", body("Disk wait", wait, base[3] or 0, "%", "look for backups, large queries or a failing disk."))
        hi = float(self.c["LOAD_FACTOR"]) * s["cores"]
        self.sustained("load", l5 >= hi, l5 < hi * .7, need, "WARNING", "HIGH LOAD", body("5-minute load", l5, base[2] or 0, "", "check the top processes and disk wait."))
        jump = base[4] >= 360 and l1 >= max(.75 * s["cores"], 5 * (base[2] or 0))
        self.sustained("spike", jump, l1 < .5 * s["cores"], 3, "WARNING", "SUDDEN LOAD SPIKE", body("1-minute load", l1, base[2] or 0, "", "compare with traffic, cron jobs and deployments.").replace(f"at least {need}", "at least 3"))
        if conn is not None:
            pct = 100 * conn / p["db"][0]
            self.sustained("dbconn", pct >= float(self.c["DB_CONN_PCT"]), pct < float(self.c["DB_CONN_PCT"]) - 15, 3, "WARNING", "DATABASE CONNECTIONS HIGH",
                           f"{conn} of {p['db'][0]} connections are in use.")

    def services(self, p):
        old = self.db.get("svc", {})
        now = {}
        for u, (load, act, nr, since) in p["services"].items():
            if load != "loaded" and u not in old:
                continue        # never existed here
            name = u.removesuffix(".service")
            now[u] = [nr, since or old.get(u, [0, ""])[1]]
            up = act in ("active", "reloading")
            if u == "ssh.service" and not up and p["services"].get("ssh.socket", ["", ""])[1] == "active":
                up = True
            if u.endswith(".socket"):
                continue
            db = "maria" in name or "mysql" in name
            title = "FAIL2BAN STOPPED" if name == "fail2ban" else "SSH SERVICE STOPPED" if name in ("ssh", "sshd") else "DATABASE DOWN" if db else f"SERVICE DOWN: {clean(name, 40)}"
            self.sustained("svc:" + u, not up, up, 1 if name in ("ssh", "sshd", "fail2ban") or db else 2, "CRITICAL", title, f"systemd reports {name} as “{act}”{'' if load == 'loaded' else ' and its service file as ' + str(load)}.")
            if up and u in old and old[u][1] != since and since and old[u][1]:
                self.restart(name)
        if p["services"]:
            self.db.put("svc", now)
        if p["db"] is not None:
            self.sustained("dbping", p["db"] == "error", p["db"] != "error", 2, "CRITICAL", "DATABASE NOT ANSWERING", "A simple status query failed twice.")
        for f in p["failed"]:
            if f not in p["services"]:
                self.al.open("failed:" + f, "WARNING", "SYSTEM SERVICE FAILED: " + clean(f.removesuffix(".service"), 50), f"systemd unit: {clean(f, 80)}\nSee: systemctl status {clean(f, 80)}", 24 * 7)
        for k, in self.db.q("SELECT key FROM incidents WHERE key LIKE 'failed:%'"):
            if k[7:] not in p["failed"]:
                self.al.close(k)
        oldp = self.db.get("pids", {})
        for n, v in p["pids"].items():
            self.sustained("app:" + n, v is None, v is not None, 2, "CRITICAL", f"APPLICATION DOWN: {n}", "Its process is not running.")
            if v and oldp.get(n) and oldp[n] != v:
                self.restart(n)
        self.db.put("pids", {n: v or oldp.get(n) for n, v in p["pids"].items()})
        dk = p["docker"]
        if dk is None:
            return
        self.sustained("dockerd", "error" in dk, "error" not in dk, 2, "CRITICAL", "DOCKER NOT ANSWERING", "The container list could not be read.")
        if "error" in dk:
            return
        old, ign = self.db.get("docker", {}), words(self.c, "CONTAINERS_IGNORE_RESTART")
        for n, (state, health, start, rc, oom, code) in dk.items():
            if n not in old and state != "running":
                continue
            bad = state != "running" or health == "unhealthy"
            self.sustained("ct:" + n, bad, not bad, 2, "CRITICAL", f"CONTAINER DOWN: {clean(n, 60)}", f"State: {state}{', ' + health if health else ''}, exit code {code}{', out of memory' if oom else ''}.")
            if old.get(n) and old[n] != start and state == "running" and n not in ign:
                self.restart(n)
        for n in old:
            if n not in dk:
                self.al.once("WARNING", "CONTAINER REMOVED", f"The container {clean(n, 60)} no longer exists.", key=n)
                self.al.close("ct:" + n)
        self.db.put("docker", {n: v[2] for n, v in dk.items() if n in old or v[0] == "running"})

    def restart(self, name):
        self.db.event("restart", "WARNING", name)
        n = self.db.one("SELECT count(*) FROM events WHERE kind='restart' AND key=? AND ts>?", name, time.time() - 3600)
        if n == 1:
            self.al.once("WARNING", f"RESTARTED: {clean(name, 60)}", "It was restarted and is running again. Ignore this if you just deployed.", "note", name)
        elif n >= 3:
            self.al.open("loop:" + name, "CRITICAL", f"KEEPS RESTARTING: {clean(name, 60)}", f"{n} restarts in the last hour.", 1)

    def security(self, p):
        new, old = p["sec"], self.db.get("sec")
        self.db.put("sec", new); self.db.put("privileged", new["priv"])
        if old is None:
            for k in new["keys"]:
                self.db.seen("authkey", k, p["ts"])
            return
        for k in sorted(set(new["keys"]) - set(old["keys"])):
            u, f = k.split(" ", 1)
            self.al.once("CRITICAL", "NEW SSH KEY ALLOWED", f"User: {clean(u, 40)}\nKey: {f}\nLabel: {new['keys'][k] or 'none'}\n\nThis key can now log in. Remove it if you did not add it.", "newkey", k)
        for k in sorted(set(old["keys"]) - set(new["keys"])):
            u, f = k.split(" ", 1)
            self.al.once("WARNING", "SSH KEY REMOVED", f"User: {clean(u, 40)}\nKey: {f}\nLabel: {old['keys'][k] or 'none'}", key=k)
        for u in sorted(set(new["priv"]) - set(old["priv"])):
            self.al.once("CRITICAL", "NEW PRIVILEGED USER", f"User {clean(u, 40)} can now act as administrator.", "newpriv", u)
        for part, sev, title in (("ssh", "CRITICAL", "SSH SETTINGS CHANGED"), ("sudo", "CRITICAL", "SUDO RULES CHANGED"),
                                 ("f2b", "WARNING", "FAIL2BAN SETTINGS CHANGED"), ("app", "WARNING", "APPLICATION FILES CHANGED")):
            a, b = old.get(part, {}), new[part]
            ch = sorted(x for x in set(a) | set(b) if a.get(x) != b.get(x))
            if ch:
                self.al.once(sev, title, "Files:\n" + "\n".join("• " + clean(x, 120) for x in ch[:15]) + "\n\nIgnore this if you made the change.", key=part)

    def webstats(self, p):
        b = int(p["ts"] // 300 * 300)
        for app, (r, c4, c5) in p["web"].items():
            if r:
                self.db.q("INSERT INTO web VALUES(?,?,?,?,?) ON CONFLICT(ts,app) DO UPDATE SET req=req+excluded.req,c4=c4+excluded.c4,c5=c5+excluded.c5", b, app, r, c4, c5)
            w = self.n.setdefault("w:" + app, [])
            w.append([r, c5]); del w[:-5]
            R, F = sum(x[0] for x in w), sum(x[1] for x in w)
            bad = F >= int(self.c["HTTP_5XX_MIN"]) and 100 * F >= int(self.c["HTTP_5XX_PCT"]) * R
            self.sustained("5xx:" + app, bad, F < int(self.c["HTTP_5XX_MIN"]) / 4, 3, "CRITICAL", f"SERVER ERRORS: {app}",
                           f"{F} of {R} requests failed with a 5xx error in the last 5 minutes.\n\nCheck the application log and recent deployments.")
            h = self.db.q("SELECT coalesce(sum(req),0),count(DISTINCT ts) FROM web WHERE app=? AND ts>?", app, p["ts"] - 86400)[0]
            avg = h[0] / 288
            spike = h[1] >= 72 and R >= int(self.c["HTTP_SPIKE_MIN"]) and R > avg * float(self.c["HTTP_SPIKE_FACTOR"])
            self.sustained("req:" + app, spike, R < max(100, avg * 2), 2, "WARNING", f"REQUEST SPIKE: {app}", f"{R} requests in 5 minutes; usual is about {avg:.0f}.")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_code(url):
    op = urllib.request.build_opener(NoRedirect)
    try:
        with op.open(urllib.request.Request(url, headers={"User-Agent": "watchman-check"}), timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return "certificate problem" if "CERTIFICATE" in str(e) else "no answer"


def cert_days(host):
    try:
        with socket.create_connection((host, 443), 10) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
            return int((ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]) - time.time()) / 86400)
    except ssl.SSLCertVerificationError as e:
        return "expired" if e.verify_code == 10 else "invalid"
    except Exception:
        return None


def checker(c, out, stop):
    """Site and certificate checks, in their own thread so a slow site never delays an SSH alert."""
    last = 0
    while not stop.is_set():
        for n, u in pairs(c, "HTTP_CHECKS"):
            out.put(("http", n, http_code(u)))
        if time.time() - last > 21600:
            last = time.time()
            for h in words(c, "CERT_HOSTS"):
                out.put(("cert", h, cert_days(h)))
        stop.wait(60)


class Follower:
    """Follows the journal live. The saved cursor means nothing is missed or repeated across restarts."""

    def __init__(self, db):
        self.db, self.p, self.buf, self.retry = db, None, b"", 0

    def start(self):
        cur = self.db.get("cursor")
        a = ["journalctl", "-o", "json", "-q", "--no-pager"] + [x for i in IDS for x in ("-t", i)]
        if not cur:
            r = subprocess.run(a + ["-n", "1"], capture_output=True, timeout=30).stdout.strip().splitlines()
            if r:
                cur = json.loads(r[-1])["__CURSOR"]; self.db.put("cursor", cur)
        a += ["-f", "--after-cursor", cur] if cur else ["-f", "-n", "0"]
        if cur:
            a += ["-n", "all"]
        self.p = subprocess.Popen(a, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        self.buf, self.t = b"", time.time()

    def read(self, wait):
        if self.p is None or self.p.poll() is not None:
            if time.time() < self.retry:
                time.sleep(min(wait, 1)); return []
            if self.p and time.time() - self.t < 5 and self.db.get("cursor"):
                log("Saved journal position is unusable; continuing from now"); self.db.put("cursor", None)
                self.db.event("gap", "WARNING", "journal")
            self.retry = time.time() + 5
            self.start()
        if not select.select([self.p.stdout], [], [], wait)[0]:
            return []
        self.buf += os.read(self.p.stdout.fileno(), 1 << 18)
        *lines, self.buf = self.buf.split(b"\n")
        out = []
        for l in lines:
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
        return out


def cleanup(c, db):
    n = time.time()
    s, e = n - 86400 * int(c["KEEP_SAMPLES_DAYS"]), n - 86400 * int(c["KEEP_EVENTS_DAYS"])
    for t in ("samples", "web", "sshfail"):
        db.q(f"DELETE FROM {t} WHERE ts<?", s)
    db.q("DELETE FROM events WHERE ts<?", e); db.q("DELETE FROM vulns WHERE gone<?", e)
    db.q("DELETE FROM outbox WHERE state!='wait' AND done<?", n - 86400 * 14)
    db.q("PRAGMA wal_checkpoint(TRUNCATE)")


def main():
    c = load_conf()
    db = DB(maxq=int(c["QUEUE_MAX"]))
    al = Alerts(c, db)
    first = db.get("installed") is None
    if first:
        db.put("installed", time.time())
    base_until = db.get("installed") + 420     # learn existing problems quietly for the first 7 minutes
    al.baseline = time.time() < base_until
    ssh_, rules, jr = SSH(c, db, al), Rules(c, db, al), Follower(db)
    if first:
        # Addresses and keys already in the retained journal are "known"; none of them is alerted.
        for l in subprocess.run(["journalctl", "-q", "-o", "json", "--no-pager", "-t", "sshd", "-t", "sshd-session", "-g", "^Accepted"], capture_output=True, timeout=120).stdout.splitlines():
            try:
                from .ssh import OK
                j = json.loads(l); m = OK.match(j["MESSAGE"]) if j.get("_UID") == "0" else None
            except (ValueError, TypeError, KeyError):
                continue
            if m:
                t = int(j["__REALTIME_TIMESTAMP"]) / 1e6
                db.seen("ip", m[3], t)
                if m[6]:
                    db.seen("key", m[6], t)
    sender = Sender(c, db, ("", "") if c["DRY_RUN"] == "1" else secrets(), log)
    q, stop = queue.Queue(1000), threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set()); signal.signal(signal.SIGINT, lambda *_: stop.set())
    threading.Thread(target=checker, args=(c, q, stop), daemon=True).start()

    def send_loop():        # own connection: a slow Telegram reply must not delay event capture
        sender.db = DB(maxq=int(c["QUEUE_MAX"]))
        while not stop.is_set():
            try:
                stop.wait(.05 if sender.step() else .4)
            except Exception as e:
                log("sender error:", type(e).__name__); stop.wait(5)
    threading.Thread(target=send_loop, daemon=True).start()
    if c["DRY_RUN"] != "1" and c["ACTIVITY"] == "1":
        threading.Thread(target=listen, args=(c, sender.creds, stop, log), daemon=True).start()
    notify("READY=1")
    log(f"watchman started: {c['SERVER_NAME']} dry-run={c['DRY_RUN']}")
    tick = clean_at = 0
    if db.get("svc") is None:
        db.put("last_probe", time.time())
    while not stop.is_set():
        try:
            for j in jr.read(1):
                try:
                    if al.baseline:
                        al.baseline = False; ssh_.record(j); al.baseline = True     # logins always alert
                    else:
                        ssh_.record(j)
                except Exception as e:
                    log("could not process a journal record:", type(e).__name__)
                if j.get("__CURSOR"):
                    db.put("cursor", j["__CURSOR"])
            now = time.time()
            if now - tick >= 5:
                tick = now
                notify("WATCHDOG=1")
                ssh_.tick(now)
                was, al.baseline = al.baseline, now < base_until
                for f in sorted(glob.glob(os.path.join(PROBE, "p-*.json"))):
                    if f > db.get("spool", ""):
                        with open(f, encoding="utf-8") as h:
                            rules.feed(json.load(h))
                        db.put("spool", f)
                while not q.empty():
                    k, n, v = q.get()
                    if k == "http":
                        up = isinstance(v, int) and v < 500
                        db.event("httpbad", "WARNING", n, {"r": str(v)}) if not up else None
                        rules.sustained("http:" + n, not up, up, 3, "CRITICAL", f"SITE DOWN: {n}", f"Three checks in a row failed. Last result: {v}.")
                    elif v is not None:
                        db.put("cert:" + n, v)
                        low = not isinstance(v, int) or v < int(c["CERT_WARN_DAYS"])
                        rules.sustained("cert:" + n, low, not low, 1, "WARNING", f"CERTIFICATE: {n}", f"Certificate for {n}: {str(v) + ' days left' if isinstance(v, int) else v}.")
                rules.sustained("probe", now - db.get("last_probe", now) > 300, now - db.get("last_probe", now) < 150, 1, "CRITICAL", "MONITORING PROBE STOPPED",
                                "No readings for 5 minutes, so resource and service alerts are not working.\nSSH alerts still work.\nSee: systemctl status watchman-probe.timer")
                if was and not al.baseline:
                    known = db.q("SELECT title FROM incidents")
                    db.send(header(c, "INFO", "MONITORING STARTED") + f"Time: {ist()}\n\nBaseline saved: {db.one('SELECT count(*) FROM seen WHERE kind=?', 'ip')} login addresses, "
                            f"{len((db.get('sec') or {}).get('keys', {}))} allowed SSH keys.\n" + ("Already present, in the daily report only:\n" + "\n".join("• " + k for k, in known) if known else "No existing problems found."), 1)
                if now - clean_at > 86400:
                    clean_at = now; cleanup(c, db)
        except Exception as e:      # for example a full disk: keep running and say so in the local log
            log("loop error:", type(e).__name__, clean(e, 120)); time.sleep(5)
    if jr.p:
        jr.p.terminate()


if __name__ == "__main__":
    main()
