"""Turns journal records into SSH, sudo, account and out-of-memory events."""
import re, time
from collections import OrderedDict, deque
from .common import clean, header, ist, outside_hours

IDS = ["sshd", "sshd-session", "kernel", "useradd", "usermod", "groupadd", "gpasswd", "sudo"]
IP = r"([0-9A-Fa-f:.]+(?:%\w+)?)"
OK = re.compile(rf"^Accepted (\S+) for (.+) from {IP} port (\d+)(?: ssh2)?(?:: (\S+) (SHA256:\S+))?")
FAIL = [
    re.compile(rf"^Failed (?!none)\S+ for (?:invalid user )?(.*) from {IP} port \d+"),
    re.compile(rf"^Invalid user (.*) from {IP} port \d+"),
    re.compile(rf"^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user (.*) {IP} port \d+"),
    re.compile(rf"^error: maximum authentication attempts exceeded for (?:invalid user )?(.*) from {IP} port \d+"),
]
OOM = re.compile(r"(?:Out of memory|Memory cgroup out of memory): Killed process (\d+) \(([^)]*)\)")


class SSH:
    def __init__(self, c, db, alerts):
        self.c, self.db, self.al = c, db, alerts
        self.pids = OrderedDict()   # one connection counts as one failed attempt
        self.recent = {}            # ip -> times
        self.total = deque()
        self.groups = {}

    def record(self, j):
        msg = j.get("MESSAGE")
        if isinstance(msg, list):   # journald sends non-text messages as byte lists
            msg = bytes(msg).decode("utf-8", "replace")
        if not isinstance(msg, str):
            return
        ts = int(j.get("__REALTIME_TIMESTAMP", time.time() * 1e6)) / 1e6
        ident = j.get("SYSLOG_IDENTIFIER", "")
        if ident == "kernel" and j.get("_TRANSPORT") == "kernel":
            m = OOM.search(msg)
            if m:
                self.db.event("oom", "CRITICAL", clean(m[2], 40), ts=ts)
                self.al.once("CRITICAL", "OUT OF MEMORY", f"Linux stopped the process “{clean(m[2], 40)}” (PID {m[1]}) because memory ran out."
                             "\n\nCheck what used the memory and whether the application recovered.", "alert")
            return
        if j.get("_UID") != "0":    # any local user can write a line that says "sshd"
            return
        if ident in ("sshd", "sshd-session") and j.get("_COMM", "").startswith("sshd"):
            m = OK.match(msg)
            if m:
                return self.login(ts, *m.groups(), j.get("__CURSOR", ""))
            for rx in FAIL:
                m = rx.match(msg)
                if m:
                    return self.failed(ts, m[1], m[2], j.get("_PID", "") + "/" + str(int(ts // 600)))
        elif ident in ("useradd", "usermod", "groupadd", "gpasswd"):
            # Privilege changes are confirmed by the probe; this only keeps a trail for the report.
            self.db.event("account", "INFO", ident, {"msg": clean(msg, 200)}, ts)

    def login(self, ts, method, user, ip, port, ktype, fp, cursor):
        new_ip = self.db.seen("ip", ip, ts)
        new_key = bool(fp) and self.db.seen("key", fp, ts)
        priv = user in (self.db.get("privileged") or ["root"])
        off = outside_hours(self.c, ts)
        eid = self.db.event("ssh_ok", "CRITICAL", ip, dict(user=user, port=port, method=method, fp=fp or "", new_ip=new_ip,
                                                          new_key=new_key, priv=priv, off=off), ts)
        flags = [n for n, on in (("NEW IP", new_ip), ("NEW KEY", new_key), ("ROOT", user == "root"), ("OUTSIDE WORKING HOURS", off)) if on]
        text = (header(self.c, "CRITICAL", "SSH LOGIN SUCCESS")
                + f"Username: {clean(user, 40)}{' (privileged)' if priv else ''}\nSource IP: {ip}\nSource port: {port}\n"
                f"IP Status: {'NEW IP' if new_ip else 'Seen before'}\n"
                f"Authentication: {'Public key' if method == 'publickey' else clean(method, 30)}\n"
                + (f"Key: {ktype} {fp}{' (NEW KEY)' if new_key else ''}\n" if fp else "")
                + f"Time: {ist(ts, '%d %b %I:%M:%S %p IST')}\nStatus: SUCCESS\nEvent: #{eid}\n"
                + (f"Flags: {', '.join(flags)}\n" if flags else "")
                + "\nVerify immediately if this login was unexpected.")
        if self.quiet(ts, method, user, ip, fp, new_ip or new_key):
            return
        if self.c["SSH_ALERT_MODE"] == "group" and not (new_ip or new_key):
            g = self.groups.get((ip, user, fp))
            if g and ts - g[0] < int(self.c["SSH_GROUP_MINUTES"]) * 60:
                g[1] += 1
                return
            self.groups[(ip, user, fp)] = [ts, 0]
        elif self.c["SSH_ALERT_MODE"] == "group":
            self.groups[(ip, user, fp)] = [ts, 0]
        self.db.send(text, 0, "ssh")

    def quiet(self, ts, method, user, ip, fp, new):
        """Listed keys: one message per address and user in each window. Every login is still recorded."""
        if method != "publickey" or not fp or fp not in self.c["SSH_QUIET_KEYS"].split():
            return False
        win = float(self.c["SSH_QUIET_HOURS"]) * 3600
        q = {k: v for k, v in self.db.get("quiet", {}).items() if 0 <= ts - v < win}
        k = f"{ip} {user} {fp}"
        if k in q and not new:
            return True
        q[k] = ts
        self.db.put("quiet", q)
        return False

    def tick(self, now):
        for k, g in list(self.groups.items()):
            if now - g[0] >= int(self.c["SSH_GROUP_MINUTES"]) * 60:
                if g[1]:
                    self.db.send(header(self.c, "CRITICAL", "SSH LOGIN SUCCESS (REPEATED)") + f"Username: {clean(k[1], 40)}\nSource IP: {k[0]}\n"
                                 f"Key: {k[2] or 'none'}\nFurther logins since {ist(g[0], '%I:%M %p')}: {g[1]}", 0, "ssh")
                del self.groups[k]

    def failed(self, ts, user, ip, conn):
        if conn in self.pids:
            return
        self.pids[conn] = 1
        if len(self.pids) > 2000:
            self.pids.popitem(last=False)
        b = int(ts // 300 * 300)
        self.db.q("INSERT INTO sshfail VALUES(?,?,1,?) ON CONFLICT(ts,ip) DO UPDATE SET n=n+1, root=root+excluded.root", b, ip, int(user == "root"))
        w = self.recent.setdefault(ip, deque(maxlen=500))
        w.append(ts); self.total.append(ts)
        while self.total and ts - self.total[0] > 600:
            self.total.popleft()
        while w and ts - w[0] > 600:
            w.popleft()
        if len(self.recent) > 3000:
            self.recent = {k: v for k, v in self.recent.items() if v and ts - v[-1] < 600}
        cool = int(self.c["SSH_FAIL_COOLDOWN_MIN"]) * 60
        if len(w) >= int(self.c["SSH_FAIL_PER_IP"]):
            self.burst("fail:" + ip, cool, ts, f"{len(w)} failed SSH attempts in 10 minutes from {ip}.\nLast username tried: {clean(user, 40)}")
        if len(self.total) >= int(self.c["SSH_FAIL_TOTAL"]):
            self.burst("fail:all", cool, ts, f"{len(self.total)} failed SSH attempts in 10 minutes from {sum(1 for v in self.recent.values() if v and ts - v[-1] < 600)} addresses.")

    def burst(self, key, cool, ts, body):
        t = self.db.get("cool", {})
        if ts - t.get(key, 0) < cool:
            return
        t = {k: v for k, v in t.items() if ts - v < cool}
        t[key] = ts
        self.db.put("cool", t)
        self.al.once("WARNING", "REPEATED FAILED SSH ATTEMPTS", body + "\n\nNo action was taken. Fail2Ban handles blocking where it is active.", "alert", key)
