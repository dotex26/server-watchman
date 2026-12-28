"""Shared helpers: configuration, state database, text cleaning, alert bookkeeping."""
import json, os, re, sqlite3, time
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
CONF = os.environ.get("WATCHMAN_CONF", "/etc/watchman/watchman.conf")
STATE = os.environ.get("WATCHMAN_STATE", "/var/lib/watchman")
PROBE = os.environ.get("WATCHMAN_PROBE", "/run/watchman-probe")

DEFAULTS = dict(
    SERVER_NAME="UNNAMED", SERVER_IP="", SERVER_ENV="unknown", DRY_RUN="1",
    SSH_ALERT_MODE="every", SSH_GROUP_MINUTES="15", SSH_QUIET_KEYS="", SSH_QUIET_HOURS="24",
    WORK_DAYS="0,1,2,3,4,5", WORK_START="09:00", WORK_END="21:00",
    SSH_FAIL_PER_IP="20", SSH_FAIL_TOTAL="150", SSH_FAIL_COOLDOWN_MIN="60",
    CPU_HIGH="85", MEM_HIGH="90", DISK_WARN="85", DISK_CRIT="95", INODE_HIGH="90",
    IOWAIT_HIGH="30", LOAD_FACTOR="1.5", SUSTAIN_MIN="5",
    HTTP_5XX_MIN="20", HTTP_5XX_PCT="20", HTTP_SPIKE_MIN="600", HTTP_SPIKE_FACTOR="5",
    CERT_WARN_DAYS="14", DB_CONN_PCT="80",
    SERVICES="ssh", CONTAINERS_IGNORE_RESTART="", PIDFILES="", HTTP_CHECKS="", CERT_HOSTS="",
    ACCESS_LOGS="", WATCH_FILES="", LOCKFILES="", EXTRA_PACKAGES="", DB_CHECK="0", DOCKER="0",
    KEEP_SAMPLES_DAYS="35", KEEP_EVENTS_DAYS="180", QUEUE_MAX="500", REPORT_DELAY="0", NVD_MAX="25", ACTIVITY="0",
)


def load_conf(path=None):
    c = dict(DEFAULTS)
    with open(path or CONF, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    return c


def secrets():
    """Token and chat ID. systemd hands them over as a credential file; they never appear in arguments."""
    d = os.environ.get("CREDENTIALS_DIRECTORY")
    path = os.path.join(d, "telegram") if d else os.environ.get("WATCHMAN_SECRETS", "/etc/watchman/secrets.env")
    s = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                s[k.strip()] = v.strip().strip('"')
    return s.get("TELEGRAM_BOT_TOKEN", ""), s.get("TELEGRAM_CHAT_ID", "")


def words(c, key):
    return c[key].split()


def pairs(c, key):
    return [w.split("=", 1) for w in words(c, key) if "=" in w]


def ist(ts=None, fmt="%d %b %Y %I:%M:%S %p IST"):
    return datetime.fromtimestamp(time.time() if ts is None else ts, IST).strftime(fmt)


def outside_hours(c, ts):
    d = datetime.fromtimestamp(ts, IST)
    if str(d.weekday()) not in c["WORK_DAYS"].split(","):
        return True
    return not (c["WORK_START"] <= d.strftime("%H:%M") < c["WORK_END"])


_SECRET = [
    (re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?(-----END [^-]*-----|$)", re.S), "[removed private key]"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}"), "[removed token]"),
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"), "[removed token]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.+/=~-]{8,}"), r"\1 [removed]"),
    (re.compile(r"(?i)([\w-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|authorization|cookie|session(?:id)?)[\w-]*)"
                r"(\"?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"), r"\1\2[removed]"),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "://[removed]@"),
]


def clean(s, limit=300):
    """Make untrusted text safe to send: no secrets, control or direction-changing characters."""
    s = str(s)
    for rx, rep in _SECRET:
        s = rx.sub(rep, s)
    s = "".join(ch if ch.isprintable() and not 0x202A <= ord(ch) <= 0x202E and not 0x2066 <= ord(ch) <= 0x2069
                else " " for ch in s)
    return s if len(s) <= limit else s[:limit - 1] + "…"


SCHEMA = """
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, sev TEXT, key TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ev_kind ON events(kind, ts);
CREATE TABLE IF NOT EXISTS incidents(key TEXT PRIMARY KEY, sev TEXT, title TEXT, opened REAL, last_alert REAL, known INTEGER);
CREATE TABLE IF NOT EXISTS samples(ts INTEGER PRIMARY KEY, cpu REAL, steal REAL, iowait REAL, mem REAL, avail INTEGER,
  swap REAL, l1 REAL, l5 REAL, l15 REAL, rd REAL, wr REAL, rx REAL, tx REAL, procs INTEGER, disk REAL, inode REAL, dbconn INTEGER);
CREATE TABLE IF NOT EXISTS web(ts INTEGER, app TEXT, req INTEGER, c4 INTEGER, c5 INTEGER, PRIMARY KEY(ts, app));
CREATE TABLE IF NOT EXISTS sshfail(ts INTEGER, ip TEXT, n INTEGER, root INTEGER, PRIMARY KEY(ts, ip));
CREATE TABLE IF NOT EXISTS seen(kind TEXT, val TEXT, first REAL, last REAL, PRIMARY KEY(kind, val));
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, ts REAL, prio INTEGER, kind TEXT, text TEXT, tries INTEGER DEFAULT 0,
  next REAL DEFAULT 0, state TEXT DEFAULT 'wait', done REAL, msgid INTEGER);
CREATE INDEX IF NOT EXISTS ob_state ON outbox(state, prio, id);
CREATE TABLE IF NOT EXISTS vulns(key TEXT PRIMARY KEY, app TEXT, eco TEXT, pkg TEXT, ver TEXT, vid TEXT, cve TEXT, sev TEXT,
  cvss REAL, affected TEXT, fixed TEXT, path TEXT, kev INTEGER, exploit INTEGER, url TEXT, title TEXT, dev INTEGER,
  first REAL, last REAL, gone REAL);
CREATE TABLE IF NOT EXISTS advisories(vid TEXT PRIMARY KEY, modified TEXT, doc TEXT);
"""


class DB:
    def __init__(self, path=None, maxq=500):
        os.makedirs(STATE, exist_ok=True)
        self.path = path or os.path.join(STATE, "state.db")
        self.c = sqlite3.connect(self.path, timeout=20, isolation_level=None,
                                 check_same_thread=False)
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA synchronous=NORMAL")
        self.c.executescript(SCHEMA)
        self.maxq = maxq

    def q(self, sql, *a):
        return self.c.execute(sql, a).fetchall()

    def one(self, sql, *a):
        r = self.c.execute(sql, a).fetchone()
        return r[0] if r else None

    def get(self, k, d=None):
        r = self.one("SELECT v FROM kv WHERE k=?", k)
        return d if r is None else json.loads(r)

    def put(self, k, v):
        self.q("INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, json.dumps(v))

    def event(self, kind, sev, key="", data=None, ts=None):
        self.q("INSERT INTO events(ts,kind,sev,key,data) VALUES(?,?,?,?,?)", ts or time.time(), kind, sev, key, json.dumps(data or {}))
        return self.one("SELECT last_insert_rowid()")

    def seen(self, kind, val, ts):
        """Record a value. Returns True the first time it appears."""
        new = self.one("SELECT 1 FROM seen WHERE kind=? AND val=?", kind, val) is None
        self.q("INSERT INTO seen VALUES(?,?,?,?) ON CONFLICT(kind,val) DO UPDATE SET last=excluded.last", kind, val, ts, ts)
        return new

    def send(self, text, prio=1, kind="alert"):
        """Queue a message. prio 0 = SSH/critical, 1 = warning, 2 = report."""
        self.q("INSERT INTO outbox(ts,prio,kind,text) VALUES(?,?,?,?)", time.time(), prio, kind, text)
        over = self.one("SELECT count(*) FROM outbox WHERE state='wait'") - self.maxq
        if over > 0:
            # Lowest priority goes first, oldest first.
            self.q("UPDATE outbox SET state='dropped', done=? WHERE id IN "
                   "(SELECT id FROM outbox WHERE state='wait' ORDER BY prio DESC, id LIMIT ?)", time.time(), over)


ICON = {"CRITICAL": "🚨", "WARNING": "⚠️", "INFO": "ℹ️", "OK": "✅"}


def place(c):
    """Which server this is: the first lines of every message."""
    return f"🖥 {c['SERVER_NAME']}\nServer IP: {c['SERVER_IP'] or 'not set'}\n\n"


def header(c, sev, title):
    return place(c) + f"{ICON.get(sev, '')} {sev} — {title}\n\nEnvironment: {c['SERVER_ENV'].upper()}\n"


class Alerts:
    """Opens and closes incidents so one problem gives one alert and one recovery message."""

    def __init__(self, c, db):
        self.c, self.db, self.baseline = c, db, False

    def open(self, key, sev, title, body, repeat_h=24):
        now = time.time()
        r = self.db.q("SELECT sev,last_alert,known FROM incidents WHERE key=?", key)
        if r:
            worse = r[0][0] == "WARNING" and sev == "CRITICAL"
            if not worse and (r[0][2] or now - r[0][1] < repeat_h * 3600):
                return False
            self.db.q("UPDATE incidents SET sev=?,last_alert=?,title=?,known=0 WHERE key=?", sev, now, title, key)
        else:
            self.db.q("INSERT INTO incidents VALUES(?,?,?,?,?,?)", key, sev, title, now, now, int(self.baseline))
            self.db.event("incident", sev, key, {"title": title})
            if self.baseline:
                return False
        self.db.send(header(self.c, sev, title) + f"Time: {ist(now)}\n\n{body}", 0 if sev == "CRITICAL" else 1)
        return True

    def close(self, key, note=""):
        r = self.db.q("SELECT title,opened FROM incidents WHERE key=?", key)
        if not r:
            return
        self.db.q("DELETE FROM incidents WHERE key=?", key)
        mins = int((time.time() - r[0][1]) / 60)
        self.db.event("recovered", "OK", key, {"title": r[0][0], "minutes": mins})
        self.db.send(header(self.c, "OK", "RECOVERED: " + r[0][0]) + f"Time: {ist()}\nLasted: {mins} min\n{note}".rstrip(), 1)

    def once(self, sev, title, body, kind="change", key=""):
        self.db.event(kind, sev, key, {"title": title})
        if not self.baseline:
            self.db.send(header(self.c, sev, title) + f"Time: {ist()}\n\n{body}", 0 if sev == "CRITICAL" else 1)
