"""Answers /activity in the Telegram group: who logged in by SSH and which commands they started.

Nothing is read until somebody asks. The source is the Linux audit log, which auditd writes."""
import glob, ipaddress, json, os, random, re, time, urllib.error, urllib.request
from .common import DB, clean, ist, place
from .telegram import API

AUDIT = os.environ.get("WATCHMAN_AUDIT", "/var/log/audit/audit.log")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "rbash"}
STARTUP = {"groups", "lesspipe", "dircolors", "mesg", "locale-check", "clear_console", "50-motd-news", "update-motd-updates-available"}
ROUTINE = {"ls", "cat", "grep", "egrep", "zgrep", "ps", "df", "du", "free", "uptime", "head", "tail", "less", "more", "wc", "sort", "uniq", "awk", "sed",
           "cut", "tr", "date", "id", "whoami", "hostname", "uname", "stat", "file", "which", "find", "sleep", "clear", "tput", "readlink", "dirname", "basename",
           "top", "htop", "ss", "netstat", "ip", "env", "printf", "echo", "true", "test", "[", "nproc", "w", "who", "last", "seq", "paste", "xargs", "tee", "column"}
HEAD = re.compile(rb"^type=(\w+) msg=audit\((\d+)\.\d+:(\d+)\): ?(.*)")
FIELD = re.compile(rb'(?:^|[ \'])(\w+)=("[^"]*"|\S+)')
ARG = re.compile(rb'\ba(\d+)(?:\[\d+\])?=("[^"]*"|\S+)')
NAMED = re.compile(r"(?i)^--?[\w-]*(pass|passwd|password|passin|passout|pwd|secret|token|api-?key|credential)[\w-]*$")
DBTOOLS = re.compile(r"^(mysql|mariadb)[\w-]*$")
TEXT = [
    (re.compile(r"(?i)\b((?:mysql|mariadb)[\w-]*\b[^|;&\n]*?\s-p)(?!\s)('[^']*'|\"[^\"]*\"|\S+)"), r"\1[removed]"),
    (re.compile(r"(?i)\b(sshpass\s+-p\s*)('[^']*'|\"[^\"]*\"|\S+)"), r"\1[removed]"),
    (re.compile(r"(?i)\b((?:curl|wget)\b[^|;&\n]*?\s(?:-u|--user|--proxy-user)[ =]?)('[^']*'|\"[^\"]*\"|\S+)"), r"\1[removed]"),
    (re.compile(r"(?i)\b(redis-cli\b[^|;&\n]*?\s-a\s*)('[^']*'|\"[^\"]*\"|\S+)"), r"\1[removed]"),
    (re.compile(r"(?i)(\s--?[\w-]*(?:pass|pwd|secret|token|api-?key|credential)[\w-]*\s+)('[^']*'|\"[^\"]*\"|[^\s-]\S*)"), r"\1[removed]"),
    (re.compile(r"(?i)\b(identified\s+(?:by|with\s+\S+\s+(?:by|as|using))(?:\s+password)?|password\s*\()\s*('[^']*'?|\"[^\"]*\"?|\S+)"), r"\1 [removed]"),
]


def dec(v):
    if v[:1] == b'"':
        return v[1:-1].decode("utf-8", "replace")
    try:
        return bytes.fromhex(v.decode()).decode("utf-8", "replace")     # auditd writes unusual text as hex
    except ValueError:
        return v.decode("utf-8", "replace")


def show(argv, limit=160):
    """One command as text, with anything that looks like a password taken out before it is shortened."""
    prog = os.path.basename(argv[0]) if argv else "?"
    if any(re.search(r"\b(chpasswd|htpasswd|mkpasswd)\b", a) for a in argv):
        return clean(prog, 40) + " … [hidden: sets a password]"
    out, hide = [prog], False
    for a in argv[1:]:
        if hide and not a.startswith("-"):
            a = "[removed]"
        hide = bool(NAMED.match(a)) or (prog == "sshpass" and a == "-p") or (prog == "redis-cli" and a == "-a") or (prog in ("curl", "wget") and a in ("-u", "-U", "--user", "--proxy-user"))
        if DBTOOLS.match(prog) and re.match(r"-p.", a) or prog == "sshpass" and re.match(r"-p.", a):
            a = "-p[removed]"
        elif prog == "curl" and re.match(r"-u.", a):
            a = "-u[removed]"
        out.append(a)
    s = " ".join(out)
    for rx, rep in TEXT:
        s = rx.sub(rep, s)
    return clean(re.sub(r"\s+", " ", clean(s, 100000)), limit)


def interactive(argv):
    """A shell that waits for commands (typed or piped in), as opposed to one that runs a script."""
    if os.path.basename(argv[0]).lstrip("-") not in SHELLS:
        return False
    for a in argv[1:]:
        if a == "-s":
            return True
        if a in ("-c", "-lc", "-ic") or re.match(r"^-\w*c$", a) or not a.startswith("-"):
            return False
    return True


def lines(since):
    fs = []
    for p in glob.glob(AUDIT + "*"):
        try:
            m = os.stat(p).st_mtime
        except OSError:
            continue
        if m >= since and not p.endswith(".gz"):
            fs.append((m, p))
    for _, p in sorted(fs):
        try:
            with open(p, "rb") as f:
                yield from f
        except FileNotFoundError:       # rotated meanwhile
            continue


def scan(since, want=None):
    """Sessions with something in the period. With `want`, only that session, including its commands."""
    mark = b" ses=%d " % want if want else b" ses="
    if not os.access(AUDIT, os.R_OK):
        return None
    S, other, wait = {}, set(), {}

    def sess(n, t):
        return S.setdefault(n, dict(id=n, user="", ip="", pid=0, start=None, end=None, last=t, n=0, total=0, sftp=False, top=set(), ssh=set(), cwd={}, cmds=[], skip=set()))
    for l in lines(since):
        k = l[5:9]
        if k == b"EXEC":
            if not wait:
                continue
        elif k not in (b"SYSC", b"USER", b"CRED") or mark not in l:
            continue
        m = HEAD.match(l)
        if not m:
            continue
        typ, t, ser, rest = m[1], int(m[2]), m[3], m[4]
        if typ == b"SYSCALL":
            if b"success=yes" not in rest or b"ses=4294967295 " in rest:
                continue
            f = dict(FIELD.findall(rest.split(b"\x1d")[0]))
            n = int(f.get(b"ses", b"0"))
            if n and n not in other:
                if len(wait) > 4000:
                    wait.clear()
                wait[ser] = (n, int(f[b"pid"]), int(f[b"ppid"]))
        elif typ == b"EXECVE":
            w = wait.pop(ser, None)
            if not w or w[0] in other:
                continue
            n, pid, ppid = w
            s = sess(n, t)
            args = {}
            for i, v in ARG.findall(rest):
                args[int(i)] = args.get(int(i), "") + dec(v)
            argv = [args[i] for i in sorted(args)]
            if not argv:
                continue
            s["last"] = t
            prog = os.path.basename(argv[0])
            if any("update-motd.d" in a for a in argv):     # the login greeting
                s["skip"].add(pid); continue
            if ppid in s["skip"] or pid in s["skip"]:
                s["skip"].add(pid); continue
            if t >= since:
                s["total"] += 1
            if prog == "sftp-server":
                s["sftp"] = True
            shell = interactive(argv)
            first = ppid in s["ssh"] or pid in s["ssh"]     # started by sshd itself
            s["ssh"].discard(pid)       # from here on this process is the user's program, not sshd
            if shell:
                s["top"].add(pid); continue
            if pid in s["cwd"] or not (first or ppid in s["top"]) or prog in STARTUP:
                continue
            s["cwd"][pid] = 1       # a program that replaces itself is still one command
            if len(s["cwd"]) > 20000:
                s["cwd"].clear()
            if len(argv) == 3 and prog in SHELLS and argv[1] == "-c":
                argv = None if argv[2].strip() in ("bash -s", "bash", "sh -s") else ["", argv[2]]
            if argv and t >= since:
                s["n"] += 1
                if want == n:
                    s["cmds"].append((t, script(argv[1]) if argv[0] == "" else show(argv), prog if argv[0] else argv[1].split(" ")[0]))
                    if len(s["cmds"]) > 5000:
                        del s["cmds"][:1000]
        elif typ in (b"USER_START", b"USER_END", b"CRED_ACQ"):
            f = {a.decode(): v.strip(b"'\"").decode("utf-8", "replace") for a, v in FIELD.findall(rest.split(b"\x1d")[0])}
            n = int(f.get("ses", 0) or 0)
            exe = os.path.basename(f.get("exe", ""))
            if not n or n == 4294967295 or n in other:
                continue
            if not exe.startswith("sshd"):
                if typ == b"USER_START" and n not in S and exe not in ("sudo", "su"):
                    other.add(n)        # cron and other scheduled jobs
                continue
            s = sess(n, t)
            if typ != b"USER_END":
                s["ssh"].add(int(f["pid"]))
            if typ == b"CRED_ACQ":
                continue
            if typ == b"USER_START":
                s.update(pid=int(f["pid"]), start=t, user=f.get("acct", ""), ip=f.get("addr", ""))
                s["last"] = t
            elif int(f["pid"]) == s["pid"] or not s["pid"]:
                s.update(end=t, last=t, user=s["user"] or f.get("acct", ""), ip=s["ip"] or f.get("addr", ""))
    return [s for s in S.values() if s["id"] not in other and s["last"] >= since and (s["start"] or s["n"] or want)]


def script(text):
    """Commands given to `ssh host "…"`."""
    if re.search(r"\b(chpasswd|htpasswd|mkpasswd)\b", text):
        return "… [hidden: sets a password]"
    text = " " + text
    for rx, rep in TEXT:
        text = rx.sub(rep, text)
    return clean(re.sub(r"\s+", " ", clean(text, 100000)).strip(), 400)


def label(db, s):
    """Name of the key used, from the alert history and the allowed keys."""
    if not s["start"]:
        return ""
    for d, in db.q("SELECT data FROM events WHERE kind='ssh_ok' AND key=? AND ts BETWEEN ? AND ? ORDER BY abs(ts-?) LIMIT 1", s["ip"], s["start"] - 8, s["start"] + 3, s["start"]):
        d = json.loads(d)
        if not d["fp"]:
            return "password login" if d["method"] == "password" else d["method"]
        name = (db.get("sec") or {}).get("keys", {}).get(d["user"] + " " + d["fp"], "")
        return clean(name, 40) + " …" + d["fp"][-6:] if name else d["fp"][:7] + "…" + d["fp"][-6:]
    return ""


def tag(c):
    return next((ch for ch in c["SERVER_NAME"].upper() if ch.isascii() and ch.isalpha()), "S")


def span(s):
    a = ist(s["start"], "%d %b %I:%M %p") if s["start"] else "started earlier"
    if s["end"]:
        mins = (s["end"] - (s["start"] or s["end"])) // 60
        return f"{a} to {ist(s['end'], '%I:%M %p')}" + (f" ({mins} min)" if s["start"] and mins else " (under 1 min)" if s["start"] else "")
    return a + ", still connected or not closed cleanly"


def listing(c, db, hours, ip=None):
    since = time.time() - hours * 3600
    head = place(c) + f"👣 SSH ACTIVITY, last {hours} hours\n\n"
    S = scan(since)
    if S is None:
        return head + "Command recording is not available on this server."
    if ip:
        S = [s for s in S if s["ip"] == ip]
    if not S:
        return head + ("No SSH sessions" + (f" from {ip}" if ip else "") + " in this period.")
    G = {}
    for s in S:
        G.setdefault((s["user"] or "unknown", s["ip"] or "address not recorded"), []).append(s)
    out = []
    order = sorted(G.items(), key=lambda g: -max(x["last"] for x in g[1]))
    for (user, addr), ss in order[:10]:
        ss.sort(key=lambda s: -s["last"])
        key = ", ".join(sorted({label(db, s) for s in ss} - {""})[:3])
        everything, ss = ss, [s for s in ss if s["n"] or s["sftp"]]
        out.append(f"👤 {clean(user, 40)} from {clean(addr, 60)}\n" + (f"Key: {key}\n" if key else "") + f"Sessions: {len(everything)} | Commands: {sum(s['n'] for s in ss)}")
        for s in ss[:10 if ip else 4]:
            out[-1] += f"\n• {span(s)}: {s['n']} command{'s' * (s['n'] != 1)}{', file transfer' if s['sftp'] else ''}\n  /did_{tag(c)}{s['id']}"
        if len(ss) > (10 if ip else 4):
            out[-1] += f"\n• and {len(ss) - (10 if ip else 4)} older" + ("" if ip or not s["ip"] else f": /activity {addr}")
    if len(order) > 10:
        out.append(f"and {len(order) - 10} more people or addresses")
    n = sum(1 for t, k in db.q("SELECT ts,key FROM events WHERE kind='ssh_ok' AND ts>?", since) if (not ip or k == ip) and not any(s["ip"] == k and s["start"] and abs(s["start"] - t) < 9 for s in S))
    if n:
        out.append(f"⚠️ {n} login(s) in this period have no command recording.")
    return head + "\n\n".join(out) + "\n\nTap a /did_ link to see the commands."


def detail(c, db, n):
    head = place(c) + "👣 WHAT THIS USER DID\n\n"
    S = scan(time.time() - 14 * 86400, n)
    if S is None:
        return head + "Command recording is not available on this server."
    s = next((s for s in S if s["id"] == n), None)
    if not s:
        return head + "This session is no longer in the recording."
    key = label(db, s)
    head += (f"Session: {n}\nUser: {clean(s['user'] or 'unknown', 40)}\nSource IP: {clean(s['ip'] or 'not recorded', 60)}\n" + (f"Key: {key}\n" if key else "")
             + f"Connected: {span(s)}\nCommands: {s['n']} (programs started in total: {s['total']})\n" + ("📁 File transfer (SFTP) used; file names are not recorded\n" if s["sftp"] else "") + "\n")
    rows = []
    for t, text, prog in s["cmds"]:
        if rows and rows[-1][1] == text:
            rows[-1][3] += 1
        else:
            rows.append([t, text, prog, 1])
    note = ""
    if len(rows) > 50:
        keep = [r for r in rows if r[2] not in ROUTINE]
        cut = (keep if len(keep) >= 10 else rows)[-50:]
        note = f"\n\nShowing {len(cut)} of {len(rows)} lines; routine look-up commands and older ones are left out."
        rows = cut
    if not rows:
        return head + "No commands recorded."
    return head + "\n".join(f"{ist(r[0], '%I:%M:%S %p')}  {r[1]}" + (f"  ×{r[3]}" if r[3] > 1 else "") for r in rows) + note


def answer(c, db, text):
    """Reply to one group message, or None if it is not for this server."""
    w = text.split()
    cmd = w[0].split("@")[0].lower() if w else ""
    m = re.match(r"^/did_([a-z])(\d{1,10})$", cmd)
    if m:
        return detail(c, db, int(m[2])) if m[1] == tag(c).lower() else None
    if cmd != "/activity":
        return None
    hours, ip = 24, None
    for a in w[1:6]:
        d = re.match(r"^(\d{1,3})([hd])$", a.lower())
        if d:
            hours = max(1, min(168, int(d[1]) * (24 if d[2] == "d" else 1))); continue
        try:
            ip = str(ipaddress.ip_address(a)); continue
        except ValueError:
            pass
        if a.lower() not in c["SERVER_NAME"].lower():
            return None
    return listing(c, db, hours, ip)


def updates(token):
    # Every server reads the same bot. A negative offset leaves the messages in place for the others.
    req = urllib.request.Request(f"{API}/bot{token}/getUpdates?offset=-30&timeout=0&allowed_updates=%5B%22message%22%5D", headers={"User-Agent": "watchman"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read(1 << 21))["result"]


def poll(c, db, creds, times):
    chat = str(db.get("moved:" + str(creds[1]), creds[1]))
    last = db.get("tg_update")
    new = [u for u in updates(creds[0]) if last is None or u["update_id"] > last]
    if last is None:
        db.put("tg_update", max([u["update_id"] for u in new], default=0)); return
    for u in sorted(new, key=lambda u: u["update_id"]):
        db.put("tg_update", u["update_id"])
        m = u.get("message") or {}
        if str((m.get("chat") or {}).get("id")) != chat or time.time() - m.get("date", 0) > 600:
            continue        # only the alert group is answered, and never an old question
        text = str(m.get("text", ""))
        if not text.startswith("/"):
            continue
        times[:] = [t for t in times if time.time() - t < 60]
        if len(times) >= 6:
            continue
        r = answer(c, db, text)
        if r:
            times.append(time.time())
            db.event("asked", "INFO", clean(text, 60), {"by": clean((m.get("from") or {}).get("first_name", ""), 40)})
            db.send(r, 0, "reply")


def listen(c, creds, stop, log):
    db, times, bad = DB(maxq=int(c["QUEUE_MAX"])), [], 0
    while not stop.is_set():
        try:
            poll(c, db, creds, times); bad = 0
        except Exception as e:      # 409 only means another server asked at the same moment
            if getattr(e, "code", 0) != 409:
                bad += 1
                if bad == 5:
                    log("cannot read group commands:", type(e).__name__)
        stop.wait(random.uniform(5, 8) if not bad else min(600, 10 * 2 ** min(bad, 6)))
