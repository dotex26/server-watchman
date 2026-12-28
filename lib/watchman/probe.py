"""Runs as root for about a second each minute. Only reads. Has no network access and never sees the Telegram token.
Results go to /run/watchman-probe/latest.json for the unprivileged process."""
import base64, glob, hashlib, http.client, json, os, pwd, grp, re, socket, subprocess, sys, time
from .common import PROBE, load_conf, words, pairs, clean

PSTATE = os.environ.get("WATCHMAN_PSTATE", "/var/lib/watchman-probe/state.json")
MAXREAD = 4 << 20


def read(p, d=""):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return d


def write(path, obj, mode=0o640):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f)
        f.flush(); os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def run(*a, timeout=10):
    try:
        return subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def cores():
    n = len(os.sched_getaffinity(0))
    q = read("/sys/fs/cgroup/cpu.max").split()
    return min(n, int(q[0]) / int(q[1])) if len(q) == 2 and q[0] != "max" else n


def system():
    cpu = [int(x) for x in read("/proc/stat").split("\n", 1)[0].split()[1:9]]
    mem = {k: int(v.split()[0]) for k, v in (l.split(":", 1) for l in read("/proc/meminfo").splitlines() if ":" in l)}
    rd = wr = rx = tx = 0
    for l in read("/proc/diskstats").splitlines():
        p = l.split()
        if re.fullmatch(r"(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+)", p[2]):
            rd += int(p[5]) * 512; wr += int(p[9]) * 512
    for l in read("/proc/net/dev").splitlines()[2:]:
        n, v = l.split(":", 1)
        if not re.match(r"\s*(lo|docker|br-|veth|virbr)", n):
            v = v.split(); rx += int(v[0]); tx += int(v[8])
    fs, done = [], set()
    for l in read("/proc/mounts").splitlines():
        dev, mnt, typ = l.split()[:3]
        if typ in ("ext4", "ext3", "xfs", "btrfs", "zfs") and dev not in done:
            done.add(dev)
            try:
                s = os.statvfs(mnt)
            except OSError:
                continue
            used = s.f_blocks - s.f_bfree
            fs.append([mnt, round(100 * used / max(1, used + s.f_bavail), 1),
                       round(100 * (s.f_files - s.f_ffree) / s.f_files, 1) if s.f_files else 0, s.f_bavail * s.f_frsize])
    return dict(cpu=cpu, mem=[mem.get(k, 0) for k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")],
                load=[float(x) for x in read("/proc/loadavg", "0 0 0").split()[:3]], io=[rd, wr], net=[rx, tx], fs=fs, cores=cores(),
                up=float(read("/proc/uptime", "0").split()[0]), boot=read("/proc/sys/kernel/random/boot_id").strip())


def procs(old):
    """Top processes by CPU since the last run. Names only: command lines can contain passwords."""
    now, out = {}, []
    for d in os.listdir("/proc"):
        if d.isdigit():
            s = read(f"/proc/{d}/stat")
            i = s.rfind(")")
            if i > 0:
                f = s[i + 2:].split()
                now[d + "/" + f[19]] = [int(f[11]) + int(f[12]), int(f[21]) * 4 // 1024, s[s.find("(") + 1:i][:24]]
    for k, (t, mb, n) in now.items():
        out.append([t - old.get(k, t), mb, n])
    return {k: v[0] for k, v in now.items()}, sorted(out, reverse=True)[:5], sorted(out, key=lambda x: -x[1])[:5]


def services(names):
    r = {}
    if names:
        for blk in run("systemctl", "show", *names, "-p", "Id,LoadState,ActiveState,SubState,NRestarts,ActiveEnterTimestamp").strip().split("\n\n"):
            d = dict(l.split("=", 1) for l in blk.splitlines() if "=" in l)
            if d.get("Id"):
                r[d["Id"]] = [d.get("LoadState"), d.get("ActiveState"), int(d.get("NRestarts") or 0), d.get("ActiveEnterTimestamp")]
    failed = [l.split()[0] for l in run("systemctl", "list-units", "--failed", "--no-legend", "--plain").splitlines() if l.split()]
    return r, failed


def pidfiles(c):
    r = {}
    for name, path in pairs(c, "PIDFILES"):
        pid = read(path).strip()
        s = read(f"/proc/{pid}/stat") if pid.isdigit() else ""
        r[name] = pid + "/" + s[s.rfind(")") + 2:].split()[19] if s else None
    return r


class Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=8); self.p = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.settimeout(8); self.sock.connect(self.p)


def docker():
    """Read-only GET requests to the local Docker socket."""
    def get(u):
        h = Unix("/var/run/docker.sock")
        try:
            h.request("GET", u); return json.loads(h.getresponse().read())
        finally:
            h.close()
    r = {}
    try:
        for x in get("/containers/json?all=1"):
            s = get(f"/containers/{x['Id']}/json")
            st = s["State"]
            r[s["Name"].lstrip("/")] = [st["Status"], st.get("Health", {}).get("Status", ""), st["StartedAt"], s.get("RestartCount", 0),
                                        bool(st.get("OOMKilled")), st.get("ExitCode", 0)]
    except Exception as e:
        return {"error": type(e).__name__}
    return r


STD = re.compile(r'" (\d{3}) (?:\d+|-)')
NPM = re.compile(r"\] (?:- )?(?:(?:\d{3}|-) )?(\d{3}) - [A-Z]")


def tail(path, st):
    """New bytes since last time. Copes with rotation and truncation; never reads more than MAXREAD."""
    try:
        s = os.stat(path)
        ino, pos = st.get(path, [None, None])
        if ino is None:
            pos = s.st_size          # first sight: start at the end, no history
        elif ino != s.st_ino or pos > s.st_size:
            pos = 0
        if s.st_size - pos > MAXREAD:
            pos = s.st_size - MAXREAD
        with open(path, "rb") as f:
            f.seek(pos); b = f.read(MAXREAD)
        cut = b.rfind(b"\n") + 1
        st[path] = [s.st_ino, pos + cut]
        return b[:cut].decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def weblogs(c, st):
    r = {}
    for name, pat in pairs(c, "ACCESS_LOGS"):
        t = r.setdefault(name, [0, 0, 0])
        for p in glob.glob(pat)[:60]:
            for l in tail(p, st):
                m = STD.search(l) or NPM.search(l)
                if m:
                    t[0] += 1; t[1] += m[1][0] == "4"; t[2] += m[1][0] == "5"
    return r


BAN = re.compile(r"NOTICE\s+\[([^\]]+)\] (Ban|Unban|Restore Ban) (\S+)")


def fail2ban(st, every):
    ev = [[m[1], m[2], m[3]] for m in map(BAN.search, tail("/var/log/fail2ban.log", st)) if m]
    now = time.time()
    f = st.get("_f2b", {"t": 0, "j": {}})
    if every and now - f["t"] > 1740 and os.path.exists("/usr/bin/fail2ban-client"):
        j = {}
        for n in run("fail2ban-client", "status").partition("Jail list:")[2].replace(",", " ").split():
            o = run("fail2ban-client", "status", n)
            j[n] = [int((re.search(k + r":\s*(\d+)", o) or [0, 0])[1]) for k in ("Total failed", "Currently banned", "Total banned")]
        st["_f2b"] = f = {"t": now, "j": j}
    return dict(events=ev, jails=f["j"], installed=os.path.exists("/usr/bin/fail2ban-client"))


def fp(line):
    for w in line.split():
        if w.startswith("AAAA"):
            try:
                return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(w)).digest()).decode().rstrip("=")
            except ValueError:
                pass


def digest(p):
    try:
        with open(p, "rb") as f:
            return hashlib.sha256(f.read(MAXREAD)).hexdigest()[:16]
    except OSError:
        return None


def security(c):
    keys = {}
    for u in pwd.getpwall():
        for n in ("authorized_keys", "authorized_keys2"):
            p = os.path.join(u.pw_dir, ".ssh", n)
            for l in read(p).splitlines():
                f = None if l.lstrip().startswith("#") else fp(l)
                if f:
                    keys[u.pw_name + " " + f] = clean(l.split()[-1], 60) if not l.split()[-1].startswith("AAAA") else ""
    priv = {u.pw_name for u in pwd.getpwall() if u.pw_uid == 0}
    for g in ("sudo", "admin", "wheel", "docker", "adm", "lxd"):
        try:
            gr = grp.getgrnam(g)
        except KeyError:
            continue
        if g != "adm":
            priv |= set(gr.gr_mem) | {u.pw_name for u in pwd.getpwall() if u.pw_gid == gr.gr_gid}
    ssh = ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))
    sudo = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    f2b = sorted(set(glob.glob("/etc/fail2ban/*.local") + glob.glob("/etc/fail2ban/*.conf") + glob.glob("/etc/fail2ban/jail.d/*")))
    app = [p for w in words(c, "WATCH_FILES") for p in sorted(glob.glob(w))[:100]]
    return dict(keys=keys, priv=sorted(priv), **{n: {p: digest(p) for p in l} for n, l in (("ssh", ssh), ("sudo", sudo), ("f2b", f2b), ("app", app))})


def database(c):
    if c["DB_CHECK"] != "1":
        return None
    o = run("mysql", "--no-defaults", "--connect-timeout=5", "-N", "-B", "-e", "SELECT @@max_connections; "
            "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Max_used_connections')", timeout=9).split()
    try:
        d = dict(zip(o[1::2], o[2::2]))
        return [int(o[0]), int(d["Threads_connected"]), int(d["Max_used_connections"])]
    except (IndexError, KeyError, ValueError):
        return "error"


def main():
    c = load_conf()
    try:
        st = json.loads(read(PSTATE, "{}"))
    except ValueError:
        st = {}
    had_state = bool(st)
    try:
        cycle(c, st)
    except Exception as e:
        if not had_state:
            raise
        # A damaged state file must not stop monitoring: start again without it.
        print(f"probe state was unusable ({type(e).__name__}); starting fresh", file=sys.stderr)
        cycle(c, {})


def cycle(c, st):
    t0 = time.time()
    old = st.pop("_procs", {})
    now, topc, topm = procs(old)
    svc, failed = services(words(c, "SERVICES"))
    out = dict(ts=t0, sys=system(), topcpu=topc, topmem=topm, procs=len(now), services=svc, failed=failed, pids=pidfiles(c),
               docker=docker() if c["DOCKER"] == "1" else None, web=weblogs(c, st), f2b=fail2ban(st, True), sec=security(c), db=database(c))
    out["took"] = round(time.time() - t0, 2)
    st["_procs"] = now
    # Unread results are kept so that a listener restart does not lose bans or request counts.
    spool = os.path.join(PROBE, f"p-{int(t0)}.json")
    write(spool, out)
    for p in sorted(glob.glob(os.path.join(PROBE, "p-*.json")))[:-60]:
        os.unlink(p)
    write(PSTATE, st, 0o600)


def dep_paths(pk):
    """Shortest route from the project to each installed package, following npm's lookup rules."""
    seen, todo = {"": []}, [""]
    while todo:
        k = todo.pop(0)
        e = pk.get(k, {})
        d = dict(e.get("dependencies", {}), **e.get("optionalDependencies", {}), **(e.get("devDependencies", {}) if not k else {}))
        for n in d:
            b = k
            while True:
                p = (b + "/" if b else "") + "node_modules/" + n
                if p in pk or not b:
                    break
                b = b.rpartition("/node_modules/")[0] if "/node_modules/" in b else ""
            if p in pk and p not in seen:
                seen[p] = seen[k] + [n]; todo.append(p)
    return seen


def inventory():
    """Daily list of installed packages: names and versions only."""
    c = load_conf()
    osr = dict(l.replace('"', "").split("=", 1) for l in read("/etc/os-release").splitlines() if "=" in l)
    items, notes = [], []
    seen = set()
    for l in run("dpkg-query", "-W", "-f", "${db:Status-Status}|${source:Package}|${source:Version}\\n", timeout=60).splitlines():
        p = l.split("|")
        if len(p) == 3 and p[0] == "installed" and (p[1], p[2]) not in seen:
            seen.add((p[1], p[2])); items.append(dict(app="system", eco="os", name=p[1], ver=p[2], path="", dev=0))
    for app, pat in pairs(c, "LOCKFILES"):
        fs = sorted(glob.glob(pat), key=lambda p: os.stat(p).st_mtime)
        if not fs:
            notes.append(f"{app}: lockfile not found"); continue
        try:
            with open(fs[-1], encoding="utf-8") as f:
                j = json.load(f)
        except (OSError, ValueError):
            notes.append(f"{app}: lockfile unreadable"); continue
        if fs[-1].endswith("composer.lock"):
            for dev, k in ((0, "packages"), (1, "packages-dev")):
                items += [dict(app=app, eco="Packagist", name=x["name"], ver=x["version"].lstrip("v"), path="", dev=dev) for x in j.get(k, [])]
        else:
            pk = j.get("packages", {})
            paths = dep_paths(pk)
            for k, v in pk.items():
                if "node_modules/" in k and v.get("version") and not v.get("link"):
                    items.append(dict(app=app, eco="npm", name=v.get("name") or k.rpartition("node_modules/")[2], ver=v["version"],
                                      path=" > ".join(paths.get(k, [])), dev=int(bool(v.get("dev")))))
    for w in words(c, "EXTRA_PACKAGES"):        # app:ecosystem:name@version
        app, eco, nv = w.split(":", 2)
        n, _, v = nv.rpartition("@")
        items.append(dict(app=app, eco=eco, name=n, ver=v, path="", dev=0))
    comp = {n: clean(run(*a).strip().split("\n")[0], 80) for n, a in dict(node=("node", "-v"), nginx=("dpkg-query", "-W", "-f", "${Version}", "nginx"),
            mariadb=("mariadbd", "--version"), openssl=("openssl", "version"), openssh=("dpkg-query", "-W", "-f", "${Version}", "openssh-server"),
            phpmyadmin=("dpkg-query", "-W", "-f", "${Version}", "phpmyadmin")).items()}
    eol = ""
    for l in read("/usr/share/distro-info/ubuntu.csv").splitlines()[1:]:
        p = l.split(",")
        if p[0].split()[0] == osr.get("VERSION_ID") and len(p) > 5:
            eol = p[5]
    write(os.path.join(PROBE, "inventory.json"), dict(ts=time.time(), os=osr.get("ID", ""), release=osr.get("VERSION_ID", ""),
          lts="LTS" in osr.get("VERSION", ""), eol=eol, kernel=os.uname().release, reboot=os.path.exists("/var/run/reboot-required"),
          components=comp, items=items, notes=notes))


if __name__ == "__main__":
    inventory() if sys.argv[1:] == ["inventory"] else main()
