"""Daily (rolling 24 hours) and weekly (rolling 7 days) reports."""
import json, time
from .common import DB, clean, ist, load_conf, place
from .vuln import RANK


def n(x, d=1):
    return "no data" if x is None else f"{x:.{d}f}"


def size(b):
    return f"{b / 2**30:.1f} GB" if b >= 2**30 else f"{b / 2**20:.0f} MB"


def up(s):
    return "unknown" if s is None else f"{int(s // 86400)}d {int(s % 86400 // 3600)}h"


def build(c, db, days=1, now=None):
    now = now or time.time()
    a = now - days * 86400
    q, one = db.q, db.one
    cnt = lambda k: one("SELECT count(*) FROM events WHERE kind=? AND ts>? AND ts<=?", k, a, now)
    o, todo, gaps = [], [], []
    installed = db.get("installed") or now
    S = q("SELECT count(*),avg(cpu),max(cpu),avg(l1),max(l1),avg(mem),max(mem),max(disk),max(iowait),max(swap),max(steal),min(avail),max(inode),max(dbconn),avg(procs) FROM samples WHERE ts>? AND ts<=?", a, now)[0]
    peak = lambda col: (lambda r: ist(r[0][0], "%d %b %I:%M %p") if r else "")(q(f"SELECT ts FROM samples WHERE ts>? AND ts<=? ORDER BY {col} DESC LIMIT 1", a, now))
    cover = min(100, 100 * S[0] / max(1, (now - max(a, installed)) / 60))
    if installed > a + 600:
        gaps.append(f"Monitoring started {ist(installed, '%d %b %I:%M %p')}; earlier hours are not included")
    if cover < 95:
        gaps.append(f"Resource readings cover {cover:.0f}% of the period")
    stale = now - (db.get("last_probe") or 0) > 300
    kind = "WEEKLY" if days > 1 else "DAILY"
    o.append(f"Period: {ist(a, '%d %b %I:%M %p')} to {ist(now, '%d %b %I:%M %p IST')} (rolling {days * 24} hours)\nUptime: {up(db.get('up'))}\nMonitoring: {'PROBLEM: no recent readings' if stale else 'working'}")
    spikes = one("SELECT count(*) FROM events WHERE kind='incident' AND ts>? AND ts<=? AND key IN('cpu','mem','load','spike','iowait')", a, now)
    if S[0]:
        # Network and disk totals: rate times one-minute spacing, so they are close estimates.
        io = q("SELECT sum(rx)*60,sum(tx)*60,sum(rd)*60,sum(wr)*60 FROM samples WHERE ts>? AND ts<=?", a, now)[0]
        prev = q("SELECT avg(cpu),avg(mem),avg(l1),count(*) FROM samples WHERE ts>? AND ts<=?", a - days * 86400, a)[0]
        cmp_ = f"\nPrevious period average: CPU {n(prev[0])}%, memory {n(prev[1])}%, load {n(prev[2], 2)}" if prev[3] > 60 else ""
        fs = "\n".join(f"Disk {m}: {u}% full, {size(f)} free; files {i}%" for m, u, i, f in db.get("fs", []))
        o.append(f"PERFORMANCE\nCPU: avg {n(S[1])}%, peak {n(S[2])}% at {peak('cpu')}\nLoad: avg {n(S[3], 2)}, peak {n(S[4], 2)} ({db.get('cores', 0):g} cores)\n"
                 f"Memory: avg {n(S[5])}%, peak {n(S[6])}%; lowest free {S[11]} MB\nSwap peak: {n(S[9])}% | Disk wait peak: {n(S[8])}% | CPU steal peak: {n(S[10])}%\n{fs}\n"
                 f"Network: {size(io[0])} in, {size(io[1])} out | Disk: {size(io[2])} read, {size(io[3])} written\nAbnormal spikes: {spikes} | Out of memory: {cnt('oom')} | Reboots: {cnt('reboot')}{cmp_}")
    else:
        o.append("PERFORMANCE\nNo readings were recorded in this period.")
    if days > 1 and S[0]:
        rec = q("SELECT key,count(*) FROM events WHERE kind='incident' AND ts>? AND key IN('cpu','mem','load','spike','iowait') GROUP BY key HAVING count(*)>1", a)
        o.append("CAPACITY\n" + "\n".join(([f"Repeated {k} alerts: {m}" for k, m in rec] or ["No repeated resource spikes"]) +
                 (["Consider more memory: peak use was above 85%"] if (S[6] or 0) > 85 else []) + (["Consider more CPU: average use was above 60%"] if (S[1] or 0) > 60 else [])
                 + (["Free or add disk space"] if (S[7] or 0) >= float(c["DISK_WARN"]) else [])))

    L = [(ip, json.loads(d)) for ip, d in q("SELECT key,data FROM events WHERE kind='ssh_ok' AND ts>? AND ts<=?", a, now)]
    fails, roots, ips = q("SELECT coalesce(sum(n),0),coalesce(sum(root),0),count(DISTINCT ip) FROM sshfail WHERE ts>? AND ts<=?", a, now)[0]
    who = {}
    for ip, d in L:
        k = (d["user"], ip, d["fp"][:17]); who[k] = who.get(k, 0) + 1
    newip = sorted({ip for ip, d in L if d["new_ip"]})
    f2 = db.get("f2b") or {}
    if not f2.get("installed"):
        fb = "Fail2Ban: NOT INSTALLED"
    else:
        fb = f"Fail2Ban: {cnt('ban')} new bans, {cnt('unban')} unbans; active now: " + (", ".join(f"{j} {v[1]}" for j, v in f2["jails"].items()) or "no jails reported")
    o.append(f"SSH AND SECURITY\nSuccessful logins: {len(L)} (root {sum(d['user'] == 'root' for _, d in L)}, outside working hours {sum(d['off'] for _, d in L)})\n"
             + "".join(f"  • {m}× {clean(u, 24)} from {ip} {f}\n" for (u, ip, f), m in sorted(who.items(), key=lambda x: -x[1])[:8]) + (f"  • …and {len(who) - 8} more\n" if len(who) > 8 else "")
             + f"New login addresses: {', '.join(newip[:10]) or 'none'}\nFailed attempts: {fails} from {ips} addresses (root {roots})\n"
             f"New SSH keys: {cnt('newkey')} | New privileged users: {cnt('newpriv')}\n{fb}")
    if days > 1:
        t = q("SELECT ip,sum(n),count(DISTINCT ts/86400) FROM sshfail WHERE ts>? GROUP BY ip ORDER BY 2 DESC LIMIT 5", a)
        rb = q("SELECT key,count(*) FROM events WHERE kind='ban' AND ts>? GROUP BY key HAVING count(*)>1 ORDER BY 2 DESC LIMIT 5", a)
        o.append("REPEAT ATTACKERS\n" + ("\n".join(f"{ip}: {m} attempts on {g} day(s)" for ip, m, g in t) or "none") + ("\nBanned more than once: " + ", ".join(f"{k} ({m})" for k, m in rb) if rb else ""))

    down = q("SELECT key,sum(json_extract(data,'$.minutes')) FROM events WHERE kind='recovered' AND ts>? AND ts<=? AND (key LIKE 'app:%' OR key LIKE 'ct:%' OR key LIKE 'svc:%' OR key LIKE 'http:%') GROUP BY key", a, now)
    W = q("SELECT app,sum(req),sum(c4),sum(c5),max(req) FROM web WHERE ts>? AND ts<=? GROUP BY app ORDER BY 2 DESC", a, now)
    rs = q("SELECT key,count(*) FROM events WHERE kind='restart' AND ts>? AND ts<=? GROUP BY key", a, now)
    certs = [(k[5:], json.loads(v)) for k, v in q("SELECT k,v FROM kv WHERE k LIKE 'cert:%'")]
    bad = [f"{h} {v if isinstance(v, str) else str(v) + ' days'}" for h, v in certs if isinstance(v, str) or v < 30]
    o.append("APPLICATIONS\n" + ("\n".join(f"{x}: {r} requests, 4xx {c4}, 5xx {c5}, busiest 5 min {m}" for x, r, c4, c5, m in W[:12]) or "No web requests recorded")
             + f"\nDowntime: {', '.join(f'{k.partition(chr(58))[2]} {m:.0f} min' for k, m in down) or 'none detected'}\nRestarts: {', '.join(f'{clean(k, 30)} {m}' for k, m in rs) or 'none'}"
             + (f"\nDatabase: peak {S[13]} connections" if S[13] is not None else "") + f"\nCertificates: {'; '.join(bad) if bad else str(len(certs)) + ' checked, none ending within 30 days'}")

    vi = db.get("vuln_info")
    V = {k: m for k, m in q("SELECT sev,count(DISTINCT eco||pkg||ver||vid) FROM vulns WHERE gone IS NULL GROUP BY sev")}
    if vi:
        new = one("SELECT count(DISTINCT eco||pkg||ver||vid) FROM vulns WHERE first>? AND first<=? AND gone IS NULL", a, now)
        gone = one("SELECT count(DISTINCT eco||pkg||ver||vid) FROM vulns WHERE gone>? AND gone<=?", a, now)
        fixos = one("SELECT count(DISTINCT pkg) FROM vulns WHERE gone IS NULL AND vid LIKE 'USN-%'")
        kev, exp = q("SELECT coalesce(sum(kev),0),coalesce(sum(exploit),0) FROM vulns WHERE gone IS NULL")[0]
        top = {}
        for app, p, v, s, f, kv, dev in q("SELECT app,pkg,ver,sev,fixed,kev,dev FROM vulns WHERE gone IS NULL"):
            r = (kv, not dev, RANK.get(s, 0)); k = (p, v)
            g = top.setdefault(k, [r, s, f, set(), 0]); g[3].add(app); g[4] += 1
            if r > g[0]:
                g[0], g[1] = r, s
            if [int(x) if x.isdigit() else -1 for x in (f or "").replace("v", "").split(".")] > [int(x) if x.isdigit() else -1 for x in (g[2] or "").replace("v", "").split(".")]:
                g[2] = f
        order = sorted(top.items(), key=lambda x: [-int(y) for y in x[1][0]])[:12 if days > 1 else 6]
        o.append("VULNERABILITIES (version matches, not proven reachable)\n"
                 f"Critical {V.get('CRITICAL', 0)} | High {V.get('HIGH', 0)} | Moderate {V.get('MODERATE', 0)} | Low {V.get('LOW', 0)} | Not rated {V.get('UNRATED', 0)}\n"
                 f"New: {new} | Resolved: {gone} | Ubuntu packages with a fix ready: {fixos}\nActively exploited: {kev} | Public exploit listed: {exp}\n"
                 + ("Fix first:\n" + "\n".join(f"  {i}. {p} {v} → {g[2] or 'no fix listed'} [{g[1].lower()}] ({', '.join(sorted(g[3]))[:60]})" for i, ((p, v), g) in enumerate(order, 1)) if order else "Nothing to fix.")
                 + ("\nReboot needed to load installed updates" if vi["reboot"] else ""))
        gaps += vi["notes"]
        if vi["waiting"]:
            gaps.append(f"{vi['waiting']} Ubuntu advisories have no published fix yet")
        if now - vi["t"] > 2 * 86400:
            gaps.append(f"Vulnerability data is {(now - vi['t']) / 86400:.0f} days old")
        if kev:
            todo.append("Update the actively exploited packages today")
        elif V.get("CRITICAL"):
            todo.append("Plan updates for the critical packages listed above")
    else:
        o.append("VULNERABILITIES\nThe first check has not finished yet.")
    inc = q("SELECT sev,title,opened FROM incidents ORDER BY sev,opened")
    lost = one("SELECT count(*) FROM outbox WHERE state IN('dropped','rejected') AND done>?", a)
    if lost:
        gaps.append(f"{lost} alert messages could not be delivered")
    if cnt("gap"):
        gaps.append("The system journal was cut short; some events may be missing")
    if newip:
        todo.append("Confirm the new login addresses")
    if cnt("newkey") or cnt("newpriv"):
        todo.append("Confirm the new SSH keys or privileged users")
    todo += [f"Resolve: {t}" for s, t, _ in inc][:6]
    crit = any(s == "CRITICAL" for s, _, _ in inc) or stale or cnt("oom") or cnt("newkey") or cnt("newpriv") or (vi and kev)
    status = "CRITICAL" if crit else "WARNING" if inc or newip or V.get("CRITICAL") or cnt("reboot") or not f2.get("installed") else "HEALTHY"
    o.append(f"OVERALL: {status}\nRequired actions:\n" + ("\n".join("• " + t for t in todo) or "• None") + "\nOpen problems:\n"
             + ("\n".join(f"• {t} (since {ist(x, '%d %b')})" for _, t, x in inc) or "• None") + "\nLimits and missing data:\n" + ("\n".join("• " + g for g in gaps) or "• None"))
    return place(c) + f"📋 {kind} SECURITY REPORT\n\nEnvironment: {c['SERVER_ENV'].upper()}\nCreated: {ist(now)}\n\n" + "\n\n".join(o)


def main(kind):
    c = load_conf()
    db = DB(maxq=int(c["QUEUE_MAX"]))
    time.sleep(int(c["REPORT_DELAY"]))
    db.send(build(c, db, 7 if kind == "weekly" else 1), 2, "report")
