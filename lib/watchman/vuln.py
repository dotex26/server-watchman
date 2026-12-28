"""Daily vulnerability check. Sends only package names and versions to public advisory services.
A result means 'this installed version is listed as affected'; it does not prove the flaw can be reached."""
from concurrent.futures import ThreadPoolExecutor
import csv, io, json, math, os, re, sys, time, urllib.request
from .common import DB, PROBE, Alerts, clean, header, ist, load_conf
from .agent import log

OSV = os.environ.get("WATCHMAN_OSV", "https://api.osv.dev")
KEV = os.environ.get("WATCHMAN_KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
EDB = os.environ.get("WATCHMAN_EDB", "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv")
NODE = os.environ.get("WATCHMAN_NODE", "https://nodejs.org/dist/index.json")
NVD = os.environ.get("WATCHMAN_NVD", "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=")
RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "LOW": 1, "UNRATED": 0, "INFORMATIONAL": 0}


def fetch(url, body=None, cap=40 << 20, tries=3, timeout=40):
    r = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                               headers={"User-Agent": "watchman", "Content-Type": "application/json"})
    for n in range(tries):
        try:
            with urllib.request.urlopen(r, timeout=timeout) as f:
                return f.read(cap)
        except Exception:
            if n == tries - 1:
                raise
            time.sleep(3 * 3 ** n)


def cvss3(v):
    """Base score from a CVSS 3.x vector."""
    m = dict(x.split(":") for x in v.split("/")[1:] if ":" in x)
    try:
        ch = m["S"] == "C"
        imp = 1 - math.prod(1 - {"H": .56, "L": .22, "N": 0}[m[k]] for k in "CIA")
        i = 7.52 * (imp - .029) - 3.25 * (imp - .02) ** 15 if ch else 6.42 * imp
        e = 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * \
            ({"N": .85, "L": .68, "H": .5} if ch else {"N": .85, "L": .62, "H": .27})[m["PR"]] * {"N": .85, "R": .62}[m["UI"]]
        s = min((1.08 if ch else 1) * (i + e), 10) if i > 0 else 0
        return math.ceil(round(s * 1e5) / 1e4) / 10
    except KeyError:
        return None


def label(score):
    return "UNRATED" if score is None else "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MODERATE" if score >= 4 else "LOW"


def cached(db, name, url, hours, parse, notes):
    """Reference lists are kept locally; an old copy is used, and reported as stale, if a download fails."""
    c = db.get("ref:" + name) or {"t": 0, "v": []}
    if time.time() - c["t"] > hours * 3600:
        try:
            c = {"t": time.time(), "v": parse(fetch(url))}
            db.put("ref:" + name, c)
        except Exception as e:
            log(f"{name}: download failed ({type(e).__name__})")
    age = (time.time() - c["t"]) / 3600
    if not c["t"]:
        notes.append(f"{name} list has never been downloaded")
    elif age > hours * 2 + 24:
        notes.append(f"{name} list is {age / 24:.0f} days old")
    return c["v"]


def query(pk):
    """OSV batch lookup; follows result pages."""
    res = {k: set() for k in pk}
    todo = [(k, None) for k in pk]
    while todo:
        part, todo = todo[:500], todo[500:]
        qs = []
        for (eco, n, v), tok in part:
            q = {"package": {"ecosystem": eco, "name": n}, "version": v}
            if tok:
                q["page_token"] = tok
            qs.append(q)
        for (k, _), r in zip(part, json.loads(fetch(OSV + "/v1/querybatch", {"queries": qs}))["results"]):
            r = r or {}
            res[k] |= {(x["id"], x.get("modified", "")) for x in r.get("vulns", [])}
            if r.get("next_page_token"):
                todo.append((k, r["next_page_token"]))
    return res


def advisory(db, vid, mod):
    r = db.q("SELECT modified,doc FROM advisories WHERE vid=?", vid)
    if r and r[0][0] == mod:
        return json.loads(r[0][1])
    d = json.loads(fetch(f"{OSV}/v1/vulns/{vid}"))
    k = {x: d.get(x) for x in ("id", "summary", "aliases", "upstream", "related", "severity", "withdrawn")}
    k["db"] = {"severity": (d.get("database_specific") or {}).get("severity")}
    k["affected"] = [{"package": a.get("package"), "ranges": a.get("ranges")} for a in d.get("affected", [])][:200]
    k["refs"] = [x["url"] for x in d.get("references", []) if x.get("type") in ("ADVISORY", "WEB")][:3]
    db.q("INSERT INTO advisories VALUES(?,?,?) ON CONFLICT(vid) DO UPDATE SET modified=excluded.modified,doc=excluded.doc", vid, mod, json.dumps(k))
    return k


def prefetch(db, ids):
    """Downloads uncached advisories, four at a time. Failures are retried one by one later."""
    have = dict(db.q("SELECT vid,modified FROM advisories"))
    path = db.path

    def one(x):
        try:
            d = DB(path)
            advisory(d, *x)
            d.c.close()
        except Exception:
            pass
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(one, [x for x in ids if have.get(x[0]) != x[1]]))


def cve_ids(d, vid):
    return sorted({x for k in ("aliases", "upstream", "related") for x in d.get(k) or [] for x in re.findall(r"CVE-\d{4}-\d+", x)} | set(re.findall(r"^CVE-\d{4}-\d+$", vid)))


def prefetch_ratings(db, cves):
    path = db.path

    def one(x):
        try:
            d = DB(path)
            ubuntu_rating(d, x)
            d.c.close()
        except Exception:
            pass
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(one, cves))


def ubuntu_rating(db, cve):
    """Ubuntu's own priority and the CVSS score for one CVE. Asked again after 30 days."""
    c = db.get("ubu:" + cve)
    if c and time.time() - c[2] < 30 * 86400:
        return c[0], c[1]
    try:
        d = json.loads(fetch(f"{OSV}/v1/vulns/UBUNTU-{cve}", tries=1, timeout=15))
    except Exception:
        return (c[0], c[1]) if c else (None, None)
    pr = next((x["score"].upper() for x in d.get("severity") or [] if x["type"] == "Ubuntu"), None)
    pr = {"MEDIUM": "MODERATE", "NEGLIGIBLE": "LOW", "UNTRIAGED": None}.get(pr, pr)
    sc = next((cvss3(x["score"]) for x in d.get("severity") or [] if x["type"] == "CVSS_V3"), None)
    db.put("ubu:" + cve, [pr, sc, time.time()])
    return pr, sc


def vkey(v):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v)]


def ranges(d, eco, name, ver):
    """Affected range and the nearest fixed version above the installed one."""
    aff, fix = [], []
    for a in d["affected"]:
        p = a["package"] or {}
        if p.get("name", "").lower() != name.lower() or p.get("ecosystem") != eco:
            continue
        for r in a["ranges"] or []:
            lo = "0"
            for e in r.get("events", []):
                lo = e.get("introduced", lo)
                if "fixed" in e:
                    aff.append(f">={lo} <{e['fixed']}"); fix.append(e["fixed"])
                elif "last_affected" in e:
                    aff.append(f">={lo} <={e['last_affected']}")
    if eco.startswith("Ubuntu"):
        return ", ".join(aff[:3]), (fix or [""])[0]
    up = sorted((f for f in fix if vkey(f) > vkey(ver)), key=vkey)
    return ", ".join(aff[:3]), (up or [""])[0]


def check(c, db):
    with open(os.path.join(PROBE, "inventory.json"), encoding="utf-8") as f:
        inv = json.load(f)
    if time.time() - inv["ts"] > 86400:
        raise RuntimeError("the package inventory is older than a day")
    notes = list(inv["notes"])
    now = time.time()
    osname = f"Ubuntu:{inv['release']}" + (":LTS" if inv["lts"] else "") if inv["os"] == "ubuntu" else None
    pk, extra = {}, []
    for i in inv["items"]:
        eco = osname if i["eco"] == "os" else i["eco"]
        if eco:
            pk.setdefault((eco, i["name"], i["ver"]), []).append(i)
    if not osname:
        notes.append("operating system packages were not checked (not Ubuntu)")
    kev = set(cached(db, "CISA exploited", KEV, 20, lambda b: [x["cveID"] for x in json.loads(b)["vulnerabilities"]], notes))
    edb = set(cached(db, "Exploit-DB", EDB, 160, lambda b: sorted({m for r in csv.DictReader(io.StringIO(b.decode("utf-8", "replace")))
                                                                 for m in re.findall(r"CVE-\d{4}-\d{4,}", r.get("codes") or "")}), notes))
    rel = cached(db, "Node.js releases", NODE, 20, lambda b: [[x["version"], bool(x["security"])] for x in json.loads(b)], notes)
    hits = query(pk)
    waiting = set()
    prefetch(db, {x for (eco, _, _), ids in hits.items() for x in ids if eco != osname or x[0].startswith("USN-")})
    prefetch_ratings(db, {x for (eco, _, _), ids in hits.items() if eco == osname for v, m in ids if v.startswith("USN-") for x in cve_ids(advisory(db, v, m), v)[:20]})
    nvd_left = int(c["NVD_MAX"])
    found = {}
    for (eco, name, ver), ids in hits.items():
        for vid, mod in ids:
            if eco == osname and not vid.startswith("USN-"):
                waiting.add((name, vid))        # known to Ubuntu, but no published fix for this release
                continue
            d = advisory(db, vid, mod)
            if d.get("withdrawn"):
                continue
            cves = cve_ids(d, vid)
            score = next((s for s in (cvss3(x["score"]) for x in d.get("severity") or [] if x["type"] == "CVSS_V3") if s is not None), None)
            sev = (d["db"]["severity"] or "").upper().replace("MEDIUM", "MODERATE")
            if sev not in RANK:
                sev = label(score)
            if eco == osname:       # the vendor's priority decides, not the upstream score
                rate = [ubuntu_rating(db, x) for x in cves[:20]]
                sev = max((r[0] for r in rate if r[0] in RANK), key=RANK.get, default="UNRATED")
                score = max((r[1] for r in rate if r[1]), default=None)
            elif sev == "UNRATED" and cves:
                best = None
                for cv in cves[:3]:
                    s = db.get("nvd:" + cv)
                    if s is None and nvd_left > 0:
                        nvd_left -= 1
                        try:
                            m = json.loads(fetch(NVD + cv, tries=1, timeout=15))["vulnerabilities"][0]["cve"]["metrics"]
                            s = max([x["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV30") for x in m.get(k, [])] or [0])
                            db.put("nvd:" + cv, s)
                        except Exception:
                            s = None
                        time.sleep(float(os.environ.get("WATCHMAN_NVD_GAP", "6.5")))    # NVD's published limit
                    best = max(best or 0, s or 0) or None
                score, sev = score or best, label(best)
            aff, fix = ranges(d, eco, name, ver)
            for i in pk[(eco, name, ver)]:
                key = "|".join((i["app"], eco, name, ver, vid))
                f = found.get(key)
                if f and f["dev"] <= i["dev"]:
                    continue
                found[key] = dict(app=i["app"], eco=eco, pkg=name, ver=ver, vid=vid, cve=",".join(cves[:6]), sev=sev, cvss=score, affected=aff, fixed=fix, path=i["path"],
                                  kev=int(bool(kev & set(cves))), exploit=int(bool(edb & set(cves))),
                                  url=f"https://ubuntu.com/security/notices/{vid}" if vid.startswith("USN-") else f"https://github.com/advisories/{vid}" if vid.startswith("GHSA") else f"https://osv.dev/vulnerability/{vid}",
                                  title=clean(d.get("summary") or "", 140), dev=i["dev"])
    m = re.match(r"v(\d+)\.", inv["components"].get("node", ""))
    if m and rel:
        cur = inv["components"]["node"]
        newer = [v for v, s in rel if s and v.startswith(f"v{m[1]}.") and vkey(v[1:]) > vkey(cur[1:])]
        if newer:
            found["system|Node.js|" + cur] = dict(app="system", eco="Node.js", pkg="node", ver=cur, vid="NODE-SECURITY-RELEASE", cve="", sev="HIGH", cvss=None, affected=f"<{newer[0]}", fixed=newer[0],
                                                  path="", kev=0, exploit=0, url="https://nodejs.org/en/blog/vulnerability", title=f"{len(newer)} newer Node.js security release(s)", dev=0)
    if inv["eol"] and inv["eol"] < ist(fmt="%Y-%m-%d"):
        found["system|EOL|" + inv["release"]] = dict(app="system", eco="Ubuntu", pkg="ubuntu", ver=inv["release"], vid="END-OF-LIFE", cve="", sev="CRITICAL", cvss=None, affected=inv["release"], fixed="a supported LTS release",
                                                     path="", kev=0, exploit=0, url="https://ubuntu.com/about/release-cycle", title=f"No security updates since {inv['eol']}", dev=0)
        notes.append(f"Ubuntu {inv['release']} is out of support, so its package results are incomplete")
    first = db.get("vuln_ok") is None
    known = {k: (s, kv) for k, s, kv in db.q("SELECT key,sev,kev FROM vulns WHERE gone IS NULL")}
    fresh, urgent = [], []
    cols = "app eco pkg ver vid cve sev cvss affected fixed path kev exploit url title dev".split()
    db.q("BEGIN")
    for k, f in found.items():
        if k not in known:
            fresh.append(k)
        if (f["sev"] == "CRITICAL" or f["kev"]) and (k not in known or (f["kev"] and not known[k][1]) or known[k][0] != "CRITICAL" and f["sev"] == "CRITICAL"):
            urgent.append(f)
        db.q(f"INSERT INTO vulns(key,{','.join(cols)},first,last,gone) VALUES({','.join('?' * (len(cols) + 3))},NULL) ON CONFLICT(key) DO UPDATE SET "
             + ",".join(f"{x}=excluded.{x}" for x in cols) + ",last=excluded.last,gone=NULL", k, *[f[x] for x in cols], now, now)
    for k in set(known) - set(found):
        db.q("UPDATE vulns SET gone=? WHERE key=?", now, k)
    db.q("COMMIT")
    db.put("vuln_ok", now)
    db.put("vuln_info", dict(t=now, notes=notes, packages=len(pk), new=len(fresh), resolved=len(set(known) - set(found)), waiting=len(waiting), components=inv["components"],
                             kernel=inv["kernel"], reboot=inv["reboot"], release=inv["release"]))
    if urgent:
        urgent = merge(urgent)
        urgent.sort(key=lambda f: (-f["kev"], f["dev"], f["app"]))
        t = header(c, "CRITICAL", f"{'EXISTING' if first else 'NEW'} CRITICAL VULNERABILITIES: {len(urgent)}") + f"Time: {ist()}\n"
        for f in urgent[:8]:
            t += "\n" + describe(f) + "\n"
        if len(urgent) > 8:
            t += f"\n…and {len(urgent) - 8} more in the daily report and `watchman vulns`.\n"
        db.send(t + "\nThis is a version match. Whether the flaw can be reached in your app has not been checked. Nothing was updated.", 0)
    log(f"checked {len(pk)} packages: {len(found)} findings, {len(fresh)} new")


def merge(fs):
    """One entry per problem, listing every app and installed version it affects."""
    out = {}
    for f in fs:
        g = out.setdefault((f["pkg"], f["vid"]), dict(f, apps=set(), vers=set()))
        g["apps"].add(f["app"]); g["vers"].add(f["ver"]); g["dev"] = min(g["dev"], f["dev"]); g["kev"] = max(g["kev"], f["kev"])
    return [dict(g, app=", ".join(sorted(g["apps"])), ver=" and ".join(sorted(g["vers"], key=vkey))) for g in out.values()]


def describe(f):
    big = f["fixed"] and f["eco"] in ("npm", "Packagist") and vkey(f["fixed"])[0] != vkey(f["ver"])[0]
    osp = f["eco"].startswith("Ubuntu")
    return (f"• {f['pkg']} {f['ver']} ({f['app']}{', build tool only' if f['dev'] else ''})\n  {f['sev']}{' ' + str(f['cvss']) if f['cvss'] else ''} — {f['title'] or f['vid']}\n"
            f"  ID: {f['vid']}{' / ' + f['cve'].split(',')[0] if f['cve'] else ''}\n  Affected: {f['affected'] or 'see advisory'}\n  Fixed in: {f['fixed'] or 'no fix listed'}{' (major version change: test first)' if big else ''}\n"
            + (f"  Used by: {clean(f['path'], 120)}\n" if f["path"] else "")
            + f"  Actively exploited: {'YES (CISA list)' if f['kev'] else 'not listed'} | Public exploit: {'listed in Exploit-DB' if f['exploit'] else 'not listed'}\n"
            f"  Urgency: {'today' if f['kev'] else 'this week' if RANK.get(f['sev'], 0) >= 4 else 'planned'} | Needs: {'package update, maybe a service restart or reboot' if osp else 'rebuild and deployment'}\n  {f['url']}")


def main():
    c = load_conf()
    db = DB(maxq=int(c["QUEUE_MAX"]))
    al = Alerts(c, db)
    try:
        check(c, db)
        al.close("vulncheck")
    except Exception as e:
        log("vulnerability check failed:", type(e).__name__, clean(e, 200))
        if time.time() - (db.get("vuln_ok") or db.get("installed") or time.time()) > 3 * 86400:
            al.open("vulncheck", "WARNING", "VULNERABILITY DATA IS OLD", "The daily check has not succeeded for 3 days.")
        sys.exit(1)


if __name__ == "__main__":
    main()
