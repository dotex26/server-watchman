import json, os, sys, time
from .common import DB, clean, header, ist, load_conf, secrets

HELP = """watchman <command>
  health            is everything working? (exit code 1 if not)
  report [weekly]   show the report now, without sending it
  vulns             list all open vulnerability findings
  recent            last 20 security events
  activity [ip] [2d]  SSH sessions and what was done; activity did <session> shows one
  test              send one harmless test message and wait for Telegram's answer
"""


def health(c, db):
    now, bad = time.time(), 0

    def line(ok, name, text):
        nonlocal bad
        bad += not ok
        print(("OK    " if ok else "CHECK ") + name + ": " + text)
    p = db.get("last_probe") or 0
    line(now - p < 180, "Resource readings", f"last {int(now - p)}s ago" if p else "none yet")
    line(bool(db.get("cursor")), "SSH listener", "position saved" if db.get("cursor") else "no position yet")
    w = db.one("SELECT count(*) FROM outbox WHERE state='wait'")
    line(w < 50, "Unsent messages", str(w))
    if c["DRY_RUN"] == "1":
        print("NOTE  Dry-run is on: nothing is sent to Telegram")
    else:
        t = db.get("telegram_ok") or 0
        line(t >= (db.get("telegram_fail") or 0) and t > 0, "Telegram", f"last accepted {ist(t)}" if t else "no message accepted yet")
    v = db.get("vuln_ok") or 0
    line(now - v < 2 * 86400, "Vulnerability check", ist(v) if v else "not run yet")
    print("INFO  Open problems:", db.one("SELECT count(*) FROM incidents"))
    return 1 if bad else 0


def main():
    a = sys.argv[1:] or ["help"]
    if a[0] == "agent":
        from .agent import main as m; return m()
    if a[0] == "vuln":
        from .vuln import main as m; return m()
    if a[0] in ("daily", "weekly"):
        from .report import main as m; return m(a[0])
    if a[0] == "help":
        print(HELP); return
    c = load_conf()
    if a[0] in ("test", "failnotice"):
        from .telegram import post
        if a[0] == "test":
            text = header(c, "INFO", "TEST MESSAGE") + f"Time: {ist()}\n\nThis is a harmless test. No action is needed."
        else:
            text = header(c, "CRITICAL", "MONITORING PART FAILED") + f"Time: {ist()}\n\nUnit: {clean(a[1], 80)}\nSee: journalctl -u {clean(a[1], 80)}"
        if c["DRY_RUN"] == "1":
            print("[dry-run] would send:\n" + text); return
        for i in range(3):
            st, mid, wait = post(*secrets(), text)
            if st != "retry":
                break
            time.sleep(min(60, wait or 5 * (i + 1)))
        print(f"Telegram accepted the message (id {mid})" if st == "ok" else {"auth": "NOT delivered: Telegram refused the token or chat ID", "bad": "NOT delivered: Telegram rejected it (check the chat ID)"}.get(st, "NOT delivered: no answer from Telegram"))
        sys.exit(st != "ok")
    db = DB()
    if a[0] == "health":
        sys.exit(health(c, db))
    if a[0] == "report":
        from .report import build
        print(build(c, db, 7 if "weekly" in a else 1))
    elif a[0] == "vulns":
        from .vuln import RANK, describe
        cols = "app eco pkg ver vid cve sev cvss affected fixed path kev exploit url title dev".split()
        for r in sorted((dict(zip(cols, x)) for x in db.q(f"SELECT {','.join(cols)} FROM vulns WHERE gone IS NULL")), key=lambda f: (-f["kev"], -RANK.get(f["sev"], 0), f["dev"], f["pkg"])):
            print(describe(r) + "\n")
    elif a[0] == "activity":
        from .activity import answer, detail
        print(detail(c, db, int(a[2])) if a[1:2] == ["did"] else answer(c, db, " ".join(["/activity"] + a[1:])))
    elif a[0] == "recent":
        for t, k, s, key, d in db.q("SELECT ts,kind,sev,key,data FROM events ORDER BY id DESC LIMIT 20"):
            print(ist(t, "%d %b %H:%M:%S"), k, s, key, d[:150])
    else:
        print(HELP); sys.exit(2)


main()
