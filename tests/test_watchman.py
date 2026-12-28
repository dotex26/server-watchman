import json, os, subprocess, sys, tempfile, time, unittest
T = tempfile.mkdtemp()
os.environ.update(WATCHMAN_STATE=T, WATCHMAN_PROBE=T, WATCHMAN_API="http://127.0.0.1:18081")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT + "/lib")
from watchman import activity, agent, common, probe, report, ssh, telegram, vuln

FP = "SHA256:" + "A" * 43


def conf(**k):
    return dict(common.DEFAULTS, SERVER_NAME="T", SERVER_ENV="testing", DRY_RUN="0", **k)


class Base(unittest.TestCase):
    def setUp(self):
        self.path = tempfile.mktemp(dir=T)
        self.c = conf(); self.db = common.DB(self.path); self.al = common.Alerts(self.c, self.db); self.s = ssh.SSH(self.c, self.db, self.al)

    def rec(self, msg, ts=None, pid="1", **k):
        r = dict(MESSAGE=msg, SYSLOG_IDENTIFIER="sshd-session", _COMM="sshd-session", _UID="0", _PID=pid, _TRANSPORT="syslog",
                 __REALTIME_TIMESTAMP=str(int((ts or time.time()) * 1e6)))
        r.update(k); self.s.record(r)

    def msgs(self, kind=None):
        return [t for t, k in self.db.q("SELECT text,kind FROM outbox ORDER BY id") if kind in (None, k)]


class SSHTests(Base):
    def test_every_login_alerts(self):
        for p in range(3):
            self.rec(f"Accepted publickey for root from 203.0.113.25 port {5000 + p} ssh2: ED25519 {FP}")
        m = self.msgs("ssh")
        self.assertEqual(len(m), 3)
        self.assertIn("NEW IP", m[0]); self.assertIn("NEW KEY", m[0]); self.assertIn("Seen before", m[2]); self.assertIn("CRITICAL", m[2])

    def test_server_shown_first(self):
        self.c.update(SERVER_NAME="My Server", SERVER_IP="192.0.2.9"); self.rec("Accepted password for x from 1.2.3.4 port 5 ssh2")
        for t in (self.msgs()[0], report.build(self.c, self.db)):
            self.assertTrue(t.startswith("🖥 My Server\nServer IP: 192.0.2.9\n"), t[:60])

    def test_password_ipv6(self):
        self.rec("Accepted password for deploy from 2001:db8::7 port 22 ssh2")
        self.assertIn("2001:db8::7", self.msgs()[0]); self.assertIn("password", self.msgs()[0])

    def test_spoof_ignored(self):
        self.rec("Accepted password for root from 1.2.3.4 port 1 ssh2", _UID="1000")
        self.rec("Accepted password for root from 1.2.3.4 port 1 ssh2", _COMM="logger")
        self.assertEqual(self.msgs(), [])

    def test_username_injection(self):
        self.rec("Failed password for invalid user root from 9.9.9.9 port 1 ssh2 from 198.51.100.4 port 77 ssh2")
        self.assertEqual(self.db.one("SELECT ip FROM sshfail"), "198.51.100.4")
        self.rec("Invalid user Accepted password for root from 1.1.1.1 port 2 ssh2 from 198.51.100.4 port 78", pid="2")
        self.assertEqual(self.msgs("ssh"), [])

    def test_burst_once_and_one_per_connection(self):
        t = 1.7e9
        for i in range(40):
            self.rec("Invalid user a from 198.51.100.4 port 1", t + i, str(i)); self.rec("Failed password for invalid user a from 198.51.100.4 port 1 ssh2", t + i, str(i))
        self.assertEqual(self.db.one("SELECT sum(n) FROM sshfail"), 40); self.assertEqual(len(self.msgs()), 1)

    def test_bytes_message_and_garbage(self):
        self.rec(list(b"Accepted password for x\xff from 1.2.3.4 port 5 ssh2")); self.rec(None)
        self.assertEqual(len(self.msgs("ssh")), 1)

    def test_quiet_key(self):
        t = time.time(); self.c["SSH_QUIET_KEYS"] = FP
        ok = lambda ip, dt, fp=FP, user="root": self.rec(f"Accepted publickey for {user} from {ip} port 1 ssh2: ED25519 {fp}", t + dt)
        n = lambda: len(self.msgs("ssh"))
        for i in range(20):
            ok("203.0.113.25", i)
        self.assertEqual(n(), 1)
        self.assertEqual(self.db.one("SELECT count(*) FROM events WHERE kind='ssh_ok'"), 20)
        self.s = ssh.SSH(self.c, self.db, self.al); ok("203.0.113.25", 30); self.assertEqual(n(), 1)   # survives a restart
        ok("198.51.100.9", 40); self.assertEqual(n(), 2)                    # new address
        ok("203.0.113.25", 50, user="eve"); self.assertEqual(n(), 3)        # other user
        other = "SHA256:" + "B" * 43
        ok("203.0.113.25", 60, other); ok("203.0.113.25", 61, other); self.assertEqual(n(), 5)   # other key, every time
        for i in (70, 71):
            self.rec("Accepted password for root from 203.0.113.25 port 1 ssh2", t + i)
        self.assertEqual(n(), 7)                                            # password, every time
        ok("203.0.113.25", 86401); self.assertEqual(n(), 8)                 # next day

    def test_group_mode(self):
        self.c["SSH_ALERT_MODE"] = "group"; t = time.time()
        for p in range(5):
            self.rec(f"Accepted publickey for root from 203.0.113.25 port {p} ssh2: ED25519 {FP}", t)
        self.assertEqual(len(self.msgs()), 1); self.s.tick(t + 901); self.assertIn("4", self.msgs()[1])

    def test_oom_needs_kernel(self):
        m = "Out of memory: Killed process 77 (node) total-vm:1kB"
        self.rec(m, SYSLOG_IDENTIFIER="kernel"); self.assertEqual(self.msgs(), [])
        self.rec(m, SYSLOG_IDENTIFIER="kernel", _TRANSPORT="kernel"); self.assertEqual(len(self.msgs()), 1)


class Text(unittest.TestCase):
    def test_secrets_removed(self):
        for s, bad in (("DB_PASSWORD=hunter2 x", "hunter2"), ('"api_key": "abcd1234"', "abcd1234"), ("mysql://u:pw99@h/db", "pw99"),
                       ("tok 1234567890:" + "A" * 35, "AAAA"), ("Authorization: Bearer abcdefghij", "abcdefghij"), ("cookie: sessionid=zz11", "zz11")):
            self.assertNotIn(bad, common.clean(s), s)
        self.assertNotIn("\u202e", common.clean("a\u202eb")); self.assertNotIn("\n", common.clean("a\nb"))

    def test_split(self):
        t = "\n".join("🚨 line %d" % i for i in range(1500)); p = telegram.split(t)
        self.assertTrue(all(telegram.units(x) <= 4096 for x in p)); self.assertEqual("\n".join(p), t)
        self.assertTrue(all(telegram.units(x) <= 4096 for x in telegram.split("x" * 9000)))

    def test_cvss(self):
        self.assertEqual(vuln.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(vuln.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)

    def test_merge(self):
        b = dict(pkg="p", vid="V", dev=0, kev=0, eco="npm", sev="CRITICAL", cvss=None, title="t", cve="", affected="", fixed="2.0.0", path="", exploit=0, url="u")
        m = vuln.merge([dict(b, app="a", ver="1.0"), dict(b, app="b", ver="1.0"), dict(b, app="b", ver="1.2", kev=1)])
        self.assertEqual((len(m), m[0]["app"], m[0]["ver"], m[0]["kev"]), (1, "a, b", "1.0 and 1.2", 1)); self.assertIn("a, b", vuln.describe(m[0]))

    def test_logs(self):
        a = '1.2.3.4 - - [27/Dec/2026:03:31:25 +0000] "GET / HTTP/1.1" 502 12 "-" "x"'
        b = '[27/Dec/2026:03:31:25 +0000] - 200 200 - GET https sk.x "/f" [Client 1.1.1.1] [Length 1]'
        d = '[27/Dec/2026:03:31:25 +0000] 404 - GET http h "/p" [Client 1.1.1.1]'
        self.assertEqual(probe.STD.search(a)[1], "502"); self.assertEqual(probe.NPM.search(b)[1], "200"); self.assertEqual(probe.NPM.search(d)[1], "404")

    def test_tail_rotation(self):
        p = tempfile.mktemp(dir=T); st = {}
        open(p, "w").write("old\n"); self.assertEqual(probe.tail(p, st), [])
        open(p, "a").write("one\ntw"); self.assertEqual(probe.tail(p, st), ["one"])
        open(p, "a").write("o\n"); self.assertEqual(probe.tail(p, st), ["two"])
        open(p, "w").write("n\n"); self.assertEqual(probe.tail(p, st), ["n"])
        os.rename(p, p + ".1"); open(p, "w").write("fresh file\n"); self.assertEqual(probe.tail(p, st), ["fresh file"])

    def test_probe_runs_repeatedly(self):
        cf = tempfile.mktemp(dir=T); open(cf, "w").write("SERVICES=cron.service\nACCESS_LOGS=a=/var/log/*.log\nWATCH_FILES=/etc/hosts\n")
        env = dict(os.environ, WATCHMAN_CONF=cf, WATCHMAN_PSTATE=cf + ".state")
        for _ in range(3):
            r = subprocess.run([sys.executable, "-I", ROOT + "/lib/probe.py"], env=env, capture_output=True, text=True); self.assertEqual(r.returncode, 0, r.stderr)
        for bad in ('{"_procs":[1]}', "{broken", '{"_f2b":5}'):
            open(cf + ".state", "w").write(bad)
            r = subprocess.run([sys.executable, "-I", ROOT + "/lib/probe.py"], env=env, capture_output=True, text=True); self.assertEqual(r.returncode, 0, r.stderr)

    def test_dep_paths(self):
        pk = {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"dependencies": {"b": "1"}}, "node_modules/b": {}, "node_modules/a/node_modules/b": {}}
        self.assertEqual(probe.dep_paths(pk)["node_modules/a/node_modules/b"], ["a", "b"])


def reading(ts, boot="b1", busy=10, avail=8000000, **k):
    p = dict(ts=ts, procs=100, topcpu=[[500, 10, "node"]], topmem=[[1, 900, "node"]], services={}, failed=[], pids={}, docker=None, web={}, db=None,
             f2b=dict(events=[], jails={"sshd": [1, 2, 3]}, installed=True), sec=dict(keys={}, priv=["root"], ssh={}, sudo={}, f2b={}, app={}))
    reading.t = getattr(reading, "t", 0) + 6000
    reading.busy = getattr(reading, "busy", 0) + busy * 60
    p["sys"] = dict(cpu=[reading.busy, 0, 0, reading.t - reading.busy + 10**7, 0, 0, 0, 0], mem=[16000000, avail, 0, 0], load=[1, 1, 1], io=[0, 0], net=[0, 0],
                    fs=[["/", 50, 5, 10**10]], cores=8, up=1000, boot=boot)
    p.update(k); return p


class RuleTests(Base):
    def setUp(self):
        super().setUp(); self.r = agent.Rules(self.c, self.db, self.al); self.t = time.time() - 6000

    def feed(self, n=1, **k):
        for _ in range(n):
            self.t += 60; self.r.feed(reading(self.t, **k))

    def test_cpu_alert_and_recovery(self):
        self.feed(3); self.feed(4, busy=95); self.assertEqual(self.msgs(), [])
        self.feed(10, busy=95); m = self.msgs(); self.assertEqual(len(m), 1); self.assertIn("HIGH CPU", m[0]); self.assertIn("node", m[0])
        self.feed(6, busy=78); self.assertEqual(len(self.msgs()), 1)      # between limits: no flapping
        self.feed(6, busy=10); self.assertIn("RECOVERED", self.msgs()[1])

    def test_reboot(self):
        k = lambda t: dict(services={"nginx.service": ["loaded", "active", 0, t]}, pids={"p": t}, docker={"w": ["running", "", t, 0, False, 0]})
        self.feed(2, **k("1")); self.feed(2, boot="b2", **k("2")); self.assertEqual(len(self.msgs()), 1); self.assertIn("REBOOTED", self.msgs()[0])
        self.feed(1, boot="b2", **k("3")); self.assertEqual(sum("RESTARTED" in m for m in self.msgs()), 3)

    def test_security_changes(self):
        self.feed(1); s = dict(keys={"root " + FP: "x@y"}, priv=["root", "eve"], ssh={"/etc/ssh/sshd_config": "1"}, sudo={}, f2b={}, app={})
        self.feed(3, sec=s); j = "\n".join(self.msgs())
        for w in ("NEW SSH KEY", "NEW PRIVILEGED USER", "SSH SETTINGS CHANGED"):
            self.assertEqual(j.count(w), 1, w)

    def test_services(self):
        up, dn = {"fail2ban.service": ["loaded", "active", 0, "a"]}, {"fail2ban.service": ["loaded", "failed", 0, "a"]}
        self.feed(2, services=up); self.feed(5, services=dn); self.feed(2, services={"fail2ban.service": ["loaded", "active", 0, "b"]})
        j = "\n".join(self.msgs()); self.assertEqual(j.count("— FAIL2BAN STOPPED"), 1); self.assertIn("RECOVERED", j)

    def test_removed_service_counts_as_down(self):
        self.feed(2, services={"x.service": ["loaded", "active", 0, "a"], "none.service": ["not-found", "inactive", 0, ""]})
        self.feed(3, services={"x.service": ["not-found", "inactive", 0, ""], "none.service": ["not-found", "inactive", 0, ""]})
        self.assertEqual(len(self.msgs()), 1); self.assertIn("SERVICE DOWN: x", self.msgs()[0])

    def test_containers(self):
        self.c["CONTAINERS_IGNORE_RESTART"] = "w"
        f = lambda a, s="running": {"web": [s, "", a, 0, False, 1], "w": ["running", "", a, 0, False, 0], "oldjob": ["exited", "", "x", 0, False, 0]}
        self.feed(2, docker=f("1")); self.assertEqual(self.msgs(), [])
        self.feed(1, docker=f("2")); self.assertEqual(len(self.msgs()), 1)
        self.feed(3, docker=f("2", "exited")); self.assertEqual(sum("CONTAINER DOWN" in m for m in self.msgs()), 1)

    def test_5xx(self):
        self.feed(5, web={"a": [100, 1, 0]}); self.feed(5, web={"a": [100, 1, 50]}); self.assertEqual(sum("SERVER ERRORS" in m for m in self.msgs()), 1)

    def test_baseline_is_quiet(self):
        self.al.baseline = True; self.feed(8, sys=dict(reading(1)["sys"], fs=[["/", 88, 5, 1]])); self.assertEqual(self.msgs(), [])
        self.al.baseline = False; self.feed(3, sys=dict(reading(1)["sys"], fs=[["/", 88, 5, 1]])); self.assertEqual(self.msgs(), [])

    def test_report(self):
        self.t = time.time() - 1801; self.feed(30, db=[100, 5, 9], web={"a": [100, 3, 1]}); self.rec(f"Accepted publickey for root from 203.0.113.25 port 1 ssh2: ED25519 {FP}")
        for d in (1, 7):
            x = report.build(self.c, self.db, d)
            for w in ("PERFORMANCE", "SSH AND SECURITY", "APPLICATIONS", "OVERALL: WARNING", "203.0.113.25", "Limits and missing data"):
                self.assertIn(w, x)

    def test_empty_report(self):
        self.assertIn("No readings", report.build(self.c, self.db))


class Delivery(Base):
    def setUp(self):
        super().setUp(); self.out, self.mode = tempfile.mktemp(dir=T), tempfile.mktemp(dir=T)
        self.p = subprocess.Popen([sys.executable, ROOT + "/tests/fake_telegram.py", self.out, self.mode, "18081"]); time.sleep(.7); self.logs = []
        self.snd = telegram.Sender(self.c, self.db, ("TOKENVALUE", "42"), lambda *a: self.logs.append(" ".join(map(str, a))), gap=0)

    def tearDown(self):
        self.p.kill(); self.p.wait()

    def state(self):
        return [r[0] for r in self.db.q("SELECT state FROM outbox ORDER BY id")]

    def sent(self):
        return [json.loads(l)["text"] for l in open(self.out, encoding="utf-8")] if os.path.exists(self.out) else []

    def test_ok(self):
        self.db.send("report", 2, "report"); self.db.send("urgent", 0); self.snd.step(); self.snd.step()
        self.assertEqual(self.sent(), ["urgent", "report"]); self.assertEqual(self.state(), ["sent"] * 2); self.assertEqual(self.db.one("SELECT min(msgid) FROM outbox"), 1)

    def test_retry_then_ok(self):
        for m in ("500", "429"):
            open(self.mode, "w").write(m); self.db.send(m, 0); self.snd.step(); self.assertEqual(self.state()[-1], "wait"); self.assertGreater(self.snd.pause, time.time())
            open(self.mode, "w").write("ok"); self.snd.pause = 0; self.db.q("UPDATE outbox SET next=0"); self.snd.step(); self.assertEqual(self.state()[-1], "sent")

    def test_bad_token_not_claimed(self):
        open(self.mode, "w").write("401"); self.db.send("x", 0); self.snd.step(); self.assertEqual(self.state(), ["wait"]); self.assertIsNone(self.db.get("telegram_ok"))
        self.assertNotIn("TOKENVALUE", " ".join(self.logs))

    def test_group_gets_new_id(self):
        open(self.mode, "w").write("moved"); self.db.send("a", 0); self.db.send("b", 0); self.snd.step(); self.snd.step()
        self.assertEqual(self.state(), ["sent"] * 2); self.assertEqual(self.sent(), ["a", "b"])

    def test_bot_removed_from_group_keeps_alerts(self):
        open(self.mode, "w").write("400"); self.db.send("a", 0); self.snd.step(); self.assertEqual(self.state(), ["wait"])

    def test_many_logins_all_listed(self):
        for i in range(100):
            self.rec(f"Accepted publickey for root from 203.0.113.25 port {40000 + i} ssh2: ED25519 {FP}")
        for _ in range(100):
            self.snd.step()
        j = "\n".join(self.sent()); self.assertTrue(all(f"port: {40000 + i}\n" in j for i in range(100))); self.assertLess(len(self.sent()), 20)
        self.assertTrue(all(telegram.units(x) <= 4096 for x in self.sent()))

    def test_queue_limit_keeps_critical(self):
        self.db.maxq = 5
        for i in range(5):
            self.db.send("c", 0)
        self.db.send("r", 2); self.assertEqual(self.state(), ["wait"] * 5 + ["dropped"])



class ActivityTests(Base):
    def setUp(self):
        super().setUp(); self.c.update(SERVER_NAME="Shop Test Server"); self.t = int(time.time()) - 600; self.n = 0
        activity.AUDIT = tempfile.mktemp(dir=T); self.f = open(activity.AUDIT, "wb", buffering=0); self.addCleanup(self.f.close)

    def user(self, typ, ses, pid, exe="/usr/sbin/sshd", ip="203.0.113.9"):
        self.n += 1
        self.f.write(f"type={typ} msg=audit({self.t}.1:{self.n}): pid={pid} uid=0 auid=0 ses={ses} msg='op=PAM:x acct=\"root\" exe=\"{exe}\" hostname={ip} addr={ip} terminal=ssh res=success'\n".encode())

    def run_(self, ses, pid, ppid, *argv, hexa=False):
        self.n += 1
        self.f.write(f"type=SYSCALL msg=audit({self.t}.1:{self.n}): arch=c000003e syscall=59 success=yes exit=0 ppid={ppid} pid={pid} auid=0 tty=pts0 ses={ses} comm=\"x\" key=\"k\"\x1dARCH=x\n".encode())
        a = " ".join(f"a{i}=" + (v.encode().hex().upper() if hexa or " " in v or '"' in v else f'"{v}"') for i, v in enumerate(argv))
        self.f.write(f"type=EXECVE msg=audit({self.t}.1:{self.n}): argc={len(argv)} {a}\n".encode())

    def session(self):
        self.user("USER_START", 77, 100)
        self.run_(77, 101, 100, "sh", "-c", "/usr/bin/env -i run-parts /etc/update-motd.d"); self.run_(77, 102, 101, "run-parts", "x")
        self.run_(77, 103, 100, "-bash"); self.run_(77, 104, 103, "groups")
        self.run_(77, 105, 103, "nano", "/etc/nginx/nginx.conf"); self.run_(77, 106, 103, "./deploy.sh"); self.run_(77, 107, 106, "innerprog")
        self.run_(77, 108, 103, "mysqldump", "-uroot", "-pHunter2", "shop"); self.run_(77, 109, 103, "touch", "two words")
        self.user("USER_START", 88, 200, "/usr/sbin/cron"); self.run_(88, 201, 200, "sh", "-c", "cronjob")

    def test_detail(self):
        self.session(); self.user("USER_END", 77, 100)
        r = activity.answer(self.c, self.db, "/did_S77@example_bot")
        for x in ("nano /etc/nginx/nginx.conf", "deploy.sh", "mysqldump -uroot -p[removed] shop", "touch two words", "203.0.113.9", "Commands: 4 "):
            self.assertIn(x, r)
        for x in ("Hunter2", "innerprog", "run-parts", "cronjob", "groups"):
            self.assertNotIn(x, r)

    def test_list_and_addressing(self):
        self.session()
        r = activity.answer(self.c, self.db, "/activity")
        self.assertIn("/did_S77", r); self.assertIn("still connected", r); self.assertNotIn("S88", r); self.assertTrue(r.startswith("🖥 Shop"))
        self.assertIsNotNone(activity.answer(self.c, self.db, "/activity shop 2d")); self.assertIn("No SSH sessions", activity.answer(self.c, self.db, "/activity 192.0.2.1"))
        for x in ("/activity blog", "/did_B77", "hello", "/start", "", "/did_S77; ls"):
            self.assertIsNone(activity.answer(self.c, self.db, x) if x != "/did_S77; ls" else activity.answer(self.c, self.db, "/did_S77;"), x)

    def test_remote_command_and_piped_script(self):
        self.user("USER_START", 77, 100); self.run_(77, 101, 100, "bash", "-c", "timeout 40 bash -s"); self.run_(77, 101, 100, "timeout", "40", "bash", "-s")
        self.run_(77, 102, 101, "bash", "-s"); self.run_(77, 103, 102, "systemctl", "restart", "nginx")
        r = activity.answer(self.c, self.db, "/did_S77")
        self.assertIn("systemctl restart nginx", r); self.assertEqual(r.count("timeout 40"), 1)

    def test_newer_sshd_and_empty_sessions(self):
        self.user("USER_START", 77, 100); self.user("CRED_ACQ", 77, 111); self.run_(77, 111, 100, "bash", "-c", "touch /a; rm /b"); self.run_(77, 112, 111, "touch", "/a")
        self.user("USER_START", 78, 120); self.user("USER_END", 78, 120)
        r = activity.answer(self.c, self.db, "/did_S77"); self.assertIn("touch /a; rm /b", r); self.assertIn("Commands: 1 ", r)
        r = activity.answer(self.c, self.db, "/activity"); self.assertIn("Sessions: 2 | Commands: 1", r); self.assertNotIn("S78", r)

    def test_secrets_hidden(self):
        S = "S3cretValue"
        for a in (["mysql", "-p" + S], ["mysql", "--password=" + S], ["sshpass", "-p", S, "ssh", "h"], ["curl", "-u", "bob:" + S, "http://x"], ["curl", "-H", "Authorization: Bearer " + S], ["x", "--token", S],
                  ["env", "DB_PASSWORD=" + S, "x"], ["git", "clone", f"https://u:{S}@h/r"], ["mysql", "-e", f"CREATE USER a IDENTIFIED BY '{S}'"], ["redis-cli", "-a", S], ["htpasswd", "-b", "f", "u", S],
                  ["bash", "-c", f"echo root:{S} | chpasswd"], ["bash", "-c", f"mysql -u root -p{S} db"], ["bash", "-c", f"curl -u a:{S} x"], ["psql", f"postgres://a:{S}@h/d"], ["openssl", "rsa", "-passin", "pass:" + S]):
            self.assertNotIn(S, activity.show(a), a); self.assertNotIn(S, activity.script(" ".join(a)), a)

    def test_only_the_group_is_answered(self):
        self.session(); now = time.time(); box = []
        old, activity.updates = activity.updates, lambda t: box
        self.addCleanup(setattr, activity, "updates", old)
        m = lambda i, chat, text="/activity", age=0: dict(update_id=i, message=dict(chat=dict(id=chat), date=now - age, text=text))
        box[:] = [m(1, -5)]; activity.poll(self.c, self.db, ("t", "-5"), []); self.assertEqual(self.msgs(), [])      # asked before the start
        box += [m(2, 99), m(3, -5, age=5000), m(4, -5, "hi")]; activity.poll(self.c, self.db, ("t", "-5"), []); self.assertEqual(self.msgs(), [])
        box += [m(5, -5)]
        for _ in range(2):
            activity.poll(self.c, self.db, ("t", "-5"), [])
        self.assertEqual(len(self.msgs("reply")), 1)
        box[:] = [m(i, -5) for i in range(6, 30)]; activity.poll(self.c, self.db, ("t", "-5"), []); self.assertEqual(len(self.msgs("reply")), 7)

    def test_not_recording(self):
        activity.AUDIT = "/nonexistent/audit.log"; self.assertIn("not available", activity.answer(self.c, self.db, "/activity"))


if __name__ == "__main__":
    unittest.main(warnings="ignore")
