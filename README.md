# Server Watchman

A small security monitor for one Linux server. It sends alerts and daily reports to a Telegram group.

- **Tells you within seconds** when someone logs in by SSH
- **Watches** CPU, memory, disk, services, websites and certificates
- **Checks** your installed packages for known vulnerabilities once a day
- **Shows what a user did** when you type `/activity` in the group

It needs only Python 3. There is no central server, no dashboard and no open port.

> **Watchman is an alarm, not a lock.** It never blocks, updates, restarts or repairs anything. Use it together with a firewall, Fail2Ban, SSH keys and regular updates.

## Example alert

```text
🖥 My Server
Server IP: 203.0.113.10

🚨 CRITICAL — SSH LOGIN SUCCESS

Username: root (privileged)
Source IP: 198.51.100.25
IP Status: NEW IP
Authentication: Public key
Time: 02:14:35 AM IST

Verify immediately if this login was unexpected
```

*Shortened, with example addresses.*

## How it works

```text
SSH login --> system log --> agent.py --+
                             (always on) |
                                 ^       v
Every minute --> probe.py -------+    database --> Telegram group
                 (root, no network)      ^
                                         |
Daily ---------> vuln.py, report.py -----+
```

**What happens when someone logs in:**

1. The SSH service writes the login to the system log.
2. Watchman is following that log and reads the line immediately.
3. It checks whether the address or key is new, whether the user is root, and whether it is outside working hours.
4. It saves the login in its local database and puts a message in a queue.
5. It sends the message to Telegram over HTTPS. The message counts as delivered only when Telegram confirms it. If Telegram is unreachable, it is kept and retried.

### The parts

| File in `lib/watchman/` | Job | When it runs |
|---|---|---|
| `agent.py` | Main program: decides what needs an alert | Always |
| `ssh.py` | Understands login, sudo and new-account log lines | Inside the agent |
| `telegram.py` | Sends messages and retries | Inside the agent |
| `activity.py` | Answers `/activity` | Inside the agent, on request |
| `probe.py` | Reads CPU, memory, disk, services and logs | Every minute |
| `vuln.py` | Compares installed versions with public advisories | Daily, early morning |
| `report.py` | Builds the reports | 11:55 PM daily; weekly on Sunday |
| `common.py` | Settings, database, hiding secrets | Shared |

### Why it is split in two

- `probe.py` runs as **root** so it can read everything, but it has **no network access** and never sees the bot token.
- `agent.py` uses the network, but runs as a **limited user** without root rights.

So the part that talks to the internet does not control the server.

## What it alerts on

| Area | Examples |
|---|---|
| Logins | Every successful SSH login, new address, new key, many failed attempts |
| Accounts | New admin user, new authorized key, changed SSH settings |
| Server | High CPU, memory, load or disk use, out-of-memory, reboot |
| Services | A service, container, website or database that stops, many 5xx errors, expiring certificate |
| Fail2Ban | It stops (bans are listed in the reports) |
| Vulnerabilities | New critical findings, and flaws known to be exploited |

## Requirements

- Ubuntu with systemd (Python 3.10 or newer, with its standard library)
- Root access for installation
- A Telegram bot and a group

It has been used on Ubuntu only. Times and the report schedule are set to India time (`Asia/Kolkata`).

## Install

**1. Create the bot.** In Telegram, open [@BotFather](https://t.me/BotFather), send `/newbot`, and add the bot to your group.

**2. Download and create your settings.**

```bash
git clone https://github.com/dotex26/server-watchman.git
cd server-watchman
cp config/watchman.conf.template config/myserver.conf
nano config/myserver.conf      # name, IP and what to watch
```

**3. Install.** It starts in dry-run mode, so nothing is sent yet.

```bash
sudo ./install.sh myserver
```

**4. Add the bot token and group ID.** Type them into this file, never on a command line. Only root can read it.

```bash
sudo nano /etc/watchman/secrets.env
```

**5. Turn on sending.** Set `DRY_RUN=0` in `/etc/watchman/watchman.conf`, then:

```bash
sudo watchman test                # sends one harmless message
sudo systemctl restart watchman
sudo watchman health              # after about 8 minutes
```

The installer adds only Watchman's own files, services and user. It installs no packages.

## Commands on the server

| Command | Shows |
|---|---|
| `sudo watchman health` | Whether everything is working |
| `sudo watchman recent` | The last 20 security events |
| `sudo watchman report` | The report, without sending it (`report weekly` for 7 days) |
| `sudo watchman vulns` | All open vulnerability findings |
| `sudo watchman test` | Sends one test message |

## Ask what a user did

In the Telegram group:

| Type | Answer |
|---|---|
| `/activity` | Who logged in during the last 24 hours |
| `/activity 3d` | A longer period, up to 7 days |
| `/activity 198.51.100.25` | One address |
| `/activity shop` | Only the server with "shop" in its name |
| tap a `/did_…` link | The commands started in that session |

Only your alert group is answered. This is off by default because it needs the Linux audit log:

```bash
sudo apt install auditd
sudo cp audit/zz-watchman.rules /etc/audit/rules.d/
sudo augenrules --load
```

Then set `ACTIVITY=1` in `/etc/watchman/watchman.conf` and run `sudo systemctl restart watchman`. Tell your team that commands are recorded.

If several servers share one bot, give each a name that starts with a different letter, and a different `REPORT_DELAY`.

## Privacy

- Messages go to Telegram, including user names, IP addresses and, when asked, commands.
- The vulnerability check sends package names and versions to public services such as [OSV](https://osv.dev) and [NVD](https://nvd.nist.gov).
- Passwords and tokens are removed from messages by pattern matching. This cannot catch every form.
- Readings are kept for 35 days and events for 180 days, on the server only.

## Limits

- A server that is off or offline cannot send an alert. Add an outside uptime check for that.
- Someone with root access can stop Watchman or change its history.
- It can miss a break-in through a website that never uses SSH.
- Vulnerability results are version matches. They do not prove that a flaw can be reached.
- `/activity` does not show shell built-ins such as `cd`, what is typed inside `nano` or `mysql`, or SFTP file names.

## Tests

Run on Linux. They use a stand-in for Telegram and send nothing.

```bash
python3 tests/test_watchman.py
```

## Remove

```bash
sudo /opt/watchman/uninstall.sh            # keeps settings and history
sudo /opt/watchman/uninstall.sh --purge    # deletes them too
```

## License

[MIT](LICENSE)
