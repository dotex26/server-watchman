#!/bin/bash
# usage: ./install.sh <NAME>      uses config/<NAME>.conf, which you copy from config/watchman.conf.template
# Adds only watchman's own files, units and user. Installs no packages and edits no existing file.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
CONF="config/${1:?Give the name of your settings file, for example myserver}.conf"; [ -f "$CONF" ] || { echo "No such file: $CONF"; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is required"; exit 1; }
python3 -I -c 'import sys,sqlite3,ssl; assert sys.version_info>=(3,10)' || { echo "Python 3.10+ with sqlite3 and ssl is required"; exit 1; }
[ "$(df --output=avail -m /var/lib | tail -1)" -gt 500 ] || { echo "Less than 500 MB free; stopping"; exit 1; }
id watchman >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin watchman
install -d -m 755 /opt/watchman /opt/watchman/lib /opt/watchman/lib/watchman
install -m 644 lib/*.py /opt/watchman/lib/; install -m 644 lib/watchman/*.py /opt/watchman/lib/watchman/
python3 -I -m compileall -q /opt/watchman/lib
install -d -m 750 -g watchman /etc/watchman
[ -f /etc/watchman/watchman.conf ] && echo "Keeping the existing /etc/watchman/watchman.conf" || install -m 640 -g watchman "$CONF" /etc/watchman/watchman.conf
[ -f /etc/watchman/secrets.env ] || install -m 600 config/secrets.env.template /etc/watchman/secrets.env
install -m 755 watchman.sh /usr/local/sbin/watchman; install -m 755 uninstall.sh /opt/watchman/uninstall.sh
install -m 644 systemd/* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now watchman-probe.timer watchman-vuln.timer watchman-daily.timer watchman-weekly.timer watchman.service
echo; grep -E '^(SERVER_NAME|DRY_RUN)=' /etc/watchman/watchman.conf
echo "Installed. In about 8 minutes run:  watchman health"
