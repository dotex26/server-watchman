#!/bin/bash
# usage: uninstall.sh [--purge]     Removes only watchman. --purge also deletes its settings and history.
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
U="watchman.service watchman-probe.timer watchman-vuln.timer watchman-daily.timer watchman-weekly.timer"
systemctl disable --now $U 2>/dev/null
systemctl stop watchman-probe.service watchman-inventory.service watchman-vuln.service 2>/dev/null
for f in watchman.service watchman-probe.service watchman-probe.timer watchman-inventory.service watchman-vuln.service watchman-vuln.timer \
         watchman-daily.timer watchman-weekly.timer watchman-report@.service watchman-fail@.service; do rm -f "/etc/systemd/system/$f"; done
systemctl daemon-reload; systemctl reset-failed 'watchman*' 2>/dev/null
rm -f /usr/local/sbin/watchman; rm -rf /opt/watchman /run/watchman-probe
if [ "$1" = --purge ]; then
  rm -rf /etc/watchman /var/lib/watchman /var/lib/watchman-probe; userdel watchman 2>/dev/null; echo "Removed, including settings and history."
else echo "Removed. Settings and history are kept in /etc/watchman and /var/lib/watchman (use --purge to delete them)."; fi
