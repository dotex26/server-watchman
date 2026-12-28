#!/bin/bash
# Command-line tool. Runs as the unprivileged watchman user.
[ "$(id -u)" = 0 ] || { echo "Run this as root (sudo watchman ...)"; exit 1; }
case "$1" in
  test) exec systemd-run --quiet --collect --wait --pipe -p User=watchman -p StateDirectory=watchman -p LoadCredential=telegram:/etc/watchman/secrets.env \
          /usr/bin/python3 -I /opt/watchman/lib/run.py test;;
  activity) cd / && exec setpriv --reuid=watchman --regid=watchman --groups=adm /usr/bin/python3 -I /opt/watchman/lib/run.py "$@";;
  *) cd / && exec setpriv --reuid=watchman --regid=watchman --clear-groups /usr/bin/python3 -I /opt/watchman/lib/run.py "$@";;
esac
