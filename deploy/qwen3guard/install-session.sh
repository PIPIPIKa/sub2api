#!/bin/bash
set -euo pipefail
umask 077
cd /root/sub2api-colab
test "$(id -u)" = 0
if systemctl is-active --quiet sub2api-guard-session; then exit 1; fi
if test -e guard-session; then
    test "$#" = 2
    test "$2" = 'v2'
    cp -p guard-session guard-session.previous
    cp -p guard-session-v2.gz guard-session.gz
fi
gzip -dc guard-session.gz > guard-session.tmp
echo "$1  guard-session.tmp" | sha256sum -c -
chmod 700 guard-session.tmp session.py
mv guard-session.tmp guard-session
./session.py metrics
./session.py status
