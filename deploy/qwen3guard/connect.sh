#!/bin/bash
# Run on the source host with the public key displayed by this Colab session.
set -euo pipefail
umask 077
cd /root/sub2api-colab
test "$(id -u)" = 0
test "$#" = 1 && [[ "$1" =~ ^[0-9a-f]{64}$ ]] || exit 2
exec 9>/run/lock/sub2api-colab-pair.lock
flock -n 9
test ! -e /etc/sub2api-colab/guard-session.json
systemctl is-active sub2api-colab
if systemctl is-active --quiet sub2api-guard-session; then exit 1; fi
./session.py pair "$1"
curl --max-time 4 -fsS http://127.0.0.1:8080/health
echo
systemctl start sub2api-guard-session
sleep 6
./session.py metrics
./session.py status
systemctl is-active sub2api-guard-session
test -f /etc/sub2api-colab/guard-session.json
curl --max-time 4 -fsS http://127.0.0.1:8080/health
echo
