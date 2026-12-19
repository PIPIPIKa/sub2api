#!/bin/bash
set -euo pipefail
umask 077
cd /root/sub2api-colab
test "$(id -u)" = 0
test -x ./guard-session && test -x ./session.py
test ! -e /etc/systemd/system/sub2api-guard-session.service
test ! -e /etc/systemd/system/sub2api-guard-recover.service
test ! -e /etc/sub2api-colab/guard-session.json
systemctl is-active sub2api-colab
cat > recover <<'RECOVER'
#!/bin/bash
set -euo pipefail
cd /root/sub2api-colab
file=/etc/sub2api-colab/guard-session.json
if ! test -f "$file"; then exit 0; fi
for step in 1 2 3 4; do
    if ./session.py restore --backup "$file"; then
        archive=$(mktemp /root/sub2api-backups/guard-session-XXXXXXXX)
        mv -T "$file" "$archive"
        echo "saved previous config $archive"
        exit 0
    fi
    sleep 5
done
echo 'manual review required: backup retained' >&2
exit 1
RECOVER
chmod 700 recover
cat > /etc/systemd/system/sub2api-guard-recover.service <<'UNIT'
[Unit]
Description=Restore original sub2api prompt audit settings after a reboot
Wants=docker.service
After=docker.service
ConditionPathExists=/etc/sub2api-colab/guard-session.json
[Service]
Type=oneshot
LimitCORE=0
UMask=0077
ExecStart=/root/sub2api-colab/recover
TimeoutStartSec=140
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/sub2api-guard-session.service <<'UNIT'
[Unit]
Description=Temporary sub2api asynchronous audit configuration
Requires=sub2api-colab.service
After=sub2api-guard-recover.service sub2api-colab.service docker.service
ConditionPathExists=!/etc/sub2api-colab/guard-session.json
[Service]
Type=simple
Environment=AUDIT_GROUP=0
EnvironmentFile=-/etc/sub2api-colab/scope
ExecStart=/root/sub2api-colab/session.py start --group $AUDIT_GROUP --agent
ExecStopPost=/root/sub2api-colab/recover
TimeoutStopSec=160
MemoryMax=132M
LimitCORE=0
UMask=0077
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths=/etc/sub2api-colab
RuntimeMaxSec=12h
UNIT
chmod 644 /etc/systemd/system/sub2api-guard-{session,recover}.service
systemd-analyze verify sub2api-guard-session.service sub2api-guard-recover.service
systemctl daemon-reload
systemctl enable sub2api-guard-recover.service
systemctl show sub2api-guard-session.service -p LoadState -p ActiveState
./recover
./session.py status
