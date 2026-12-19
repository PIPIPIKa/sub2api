#!/bin/bash
set -euo pipefail
umask 077
if (( $# < 2 || $# > 3 )) || [[ ! $1 =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo 'Usage: install.sh SHA256 HTTPS_HOST [NGINX_SITE_FILENAME]' >&2
    exit 2
fi
host=$2
site=${3:-$host}
[[ "$host" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ && "$host" != *..* ]] || exit 2
[[ "$site" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || exit 2
cd /root/sub2api-colab
test "$(id -u)" = 0
network=$(docker inspect -f '{{.HostConfig.NetworkMode}}' sub2api)
[[ "$network" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || exit 2
test "$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$network")" = 172.18.0.1
echo "$1  colab-guard" | sha256sum -c -
chmod 700 /root/sub2api-colab
dir=/etc/sub2api-colab
unit=/etc/systemd/system/sub2api-colab.service
conf="/etc/nginx/sites-available/$site"
test -f "$conf"
test "$(readlink -f "/etc/nginx/sites-enabled/$site")" = "$conf"
test ! -e "$unit"
test ! -e "$dir"
test ! -e /usr/local/bin/colab-guard
test -z "$(ss -H -lnt '( sport = :18463 or sport = :18464 )')"
nginx -t
mkdir -p /root/sub2api-backups
back=$(mktemp -d /root/sub2api-backups/colab-XXXXXXXX)
cp -a "$conf" "$back/nginx"
echo "$back" > backup-path
echo "backup=$back"
rollback(){
 cp -a "$back/nginx" "$conf"
 nginx -t && systemctl reload nginx
 systemctl disable --now sub2api-colab.service || true
}
trap rollback ERR
install -d -m 0700 "$dir"
openssl rand 32 > "$dir/server.key"
openssl rand -hex 32 > "$dir/token"
echo unpaired > "$dir/peer"
install -m 0755 colab-guard /usr/local/bin/colab-guard
cat > "$unit" <<'UNIT'
[Unit]
Description=Qwen3Guard private inference queue for sub2api
After=docker.service network-online.target
Wants=docker.service
[Service]
DynamicUser=yes
LoadCredential=server.key:/etc/sub2api-colab/server.key
LoadCredential=peer:/etc/sub2api-colab/peer
LoadCredential=token:/etc/sub2api-colab/token
ExecStart=/usr/local/bin/colab-guard
MemoryMax=80M
CPUQuota=35%
TasksMax=30
LimitCORE=0
Environment=GOMEMLIMIT=48MiB GOMAXPROCS=2
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
Restart=on-failure
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 "$unit"
systemctl daemon-reload
systemctl enable --now sub2api-colab
sleep 1
systemctl is-active sub2api-colab
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' http://172.18.0.1:18463/v1/models)" = 401
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18464/exchange)" = 403
python3 - "$conf" "$host" <<'PY'
from pathlib import Path
import re
import sys
p=Path(sys.argv[1])
text=p.read_text()
needle='    location / {'
names = re.findall(r'^\s*server_name\s+([^;]+);', text, re.MULTILINE)
if not any(sys.argv[2] in line.split() for line in names):
    sys.exit('The selected Nginx site does not list this host')
if text.count(needle) != 1 or '/_guard/exchange' in text:
    sys.exit('Expected a single location / block and no existing exchange route')
block='''    location = /_guard/exchange {
        client_max_body_size 8k;
        client_body_buffer_size 16k;
        client_body_timeout 8s;
        access_log off;
        proxy_pass_request_headers off;
        proxy_http_version 1.1;
        proxy_set_header Host localhost;
        proxy_pass http://127.0.0.1:18464/exchange;
        proxy_connect_timeout 2s;
        proxy_read_timeout 15s;
        proxy_buffering off;
        proxy_cache off;
        add_header Cache-Control "no-store" always;
    }

'''
p.write_text(text.replace(needle,block+needle))
PY
nginx -t
systemctl reload nginx
sleep 1
# Loopback-only smoke test with no sensitive data, including on origin certificates.
test "$(curl --noproxy '*' -s -o /dev/null --max-time 5 -w '%{http_code}' -k --resolve "$host:443:127.0.0.1" -X POST "https://$host/_guard/exchange")" = 403
curl -fsS --max-time 5 http://127.0.0.1:8080/health
echo
/usr/local/bin/colab-guard public
trap - ERR
