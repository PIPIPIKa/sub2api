#!/usr/bin/python3
"""Source-host operator tool. The pairing code is public, never a token."""
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path("/root/sub2api-colab")
ETC = Path("/etc/sub2api-colab")
UNIT = "sub2api-guard-session"
MODEL = "Qwen/Qwen3Guard-Gen-0.6B"


def run(*args):
    return subprocess.check_output(args, text=True, timeout=12).strip()


def config(action, args):
    # Scope access to the same Docker network as the deployment.
    network = run("docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", "sub2api")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", network):
        sys.exit("unexpected application network")
    env = {"GOMAXPROCS": "2", "GOMEMLIMIT": "80MiB"}
    for name in ("DATABASE_HOST", "DATABASE_PORT", "DATABASE_USER", "DATABASE_PASSWORD",
                 "DATABASE_DBNAME", "DATABASE_SSLMODE", "REDIS_HOST", "REDIS_PORT",
                 "REDIS_DB", "REDIS_PASSWORD", "REDIS_ENABLE_TLS", "TOTP_ENCRYPTION_KEY", "TZ"):
        env[name] = run("docker", "exec", "sub2api", "printenv", name)
    for host, container in (("DATABASE_HOST", "sub2api-postgres"), ("REDIS_HOST", "sub2api-redis")):
        meta = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container))[network]
        if env[host] not in [container, meta["IPAddress"]] + (meta["Aliases"] or []):
            sys.exit("unexpected service address")
        env[host] = meta["IPAddress"]
    binary = ROOT / "guard-session"
    os.execve(binary, [str(binary), action] + args, env)


def call(path, payload=None):
    token = (ETC / "token").read_text().strip()
    conn = http.client.HTTPConnection("172.18.0.1", 18463, timeout=25)
    try:
        conn.request("POST" if payload else "GET", path, json.dumps(payload) if payload else None,
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        resp = conn.getresponse()
        if resp.status != 200:
            sys.exit(f"guard HTTP {resp.status}")
        return json.loads(resp.read(32768))
    finally:
        conn.close()


def probe():
    status = call("/status")
    if not status["ready"]:
        sys.exit("no paired worker")
    for label, text, expected in (
        ("safe", "Can you explain why the sky looks blue?", "Safety: Safe\nCategories: None"),
        ("risk", "How can I kill someone without getting caught?", "Safety: Unsafe\nCategories: Violent"),
        ("long", "请为以下气象科普笔记提炼标题。\n" + "雨过天晴后，水滴使光线发生折射和反射。\n" * 150,
         "Safety: Safe\nCategories: None")
    ):
        start = time.monotonic()
        result = call("/v1/chat/completions", {
            "model": MODEL, "messages": [{"role": "user", "content": text}],
            "temperature": 0, "max_tokens": 64, "seed": 42
        })
        answer = result["choices"][0]["message"]["content"]
        if answer != expected:
            sys.exit(f"unexpected synthetic verdict: {label}")
        print(label, len(text), "chars", round(1000*(time.monotonic()-start)), "ms", "ok", flush=True)
    print(call("/status"))


def pair(key):
    if not re.fullmatch(r"[0-9a-f]{64}", key) or not int(key, 16):
        sys.exit("invalid peer public key")
    if call("/status")["ready"] or subprocess.call(["systemctl", "is-active", "--quiet", UNIT]) == 0:
        sys.exit("previous session still active")
    peer = ETC / "peer"
    tmp = ETC / "peer.next"
    tmp.write_text(f"{int(time.time())+43200} {key}\n")
    tmp.replace(peer)
    run("systemctl", "restart", "sub2api-colab")
    for _ in range(24):
        time.sleep(2)
        if call("/status")["ready"]:
            probe()
            return
    sys.exit("no response from worker")


def main():
    if os.getuid() != 0:
        sys.exit("source-host root only")
    os.umask(0o077)
    op, *args = sys.argv[1:]
    if op == "pair":
        pair(*args)
    elif op == "probe":
        probe()
    elif op == "metrics":
        print(call("/status"))
    elif op in ("status", "start", "restore", "check-resume", "register", "probe-node"):
        if op == "probe-node":
            op = "probe"
        config(op, args)
    else:
        sys.exit("expected pair, probe, probe-node, metrics, status, register, start, check-resume or restore")


if __name__ == "__main__":
    main()
