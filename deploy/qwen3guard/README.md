# Qwen3Guard 的 Colab 异步审计会话

Colab 使用 T4 加载固定版本的 Qwen3Guard-Gen-0.6B，从源站主动领取加密任务并返回分类结果。源站不需要 Google 授权。运行时会接触解密后的提示词，接入前应确认数据处理授权，保持笔记本私有，并避免输出变量或保存请求正文。

## 支持范围

- Linux amd64、systemd（支持 LoadCredential）、Docker、Nginx、Python 3、OpenSSL 和 curl。安装脚本要求 root 权限。仅在目标主机满足下列条件时使用。
- 容器 `sub2api`、`sub2api-postgres` 和 `sub2api-redis` 共用 Docker 网桥，网关为 `172.18.0.1`。应用配置通过容器环境变量提供，须有固定的 `TOTP_ENCRYPTION_KEY`。主站健康检查为 `http://127.0.0.1:8080/health`。
- 审计进程监听 `172.18.0.1:18463` 和 `127.0.0.1:18464`，前者仅供内网 Bearer 认证，后者通过独立 Nginx 路径 `/_guard/exchange` 交换 NaCl Box 密文。服务端口不要映射到公网。
- Nginx 使用 `sites-available` 和 `sites-enabled` 同名链接。站点文件需包含指定域名的 `server_name`，且只有一个以四个空格缩进的 `location / {`，位于目标 HTTPS server 中。使用其他布局时需先调整安装脚本。

## 首次安装

在仓库的 `backend` 目录运行测试并构建 Linux 二进制。将两个二进制的 SHA-256 留在可信的构建端。

```bash
go test ./cmd/colab-guard ./cmd/guard-session ./internal/securityaudit
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o colab-guard ./cmd/colab-guard
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o guard-session ./cmd/guard-session
sha256sum colab-guard guard-session
gzip -c guard-session > guard-session.gz
```

将 `colab-guard`、`guard-session.gz`、本目录中的 `session.py` 和 Shell 脚本传至源站的 `/root/sub2api-colab/`。使用两个未压缩程序的摘要分别设置 `GUARD_SHA256` 和 `SESSION_SHA256`。用实际的 HTTPS 主机名与站点文件名替换示例值。若两者相同可省略最后一个参数。

```bash
cd /root/sub2api-colab
bash install.sh "$GUARD_SHA256" audit.example.com audit.conf
bash install-session.sh "$SESSION_SHA256"
bash setup-supervisor.sh
./session.py register --backup "/root/sub2api-backups/guard-before-$(date +%s).json"
```

安装程序保存 Nginx 备份，位置记在 `backup-path`。首次登记要求提示词审计已关闭且队列为空，保留其他节点和策略，新增停用的 `colab-worker` 节点。请将该节点保留在审计池第一位。无需为后续配对重复安装。

## 生成私有笔记本

在源站运行 `/usr/local/bin/colab-guard public` 读取服务器公钥。在本地仓库根目录执行以下命令，并将生成的笔记本导入自己的 Colab。

```powershell
python deploy/qwen3guard/notebook.py (Read-Host '服务器公钥') 'https://audit.example.com/_guard/exchange'
```

选择 T4，点击“全部运行”。每次运行会生成新的临时密钥对。自检通过后，在 15 分钟内使用输出的 64 位十六进制公钥配对。不要传递私钥、Token 或 Google 凭据。

## 配对与验证

**仅验证连接**时在源站运行以下命令。配对会执行三条合成推理，`probe-node` 使用 sub2api 保存的凭据进行节点探测。两步都不会启动生产审计。未配对或会话离线时模型列表返回 HTTP 503。

```bash
cd /root/sub2api-colab
read -r -p 'Colab public key: ' public_key
flock -n /run/lock/sub2api-colab-pair.lock ./session.py pair "$public_key"
./session.py probe-node
```

**配对并启动异步审计**时，直接在源站运行 `bash connect.sh "$public_key"`。如果已单独配对并确认需要启动审计，运行 `systemctl start sub2api-guard-session`，不要再重复配对。

Windows 也可以在仓库根目录使用 PowerShell 7、Python 3.10、Paramiko 和本机的 `ssh_tool.py` 配对并启动。将 `audit-host` 换成 SSH 配置中明确指定了 HostName、User root 和 IdentityFile 的别名。可用 `SUB2API_SSH_ALIAS` 提供默认别名，或用 `-SshTool` 指定工具路径。

```powershell
.\deploy\qwen3guard\connect.ps1 -SshAlias audit-host -PublicKey (Read-Host '本次配对公钥')
```

## 运行与恢复

- `./session.py metrics` 查看推理状态，`./session.py status` 查看审计配置与队列。核对 `ready`、`mode=async_audit`、`async_agent_mode=true` 和 `redis=true`。默认沿用原分组与风险分类，4 个工作线程、64 项在途任务，每片 4000 字，单次超时 20 秒。普通通过事件默认不留存。队列满时可能丢审。
- 每次会话最多 12 小时或 10 万个分片，连续 30 分钟没有推理任务会退出。Colab 也可能提前回收运行时。模型列表探测不会延长空闲时间。运行结束后请释放 GPU。
- `systemctl stop sub2api-guard-session` 停止新任务并尝试恢复之前配置。已领取的任务可能继续处理。正常结束或失联超过 35 秒后，监控进程每 5 秒检查一次。恢复记录位于 `/etc/sub2api-colab/guard-session.json`，成功后归档至 `/root/sub2api-backups/`。主机重启时由 `sub2api-guard-recover` 检查未完成的恢复。
- 管理员中途保存配置会触发版本保护，需先人工核对并保留新配置。回退到不支持 Agent 模式的版本之前，应先停止审计，确认配置已恢复且队列排空。
