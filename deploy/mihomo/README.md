# 在 sub2api 中启用 Mihomo

此功能可选。HTTP、HTTPS、SOCKS5 和 SOCKS5H 沿用现有实现。SS、VMess、VLESS、Trojan、Hysteria2 和 TUIC 共用一个由 sub2api 启停的 Mihomo 子进程。应用镜像和发布包均不内置内核，需另行安装 [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35)（[GPL-3.0](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/LICENSE)）。

## 安装内核

在 Linux amd64 或 arm64 主机的仓库根目录执行。安装目录及其上级应由可信管理员控制，应用用户仅需读和执行权限。安装脚本使用 Bash、curl、gzip、GNU coreutils 和 cmp，从上游下载与主机架构匹配的压缩包，按脚本中固定的 SHA-256 校验后解压。已存在的同名文件若内容不同，脚本将拒绝覆盖。

```bash
sudo bash deploy/mihomo/install.sh /usr/local/libexec/sub2api
/usr/local/libexec/sub2api/mihomo-v1.19.35 -v
```

离线安装时将官方 `mihomo-linux-amd64-v1.19.35.gz` 或 `mihomo-linux-arm64-v1.19.35.gz` 的本地路径作为第二个参数，校验规则相同。该脚本只安装文件。应用和内核应使用同一 CPU 架构。

## Docker Compose

以下步骤适用于现有 Compose 实例。先备份数据库，确认 `.env`、项目名和基础 Compose 文件与现有实例一致。首次启动新版应用会执行数据库迁移，扩展 `proxies.password` 的容量。示例使用仓库根目录的 Dockerfile 构建包含本功能的应用；也可以改用已构建的对应镜像。

```bash
export SUB2API_MIHOMO_IMAGE=sub2api-local:mihomo
docker build -t "$SUB2API_MIHOMO_IMAGE" .
cd deploy
dc=(docker compose -f docker-compose.yml -f mihomo/compose.yml)
"${dc[@]}" config -q
"${dc[@]}" up -d --no-deps --pull never sub2api
"${dc[@]}" exec -T --user 1000:1000 sub2api /usr/local/bin/mihomo -v
```

- 若原来使用 `docker-compose.local.yml` 或 `docker-compose.standalone.yml`，务必将第一份文件替换为原文件，保留已有的其他覆盖文件和项目名。新实例先按[部署指南](../README.md)准备环境和依赖，首次启动改用 `"${dc[@]}" up -d`，允许 Compose 拉取并启动数据库和缓存。
- 将 `SUB2API_MIHOMO_IMAGE` 写入部署目录原有的 `.env`，后续更新继续使用相同的 `-f` 参数。若使用其他安装目录，将 `MIHOMO_HOST_BIN` 设为宿主机上可执行文件的绝对路径。覆盖文件将其只读挂载到容器的 `/usr/local/bin/mihomo`。容器内 `/tmp` 需要可写。
- 无需额外发布端口、特权模式或 TUN 设备。每个 sub2api 副本均需挂载内核。不要向宿主机或公网映射内部 SOCKS 端口。

## 直接运行或使用 systemd

使用包含本功能的 sub2api 程序，配置启动环境变量 `SUB2API_MIHOMO_BIN` 为绝对路径。使用仓库中的 [systemd 服务](../sub2api.service) 时，可用 `sudo systemctl edit sub2api` 添加以下内容，再运行 `sudo systemctl restart sub2api`。

```ini
[Service]
Environment=SUB2API_MIHOMO_BIN=/usr/local/libexec/sub2api/mihomo-v1.19.35
Environment=SUB2API_MIHOMO_PORT_BASE=24000
```

## 添加与检查

1. 用完整管理员账号打开「IP 管理」中的添加窗口。无有效节点时，显示「Mihomo 已启用，将在节点生效后启动」属于正常状态。启动日志出现 `Mihomo unavailable` 时，检查路径、权限、挂载和端口基数。
2. 在「标准添加」选择协议并粘贴单条分享链接，或在「节点与订阅」输入每行一条的链接、Base64 列表或不重定向的公网 HTTPS 订阅地址。点击「解析并预览」，核对所选节点后导入。每次最多 256 条、1 MiB，单条链接最多 16 KiB。仅导入一次，订阅变化后需重新导入或编辑节点替换同协议链接。不接收完整 Clash YAML、任意插件或关闭 TLS 验证的配置。
3. 检查「测试连接」和「质量检测」结果，确认出口 IP 后再绑定账号。完整管理员也可通过 `GET /api/v1/admin/proxies/mihomo/status` 核对 `enabled`、`running`、`nodes` 和 `error`。已加载节点数只反映本地监听状态，远端可用性需要单独探测。

## 运行边界与停用

- 监听地址为 `127.0.0.1`，端口为 `SUB2API_MIHOMO_PORT_BASE + 代理 ID`。默认基数为 24000，允许 1024 到 65534，端口总和不能超过 65535。预留足够的空闲端口，避免与同一网络命名空间中的其他服务冲突。Hysteria2 和 TUIC 还需允许到节点的出站 UDP。
- 远程订阅预览会过滤解析失败、包含非公网地址的节点。手动粘贴仍支持私有节点。预览仅检查当次 DNS 结果，后续解析可能变化。
- 分享链接包含凭据，沿用数据库的代理密码字段存储，未额外加密。预览接口会将待导入的链接返回给管理员浏览器，完整导出和备份也可能包含凭据。使用 HTTPS 管理站点，保护数据库、缓存、导出文件和系统临时目录，避免记录请求或响应正文。仅导入可信来源并核对节点地址，按部署环境限制出站访问。
- 内核配置由应用生成并写入私有临时目录。各节点使用独立的本地随机认证凭据。内核未就绪时，分配给该节点的新连接会失败。另行设置的代理到期回退策略仍按原配置生效。
- 停用前，先将使用这些节点的账号切换至可用出口并核对备用代理，再停用节点。Compose 部署移除本覆盖文件并保留支持当前数据库的应用镜像，重新创建 `sub2api` 服务。直接部署移除上述环境变量后重启应用。无需删除数据卷或缩小数据库字段。

## 在开发机复测

在 Linux 开发机将 `mihomo` v1.19.35 与 `sing-box` v1.14.10 放入 `PATH`。测试用 sing-box 模拟本地节点，部署时无需安装它。在仓库根目录运行以下命令。

```bash
cd backend
MIHOMO_TEST_CONFIG=1 MIHOMO_TEST_RUNTIME=1 go test -count=1 -v ./internal/pkg/mihomo
```

测试使用临时凭据、仅测试进程信任的证书和回环地址。检查六种协议的转发、错误证书拒绝、节点隔离、内核重启和配置恢复，无需真实订阅或上游账号。
