# 执行记录

## 2026-12-12 GPT-6.3 Astra 适配

- 从维护者 PR #9376 移植 GPT-6.3 Astra 的目录、转发、推理策略和计费适配，纳入 fork v0.2.28-p3。已通过[主分支完整 CI](https://github.com/PIPIPIKa/sub2api/actions/runs/48938001003)及安全扫描。[适配与核验记录](03-execution/20261212-gpt63-astra.md)

## 2026-12-07 同步官方 v0.2.28

- 已发布 [v0.2.28-p2](https://github.com/PIPIPIKa/sub2api/releases/tag/v0.2.28-p2)，包含 v0.2.27、v0.2.28 及 Antigravity 额度查询修正。五份安装包和双架构镜像验证通过，发布后[稳定版巡检](https://github.com/PIPIPIKa/sub2api/actions/runs/47802150287)显示已跟进。[升级影响与核验记录](03-execution/20261207-upstream-v0.2.28.md)

## 2026-12-07 官方稳定版检查

- 最近五次定时同步中，前三次因自动任务无权推送工作流文件而失败，后两次因网关和 Codex 模型目录出现合并冲突而中止。[最近失败任务](https://github.com/PIPIPIKa/sub2api/actions/runs/47783461825)
- 改为每天比较官方与 fork 已发布的 Latest，忽略 fork 的补丁后缀，将结果和版本说明链接写入 Actions 摘要。保留手动检查入口，追版合并及发布仍沿用人工维护流程。
- 本地对比确认旧流程需要写权限，七组检查覆盖待更新、已同步、fork 领先、版本数字排序、非法标签及查询失败。

## 2026-11-30 同步官方 v0.2.26

- 已发布 [v0.2.26-p1](https://github.com/PIPIPIKa/sub2api/releases/tag/v0.2.26-p1)，五份安装包下载校验通过，GHCR 版本标签和 latest 指向同一双架构镜像。协议收尾、额度耗尽及计费变化见[升级影响与验证记录](03-execution/20261130-upstream-v0.2.26.md)。

## 2026-11-28 同步官方 v0.2.25

- 已从官方稳定标签发布 [v0.2.25-p1](https://github.com/PIPIPIKa/sub2api/releases/tag/v0.2.25-p1)。五份安装包均已下载并验证 SHA-256，GHCR 的版本标签及 latest 指向同一双架构镜像。[同步与验证记录](03-execution/20261128-upstream-v0.2.25.md)

## 2026-11-23 同步官方 v0.2.24

- 从 fork `v0.2.22-p7` 合入官方 `328db26f4`，包含 `v0.2.24` 和随后的 VERSION 回写。fork 发布版本为 `v0.2.24-p1`。
- 合并时保留旧账号的订阅等级识别、Gemini 推理档位和模型目录能力，采用上游的固定额度查询端点和 Codex 音频判定。已通过定向 Go 回归和前端生产构建。
- Release、发布提交 CI 和 Security Scan 已通过。已核对五份安装包摘要及 GHCR 双架构索引。主分支随后修正了两个测试文件，本地四个相关 Go 包的完整单测通过。
- [同步与验证记录](03-execution/20261123-upstream-v0.2.24.md)

## 2026-11-19 Gemini 4 Neon 兼容修复与发布

- 请求：修复 `gemini-4-neon-high` / `xhigh` 的项目层兼容缺口并发布。
- 提交：`044d80f2a`，`fix(gemini): add Gemini 4 Neon compatibility`。
- 发布：`v0.2.22-p5`。
- 修改：补充 Neon 模型目录、默认映射、旧账号运行时透传、推理模型识别、Gemini 4 thinkingLevel 转换、原生 Gemini fallback 和前端白名单。
- 保留：工作区原有 Codex 模型列表补丁。
- 本地验证：前端构建、嵌入式 Go 构建、Neon 相关 Go 测试、前端模型白名单测试、`git diff --check` 均通过。
- CI 验证：Release 前端构建、5 个平台二进制构建、镜像发布、GitHub Release 和 Security Scan 均成功。
- 发布地址：<https://github.com/PIPIPIKa/sub2api/releases/tag/v0.2.22-p5>
- 环境限制：Windows 本地 release matrix 辅助测试受 Python 3.9、Git Bash 路径和权限限制，GitHub Actions Linux 环境已完成对应发布验证。

## 2026-11-19 Production model mapping cleanup

- Target：BWH production Sub2API accounts 39 `KONG-GOOGLE` and 40 `GAO-GOOGLE`.
- Backup：`/root/sub2api-backups/accounts-model-mapping-20261119T085116Z.sql`。
- Changed: removed `gemini-4-hydrogen-high/low/medium/xhigh` and consolidated Carbon tier keys into `gemini-4-carbon`.
- Preserved: all Argon mappings.
- Verification: both accounts have Carbon base, no Carbon tier keys, and no Hydrogen tier keys. Application container is `running healthy`, `/health` returned `{"status":"ok"}`。
