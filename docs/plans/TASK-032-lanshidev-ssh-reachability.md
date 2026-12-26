---
schema_version: 1
id: TASK-032
type: feature
name: "Fix lanshidev SSH alias reachability"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-032 — lanshidev SSH 别名可达性修复

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: low
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (SSH alias command verified; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-033.yaml`
Supersedes: none
Superseded by: none

## Objective

修复 `ssh lanshidev` 在当前主机的可达性：查明别名解析失败原因（SSH 配置
仅指定 user `lanshi`，没有 HostName/Port/IdentityFile，`lanshidev` 无 DNS
记录；本机 LAN 主机名为 `lanshi-MS-7D99`，sshd 实际监听 58222 并由本机
frpc 将 `home-ssh` 本地 58222 映射到远端 `134.175.233.145:20022`），将
该别名补齐到可用的 FRP 隧道入口与 `home_ed25519` 密钥，并验证
`ssh lanshidev` 非交互登录成功。

## Acceptance conditions

- AC-1: 诊断确认 `lanshidev` 无 DNS 解析、原 SSH 配置缺 HostName/Port/
  IdentityFile；本机 hostname `lanshi-MS-7D99`，sshd 监听 0.0.0.0:58222，
  本地 frpc `home-ssh` 将 localPort 58222 映射为 server
  `134.175.233.145:20022`。
- AC-2: 不读取/打印/提交任何私钥内容、不修改主机运维脚本；仅在本地
  `~/.ssh/config`（600）追加 `Host lanshidev` 的 HostName
  `134.175.233.145`、Port `20022`、User `lanshi`、IdentityFile
  `~/.ssh/home_ed25519`、`IdentitiesOnly yes`。
- AC-3: 验证 `ssh -o BatchMode=yes lanshidev` 返回 exit 0，目标 hostname
  `lanshi-MS-7D99`、用户 `lanshi`；`ssh -G lanshidev` 显示解析后的
  HostName/Port/密钥 basename；证据不含密钥材料或配置全文。
- AC-4: 更新 TASK-031 记录并保存脱敏检查 JSON/命令日志，文档链接检查、
  EPE verify 并提交；不改变已部署的 Railway/lab/lanshi-dev 容器状态。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `TASK-031`, `TASK-032`
- ChangeSet: `CHANGE-032`
- Write scope: `docs/plans/TASK-031-lab-container-onboarding.md`, `docs/plans/TASK-032-lanshidev-ssh-reachability.md`, `engineering/tasks/TASK-032.*`, `engineering/changesets/CHANGE-032.*`, `engineering/evidence/EVIDENCE-033.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan implemented, `TASK-031` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 先确认 `ssh -G lanshidev` 仅得到 `hostname lanshidev/user lanshi/port 22`
  且无显式 IdentityFile；`dig @192.168.31.1 lanshidev.lan` 返回 NXDOMAIN，
  路由器只认识 `lanshi-MS-7D99.lan -> 192.168.31.238`；本机 sshd 实际只监听
  58222（drop-in `zz-port.conf`），端口 22 无监听。
- 本机 frpc 配置（只读取非秘密字段）显示 `home-ssh` 代理
  `localPort=58222` → `remotePort=20022`，服务器 `134.175.233.145:7000`；
  用已有 `home_ed25519` 测试 `134.175.233.145:20022` 成功，
  `frp_ed25519` 不适用，确认映射方案。
- 在本地 `~/.ssh/config` 末尾追加 Host 块（不读取/打印原配置内容，保留
  600 权限）；之后 `ssh -o BatchMode=yes lanshidev` 成功。目标即本机
  `lanshi-MS-7D99`，因此 TASK-025 的 lanshi-dev 容器部署/验证记录仍有效。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `TASK-032` SSH alias | local `~/.ssh/config` appended Host block (not committed) | `ssh -G lanshidev`, `ssh lanshidev` exit 0 |
| Local FRP mapping | existing frpc `home-ssh` proxy 58222→20022 | non-secret frpc field inspection + SSH endpoint test |
| Docs/evidence | `docs/plans/TASK-031-lab-container-onboarding.md`, this task, EVIDENCE-033 | docs link check + EPE verify |

## Baseline / reproduction

Feature baseline at 2026-12-22T16:58:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `5ad8b42` (clean worktree).
`ssh lanshidev` failed with "Could not resolve hostname lanshidev"; local
sshd listened only on 58222; frpc mapped 58222 to 134.175.233.145:20022.
Protected secret files and private key contents were not read/printed; the
SSH config was appended without printing its existing content.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| DNS/listener diagnosis | `dig @192.168.31.1 lanshidev.lan`; `ss -ltn 'sport = :22'`; sshd config ports | NXDOMAIN; no port 22 listener; sshd listens 58222 (drop-in `zz-port.conf`) | `data/lanshidev-ssh-check.json` |
| FRP mapping diagnosis | local frpc config non-secret fields and `ss`; grep sshd config ports | `home-ssh` localPort 58222 -> remotePort 20022 on 134.175.233.145 | `data/lanshidev-ssh-check.json` |
| SSH alias fix | append Host `lanshidev` config block in local `~/.ssh/config` (mode 600); `ssh -G lanshidev` | HostName 134.175.233.145, Port 20022, User lanshi, identityfile home_ed25519; file mode 600 preserved | `data/lanshidev-ssh-check.json` |
| Non-interactive login | `ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new lanshidev 'hostname; id -un'`; then plain `ssh -o BatchMode=yes lanshidev ...` | exit 0; hostname `lanshi-MS-7D99`, user `lanshi`, remote forward 127.0.0.1:34062 -> local sshd 58222 | `data/lanshidev-ssh-check.json`, `data/lanshidev-ssh.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task032.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-032`; `/home/lanshi/.local/bin/epe verify --root . TASK-032` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task032.txt`, `data/epe-verify-task032.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 本地 SSH 配置采用追加 Host 块；原文件已有同名 Host 块（仅设 User），
  当前有效解析为追加块提供的 HostName/Port/IdentityFile，若未来整理
  `~/.ssh/config` 建议合并重复块并保留 `home_ed25519` 映射。
- FRP 隧道可用性依赖本机 frpc 与远端 `134.175.233.145` 服务在线；公网
  入口端口 20022 已实测可达，私钥 `home_ed25519` 未输出/未改权限。
- 本次只修复 `lanshidev` 别名；其他未解析别名（如 `lanshi-dev` 指向
  154.219.116.46:64709）未改动，若需纳管另确认。
