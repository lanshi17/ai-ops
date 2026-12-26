---
schema_version: 1
id: TASK-033
type: feature
name: "Run persistent child agent containers with isolated config and log rotation"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-033 — 子容器常驻运行、配置隔离与日志轮转

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local/lab persistent daemon checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-034.yaml`
Supersedes: none
Superseded by: none

## Objective

把 `lanshi-dev` 与 `lab` 子容器从一次性 `--once` 验证推进到常驻运行：在
Compose 示例中启用 `restart: unless-stopped`、禁用从父镜像继承的 HTTP
healthcheck（子容器无 HTTP 监听）、配置 JSON 日志轮转，并将子容器配置目录
与父容器密钥目录隔离（只读挂载 `data/agent-config/`，不挂载包含
`railway-parent.env` 的整个 `data/`）；在两台真实主机启动常驻容器并验证
立即上报、周期心跳和事件去重。

## Acceptance conditions

- AC-1: `deploy/agent/docker-compose.example.yml` 使用独立
  `data/agent-config` 目录挂载为 `/config:ro`、`healthcheck.disable: true` 和
  `json-file` 日志轮转（10m、3 文件）；README/operations 说明隔离配置目录与
  常驻运行命令，测试断言同步更新。
- AC-2: `lanshi-dev` 与 `lab` 的本地未入库常驻 Compose 完成相同配置：
  `restart=unless-stopped`、`read_only=true`、`cap_drop: ALL`、
  `no-new-privileges`、healthcheck disabled、日志轮转；容器 `/config` 仅
  包含 `scripts-manifest.yaml` 与 `scripts-inventory-policy.yaml`，不包含
  `railway-parent.env` 或 `agent.env`。
- AC-3: 两台主机容器状态 `running`，首轮均输出 `report` + `heartbeat`：
  - `lanshi-dev`: snapshot 8；120 scanned / 18 managed / 0 unmanaged /
    102 ignored / 1 unreadable / manifest_ok 21 / catalog 21 / masked 4 /
    runtime uncovered 3；incidents `created=0, deduplicated=7`；heartbeat online
  - `lab`: snapshot 9；39 scanned / 5 managed / 0 unmanaged / 34 ignored /
    0 unreadable / manifest_ok 7 / catalog 7 / masked 3 / runtime uncovered 0；
    incidents `created=0, deduplicated=2`；heartbeat online
- AC-4: 常驻循环在约 2 分钟后产生第二轮心跳（`lanshi-dev`
  02:28:49Z，`lab` 02:28:48Z），日志无 `*_error` 事件；容器 `Up` 且无
  unhealthy 状态；不使用 Token 值出现在日志/证据。
- AC-5: 全量 pytest、聚焦 agent 测试、示例 Compose `config`、文档链接检查、
  EPE verify/check 并提交；不修改主机脚本、不执行脚本、不关闭已有 13 个
  script-audit Incidents。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-025`, `TASK-033`
- ChangeSet: `CHANGE-033`
- Write scope: `deploy/agent/docker-compose.example.yml`, `deploy/agent/README.md`, `README.md`, `docs/operations.md`, `tests/test_machine_agent.py`, `docs/plans/TASK-033-persistent-child-agents.md`, `engineering/tasks/TASK-033.*`, `engineering/changesets/CHANGE-033.*`, `engineering/evidence/EVIDENCE-034.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan implemented, `TASK-026`–`TASK-032` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 现有应用镜像继承父容器 `HEALTHCHECK`（请求 `127.0.0.1:$PORT/health`）；
  子容器只跑 agent 循环，没有 HTTP 监听，常驻后会一直显示 `health: starting`/
  `unhealthy`。Compose 示例和两台主机本地配置显式 `healthcheck.disable: true`；
  容器进程退出由 `restart: unless-stopped` 拉起。
- 之前本地 compose 把整个 `data/` 挂载为 `/config`，会暴露其中的
  `railway-parent.env`（父服务管理员 Token/回调密钥）。改为独立的
  `data/agent-config/`（仅清单/策略），env 文件继续通过 `env_file` 注入；
  `lab` 本机同样把配置迁移到 `~/.config/aiops-agent/{config,agent.env}`。
- Compose 增加 `json-file` 日志轮转（`max-size=10m`, `max-file=3`）避免常驻
  输出无限增长；默认仍不发布端口、不挂载 Docker socket、不 privileged。
- `lanshi-dev` 当前环境 Docker bridge 出网受限，本地未入库 compose 使用
  `network_mode: host`；`lab` 使用默认 bridge 网络。两者均只读挂载 roots/
  systemd/cron 与精确运行时引用，不挂载父密钥目录。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / agent container config | `deploy/agent/docker-compose.example.yml`, `deploy/agent/README.md` | compose config + static tests + persistent run |
| 配置隔离/日志/healthcheck | 本地与 lab 未入库 Compose + operations/README 文档 | `data/agent-daemon-isolation-check.json` |
| 常驻上报/心跳 | `src/aiops/machine_agent.py`（已有 daemon 模式） | `data/agent-daemon-check.json`, daemon logs |

## Baseline / reproduction

Feature baseline at 2026-12-22T18:25:00Z UTC (2026-12-23T02:25Z CST) in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `bcfdccb` (clean worktree).
Only one-shot `--once` agent runs had been verified; no persistent agent
containers were running, example compose inherited HTTP healthcheck, had no
log rotation, and mounted the whole `data/` directory into `/config`.
Protected secret files/key contents were not read, printed, hashed into
evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Example compose config | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/agent/docker-compose.example.yml config > /dev/null` | exit 0; isolated config mount, healthcheck disabled and logging rotation validated | local check output |
| Full pytest | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-23T02:26:58Z–02:27:07Z) | passed (exit 0; 120 passed, 3 skipped) | `data/full-pytest-task033.log` |
| Focused agent tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_agent.py --disable-warnings` (2026-12-23T02:27:07Z–02:27:08Z) | passed (exit 0; 7 passed) | `data/focused-task033.log` |
| Local/lab persistent launch | `docker compose -f data/agent.compose.local.yml up -d --pull never`; `ssh lab-frp 'cd /home/yangzs/.config/aiops-agent && docker compose up -d --pull never'` | both exit 0; containers running with restart=unless-stopped, read_only, health disabled | `data/agent-daemon-up-local.log`, `data/agent-daemon-up-lab.log`, `data/agent-daemon-isolation-check.json` |
| Config isolation | `docker exec ... sh -c 'ls /config; test ! -e ...'` on both hosts; inspect mounts | `/config` only manifest/policy; parent secret and agent.env not mounted; lanshi mounts 27, lab 18 | `data/agent-daemon-isolation-check.json` |
| Initial daemon report/heartbeat | `docker logs` on both hosts after launch (heartbeats 02:26:47Z) | lanshi snapshot 8 (120/18/0/102/1, catalog 21, masked 4, runtime uncovered 3, incidents created 0/dedup 7); lab snapshot 9 (39/5/0/34/0, catalog 7, masked 3, runtime uncovered 0, incidents created 0/dedup 2); both heartbeat online, no errors | `data/railway-lanshi-dev-daemon.log`, `data/railway-lab-daemon.log`, `data/agent-daemon-check.json` |
| Periodic heartbeat | wait ~125s after launch; parse logs (capture 2026-12-23T02:29:25Z) | second heartbeat lanshi 02:28:49Z and lab 02:28:48Z; 2 heartbeats each; errors []; containers Up/health disabled | `data/agent-daemon-check.json`, `data/agent-daemon-second-heartbeat-captured-at.txt` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task033.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-033`; `/home/lanshi/.local/bin/epe verify --root . TASK-033` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task033.txt`, `data/epe-verify-task033.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 常驻容器现在持续运行并每 120 秒心跳、每 1800 秒上报快照（服务端每机器
  保留最近 20 份）；`lanshi-dev` 本地 compose 为未入库配置，`lab` 常驻
  Compose 位于 lab 本机 `~/.config/aiops-agent/`，均不包含父密钥。
- lanshi-dev Docker bridge 出网在沙箱环境受限，所以本地容器使用 host 网络；
  示例 compose 仍保持默认隔离网络，部署到网络正常的宿主时可用默认网络。
- 未修改主机运维脚本、未执行任何脚本或高风险 Action；Railway 上已有 13 个
  script-audit Incidents 仍为 `RECEIVED` 等待仓库所有者处置。
- 旧 audit 链中存在历史验证 RUN 目录被清理后的 `evidence_committed` 事件，
  运行旧任务 `epe check` 时会报告缺失；当前任务不修改历史审计链，后续可单独
  评估恢复/归档治理策略。
