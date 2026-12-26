---
schema_version: 1
id: TASK-038
type: feature
name: "Mount lab actions-runner bin read-only and disposition runsvc.sh"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-038 — lab 子容器只读挂载 actions-runner bin 目录

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-24)
Risk: low
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (lab container/runtime audit checks; EPE check blocked by pre-existing architecture gate)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-039.yaml`
Supersedes: none
Superseded by: none

## Objective

将 lab 主机 `actions-runner-upc.service` 引用的 runner 执行目录以只读方式挂载到
lab 子容器，并为 `runsvc.sh` 登记 `out_of_scope` disposition，使 runtime
audit 不再存在 `missing_path` 未覆盖项。

## Acceptance conditions

- AC-1: lab Compose 增加
  `/home/yangzs/actions-runner/UltraPhenoCards_agent/bin` 的只读挂载；不挂载包含
  `.credentials`/`.env` 的 runner 根目录。
- AC-2: lab 本地 manifest roots 增加
  `/home/yangzs/actions-runner/UltraPhenoCards_agent/bin/runsvc.sh` 单文件，
  inventory policy 将其登记为 `out_of_scope`；容器内 `runsvc.sh` 可读且只读
  挂载，`.credentials`/`.env`/`.credentials_rsaparams` 不可见。
- AC-3: 重建 lab 容器后首轮 report 成功：`runtime_ok=true`、
  `runtime_uncovered_count=0`（`ignored` 与 `scanned` 各 +1），heartbeat
  online，无 `*_error` 事件，日志无 Token 值；约 2 分钟后观察到第二周期心跳。
- AC-4: 既有容器安全边界保持：`running`、`restart=unless-stopped`、
  `read_only`、`cap_drop ALL`、`no-new-privileges`、healthcheck disabled、
  `json-file` 10m×3、`/config` 仅 manifest/policy、无 Docker socket。
- AC-5: 记录脱敏检查 JSON/日志，运行文档检查与 EPE verify/check 并提交；
  不修改主机脚本、不执行脚本或高风险 Action、不修改既有 Incidents。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `TASK-025`, `TASK-038`
- ChangeSet: `CHANGE-038`
- Write scope: `docs/plans/TASK-038-lab-runner-bin-mount.md`,
  `engineering/tasks/TASK-038.*`, `engineering/changesets/CHANGE-038.*`,
  `engineering/evidence/EVIDENCE-039.yaml`, `engineering/evidence/RUN-*/**`,
  `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`,
  `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`,
  `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`,
  `data/railway-owner.env`, `data/aiops-agent-worker.env`,
  `data/railway-notification-hub-vars.json`, `data/agent.env`,
  `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline,
  `TASK-025` plan implemented, `TASK-037` implemented, `AGENTS.md` current,
  `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- `actions-runner-upc.service` 的 `WorkingDirectory` 与 `ExecStart` 指向
  `/home/yangzs/actions-runner/UltraPhenoCards_agent` 和其
  `/home/yangzs/actions-runner/UltraPhenoCards_agent/bin/runsvc.sh`。runner
  根目录包含 `.credentials`（644）、`.env`（644）与
  `.credentials_rsaparams`（600），直接挂载根目录会把凭据暴露给子容器，违反
  子容器不挂载密钥的边界；因此仅将实际需要的 `/home/yangzs/actions-runner/UltraPhenoCards_agent/bin` 目录按原绝对路径只读
  挂载，既使 runtime audit 能解析 `runsvc.sh`，又不暴露 runner 根目录凭据。
- `runsvc.sh` 是 GitHub Actions self-hosted runner 的 service 启动脚本，
  不属于固定 argv Action；在 lab 本地 manifest roots 中仅加入该单文件路径，
  并在 inventory policy 中登记 `out_of_scope`，因此 inventory 将其标记为
  `ignored`，runtime audit 分类为 `policy_ignored` 而不是
  `script_not_in_inventory`。只新增该文件扫描，不扫描 bin 下的 DLL/二进制。
- 仅修改 lab 本机 `~/.config/aiops-agent/` 未入库配置并重建容器，不修改
  lanshi-dev 或主机脚本；不读取 runner 凭据文件内容。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / runtime audit | `src/aiops/runtime_binding.py`, `src/aiops/script_inventory.py` (existing) | lab report `runtime_ok=true` / uncovered 0 |
| `TASK-025` / lab child container | lab `~/.config/aiops-agent/docker-compose.yml`、`~/.config/aiops-agent/config/scripts-manifest.yaml`、`~/.config/aiops-agent/config/scripts-inventory-policy.yaml` | compose up + docker inspect + isolation check |
| `TASK-038` / evidence | `engineering/evidence/EVIDENCE-039.yaml`, this record | logs/API check + EPE verify |

## Baseline / reproduction

Feature baseline at 2026-12-24T04:55:00Z UTC in `/mnt/data/Projects/Systems/03_aiops`
on HEAD `8d08179` (clean worktree). Lab child container had 18 mounts and its
runtime audit reported `runtime_uncovered_count=1` for
`/home/yangzs/actions-runner/UltraPhenoCards_agent/bin/runsvc.sh`
(`missing_path` from `actions-runner-upc.service`). Protected secret files,
runner credential contents, and Token values were not read/printed/committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Lab config update | add bin mount + runsvc.sh manifest root + policy `out_of_scope`; `docker compose config`; `docker compose up -d --pull never` (2026-12-24T04:58Z) | passed (exit 0; mount added, root/policy added, container recreated) | `data/agent-config-task038-lab.log`, `data/agent-deploy-task038-lab.log`, `data/lab-runner-mount-config-task038.txt` |
| Report/heartbeat | lab container `docker logs` after launch; second heartbeat capture; authenticated `GET /api/v1/machines/lab` | passed (snapshot 125: scanned 40 / managed 5 / ignored 35 / unmanaged 0 / unreadable 0; `runtime_ok=true`, `runtime_uncovered_count=0`; incidents created 0 / dedup 2; heartbeat online; no errors; no token in logs) | `data/railway-lab-daemon-task038.log`, `data/railway-api-lab-task038.json`, `data/lab-agent-deploy-check-task038.json` |
| Mount isolation/security | `docker inspect` + `docker exec ... ls /config`; check runner bin readable and credentials absent; token output scan | passed (`bin` mount ro, runner parent only contains `bin`; `.credentials`/`.env`/`.credentials_rsaparams` absent; `/config` only manifest/policy; read_only, cap_drop ALL, no-new-privileges, healthcheck NONE, json-file 10m×3; token_in_output=false) | `data/lab-agent-inspect-task038.json`, `data/lab-agent-isolation-task038.txt`, `data/lab-agent-token-scan-task038.txt` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/*.md` | passed after final edit (exit 0; see log) | `data/docs-check-task038.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe verify --root . TASK-038`; `/home/lanshi/.local/bin/epe check --root . --task TASK-038` | verify passed (exit 0; fresh RUN evidence); check blocked by pre-existing `EPE-ARCH-UNKNOWN` unassigned modules (`feishu.py`, `passwords.py`, `triage_worker.py`), not modified by this task | `data/epe-verify-task038.txt`, `data/epe-check-task038.txt`, `data/epe-graph-task038.log` |

## Risks / open questions

- 仅挂载 `/home/yangzs/actions-runner/UltraPhenoCards_agent/bin` 目录而非
  runner 根目录；若未来 `runsvc.sh` 需要读取 runner
  根目录中的其他非凭据文件，需要单独评估并精确增加只读挂载，不能挂载包含
  `.credentials`/`.env` 的根目录。
- lab 本地 manifest/policy 仍为未入库配置；本次只增加 `runsvc.sh` 单文件
  扫描与 `out_of_scope` disposition，不改变其他脚本的统计。
- `epe check` 仍被既有 `EPE-ARCH-UNKNOWN`（`feishu.py`、`passwords.py`、
  `triage_worker.py` 未登记 module map）阻塞；`epe verify` 通过。
- 未修改主机脚本、未执行任何脚本或高风险 Action；既有 script-audit
  Incidents 保持未处理。
