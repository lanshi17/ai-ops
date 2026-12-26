---
schema_version: 1
id: TASK-035
type: feature
name: "Connect Railway notification-hub and add our local dsh-pi diagnosis agent"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-035 — 接入同 Railway 的 notification-hub 与本地 dsh-pi 诊断 agent

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-23)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local tests + Railway API restore + live dsh-pi + live notify; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-036.yaml`
Supersedes: none
Superseded by: none

## Objective

在同一 Railway workspace 中发现并连接已有 `notification-hub` 服务，同时把
AI 诊断后端改为使用我们自己的 `dsh-pi` CLI（保留本地 redaction、Schema、
Action 白名单/风险策略）：新增通用 `/notify` 兼容模式（实际 hub 为 MagicPush
网关，仅接受 title/content/level/channel/tags/metadata/type，不支持
actions/callback_url），更新 Railway aiops-api 环境变量，增加
`python -m aiops.ai.dsh_pi` 本地诊断/写入/通知 CLI，并用真实 Railway Incident
完成 dsh-pi 诊断和 notification-hub 真实送达验证。

## Discovery / recovery findings

- 同 Railway workspace 项目 `notification-hub`（环境 `production`，服务
  `notification-hub`）在线：公开域名 `https://notify.lanshi.dev` /
  `https://notification-hub-production-5923765a.up.railway.app`；
  `/health` 正常，`/api/version` 为 MagicPush `1.16.0`，活跃渠道
  `wxpusher/feishu/webhook/webhook2/websocket`。
- 其 `/notify` 使用 Bearer `NOTIFY_TOKEN`，只接受 `title/content/level/channel/
  tags/metadata/type` 字段并拒绝未知字段；没有 actions/callback_url 支持。
  因此既有 `NotificationAdapter` 的 rich payload 不能直接送达；新增
  `AIOPS_NOTIFICATION_ACTIONS_ENABLED=false` 通用模式，消息内附 Dashboard
  处理链接。
- 服务变量 `NOTIFY_TOKEN` 与 `CALLBACK_SIGNING_SECRET` 已只读核对并写入
  Railway `aiops-api` 环境变量与本地未入库 env（600），未打印/未入库/未进证据。
- 发现 Railway `aiops-api` 在 02:57 被 GitHub 自动部署 `799062c6`（旧提交
  `08fff3d`，缺少 whoami/users/machines 路由）覆盖；本轮用
  `railway up --service aiops-api` 部署当前代码（deployment
  `966b78ef-1de3-45c6-b91e-1105457fbc39`，SUCCESS），恢复 owner admin
  (`lanshi`)、机器 `lanshi-dev`/`lab` 与 13 个 Incidents；并设置
  `AIOPS_AI_PROVIDER=dsh-pi`。GitHub 自动部署连接风险仍保留待 owner 决策。
- 本地 `dsh-pi` 位于 `/home/lanshi/.bun/bin/dsh-pi`；当前 harness 会重定向
  HOME，需 `AIOPS_DSH_PI_HOME=/home/lanshi` 或正常 host HOME 才能读取
  dsh-pi profile/credentials。`dsh-pi -p` smoke 返回严格 JSON。

## Acceptance conditions

- AC-1: `NotificationAdapter`/`build_approval_notification` 支持
  `include_actions/actions_enabled` 通用模式：仅输出 notification-hub 允许的
  字段，不发送 `actions/action_ttl_seconds/callback_url`；默认 rich 模式保持
  兼容；StackStorm `notify_approval` 使用 settings 开关；单元测试覆盖。
- AC-2: Railway `aiops-api` 环境变量包含 `AIOPS_NOTIFICATION_HUB_URL=
  https://notify.lanshi.dev`、`AIOPS_NOTIFICATION_HUB_TOKEN`、
  `AIOPS_NOTIFICATION_CHANNEL=default`、
  `AIOPS_NOTIFICATION_ACTIONS_ENABLED=false`、同步后的
  `AIOPS_CALLBACK_SECRET` 和 `AIOPS_AI_PROVIDER=dsh-pi`；本地
  `data/railway-parent.env`（600）同步，值未打印/未入证据。
- AC-3: 新增 `src/aiops/ai/dsh_pi.py`：`DshPiClient` 无 shell 调用
  `dsh-pi -p`，剥离 `AIOPS_*` token/secret 环境变量，不泄露密钥；复用
  `build_ai_input` redaction、`review_ai_output` 白名单/风险策略、
  `/ai-diagnosis` 写接口；CLI 支持 `--input`/`--incident`/`--no-write`/
  `--advance`/`--notify`/`--binary`/`--timeout`，错误码与脱敏输出稳定；
  `Settings.ai_provider` 写入 diagnosis event provider。
- AC-4: 单元测试覆盖 dsh-pi JSON/非法输出/超时/错误脱敏/策略拒绝/CLI
  write+advance+notify 流程、通用通知字段；全量 pytest 通过（126 passed,
  3 skipped）。
- AC-5: 真实 Railway Incident `INC-2026-5718D60403` 上执行 dsh-pi
  `--no-write --notify` 成功：proposed_action=`notify.send`、
  risk_level=`medium`、require_human=true、policy auto_executable=false；
  notification-hub 实际返回 `accepted=true, delivered=true`（request_id
  `0894542d-6cae-4803-bf36-1dc87235e4d7`，channel `default`，成功 1/1）；
  未修改 Incident 状态/诊断（no-write）。
- AC-6: 更新 docs/operations、README、`.env.example`、TASK-035 文档和
  脱敏证据；文档链接检查、EPE verify/check 并提交；不执行任何主机脚本或
  高风险 Action、不关闭已有 13 个 Incidents。

## Scope

- Target entities: `MOD-AI`, `MOD-ORCHESTRATION`, `MOD-APPROVAL`, `TASK-035`
- ChangeSet: `CHANGE-035`
- Write scope: `src/aiops/ai/dsh_pi.py`, `src/aiops/config.py`, `src/aiops/service.py`, `src/aiops/approvals/notification.py`, `stackstorm/packs/aiops/actions/notify_approval.py`, `tests/test_dsh_pi.py`, `tests/test_approval_callback.py`, `deploy/.env.example`, `docs/operations.md`, `README.md`, `docs/plans/TASK-035-connect-notification-hub-dsh-pi.md`, `engineering/tasks/TASK-035.*`, `engineering/changesets/CHANGE-035.*`, `engineering/evidence/EVIDENCE-036.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/railway-owner.env`, `data/aiops-agent-worker.env`, `data/railway-notification-hub-vars.json`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` implemented, `TASK-034` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 复用 `OpenClawAdapter` 的 `build_ai_input` -> client.request_diagnosis ->
  `review_ai_output` 链路；新增 `DshPiClient` 仅替换上游调用为
  `subprocess.run([binary, "-p", prompt])`。子进程 env 移除 `AIOPS_*TOKEN/
  SECRET/PASSWORD`，错误信息对密钥值做 `[REDACTED]` 替换；prompt 只包含
  `build_ai_input` 脫敏后的上下文与本地注册 action 列表。
- API 事件中 provider 值从硬编码 `openclaw` 改为
  `settings.ai_provider`（默认保持 openclaw，部署 env 设 dsh-pi）；
  `AIOPS_DSH_PI_HOME` 明确指定 dsh-pi profile HOME，避免 worker 环境 HOME
  不一致。
- 通用通知模式通过 `AIOPS_NOTIFICATION_ACTIONS_ENABLED=false` 关闭 rich
  fields；内容仍含 Dashboard `#incident/{id}` 链接和动作/风险/审批元数据。
- 本地未入库 worker env（`data/aiops-agent-worker.env`，600）组合 owner
  API token、notification-hub token/URL/channel 与 dsh-pi 配置，供本地
  agent CLI 使用；不得提交/打印。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-AI` / dsh-pi agent | `src/aiops/ai/dsh_pi.py`, `src/aiops/config.py`, `src/aiops/service.py` | `tests/test_dsh_pi.py` + live no-write diagnosis |
| `MOD-APPROVAL` / generic notification | `src/aiops/approvals/notification.py`, `stackstorm/packs/aiops/actions/notify_approval.py` | `tests/test_approval_callback.py` + live delivered=true |
| Railway wiring/evidence | env updates + `railway up` restore + docs | `data/railway-notification-hub-discovery.json`, `data/railway-deploy-task035-summary.json`, `data/railway-service-post-task035.json` |

## Baseline / reproduction

Feature baseline at 2026-12-23T03:15:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `4ee6b2b` (clean worktree).
Notification adapter assumed rich actions/callback_url not supported by the
actual Railway MagicPush gateway; dsh-pi existed at
`/home/lanshi/.bun/bin/dsh-pi` but no repo integration; Railway aiops-api
service had been overwritten by older GitHub deployment 799062c6 lacking
multi-user routes. Protected secret files/key contents were not read/printed
into evidence/committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Railway discovery | `railway list --json`, service link to notification-hub, domains/health, variable keys only, source inspection | project/service online at notify.lanshi.dev; MagicPush 1.16.0; generic `/notify` whitelist confirmed; secret values not printed | `data/railway-notification-hub-discovery.json` |
| Railway env + restore deploy | `railway variable set ... --stdin --skip-deploys`; `railway up --service aiops-api --detach --json`; deployment poll | env keys present; deployment `966b78ef-1de3-45c6-b91e-1105457fbc39` SUCCESS at 2026-12-23T03:32:07Z; API restored | `data/railway-deploy-task035.json`, `data/railway-deploy-task035-summary.json`, `data/railway-service-post-task035.json` |
| Restored API/owner/machine checks | authenticated GET health/whoami/users/machines/incidents | health ok; owner `lanshi` admin/user_token; users 3; machines lab+lanshi-dev online; incidents 13 | `data/railway-service-post-task035.json` |
| Focused tests | `.venv/bin/pytest -q -o addopts='' tests/test_dsh_pi.py tests/test_approval_callback.py tests/test_ai_adapter.py --disable-warnings` | passed (20 passed) | `data/focused-task035.log` |
| Full pytest | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-23T03:30:43Z–03:30:53Z) | passed (126 passed, 3 skipped) | `data/full-pytest-task035.log` |
| Live dsh-pi diagnosis + notify | `python -m aiops.ai.dsh_pi --incident INC-2026-5718D60403 --no-write --notify` with local worker env (03:32:33Z–03:32:46Z) | exit 0; proposed_action `notify.send`, risk medium, require_human true, policy auto_executable false; notification accepted/delivered true, request_id `0894542d-6cae-4803-bf36-1dc87235e4d7`, channel default, 1/1 success; no production mutation | `data/dsh-pi-live-diagnosis-no-write.json`, `data/railway-notification-live-check.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task035.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-035`; `/home/lanshi/.local/bin/epe verify --root . TASK-035` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task035.txt`, `data/epe-verify-task035.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- Railway `aiops-api` 仍与 GitHub `lanshi17/ai-ops` 存在自动部署关联：旧提交
  `08fff3d` 的自动部署覆盖了服务；本轮已用 `railway up` 恢复，但如果 GitHub
  再次推送可能覆盖当前代码。需要仓库所有者决定断开自动部署还是同步推送当前
  提交（不得未经授权 force push/改仓库设置）。
- MagicPush 通用 `/notify` 没有一次性 action 链接/回调；审批通过 Dashboard
  链接人工处理；API 的 `/callbacks/notification-hub` 与 action 绑定仍保留给
  具备该能力的 notification-hub 版本。
- 真实 dsh-pi 运行依赖 `/home/lanshi` 下的 dsh-pi profile/credentials；
  worker 需在正常 HOME 或设置 `AIOPS_DSH_PI_HOME=/home/lanshi`；本次 live
  验证为 `--no-write --notify`，未改变真实 Incident 状态；下一次可让 owner
  选择具体 Incident 执行 `--advance --write --notify`。
- Alertmanager/Zabbix 外部发送端仍未配置指向 Railway webhook；接收端/Token
  已就绪，本轮未创建测试 Incident。
