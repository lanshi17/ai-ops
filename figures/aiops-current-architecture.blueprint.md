# Figure Blueprint — Unified AIOps Platform 当前架构

**Detail level:** conceptual-blueprint — 只保留当前结构、分层、模块与流向；不写版本、日期、计数、路径、状态。

**Selected template:** T2 分层系统架构 — 控制面/执行面分离和横向层次边界是这张图的核心，T2 的全宽层带比中心放射构图更清楚。

**Core message:** 模块化单体控制面持有唯一状态权威，主机侧 Worker 通过出向 HTTPS 拉取 Job，经 Action Wrapper 受控执行；AI 只做诊断，审批与执行策略仍由控制面负责。

**Reading order:** top → bottom：接入与协作 → 控制面 → 执行面 → 数据与状态；同一层内 left → right。

**Intended placement:** full width / architecture overview at 1200 px canvas → 16 px module labels ≈ 7 pt at 17 cm.

**Palette:** P2 slate-blue neutral — fills: canvas `#ffffff`, panel `#f8fafc`, node `#ffffff`, accent band `#eff6ff`, supporting/data `#f0fdf4`, strokes `#cbd5e1` / `#94a3b8` / `#3b82f6` / `#86b99a`, text `#1e293b` / `#475569` / `#64748b`, arrows `#64748b` / `#2563eb`.

**Icon family:** tabler (bundled offline, MIT) — one family for all software/system modules; license recorded per symbol and in `figures/ATTRIBUTION.md`.

**Icons (module → icon):**
- External services → `cloud`
- Monitoring sources → `alert-triangle`
- Feishu collaboration → `arrows-right-left`
- Operations console → `device-desktop`
- API / CLI clients → `api`
- API & identity → `shield-check`
- Incident core → `clipboard-text`
- Execution orchestration → `route`
- Governance & knowledge → `folders`
- Events & integrations → `timeline`
- Triage Worker → `robot`
- Action Wrapper → `tools`
- Host scripts/runtime → `terminal-2`
- Read-only Machine Agent → `database-search`
- Control-plane PostgreSQL → `database`
- Execution-local SQLite → `database-cog`

## Regions

| Region | Purpose | Contains |
| --- | --- | --- |
| 接入、人工协作与外部服务 | 非可信输入、人工交互与外部依赖 | 监控源、飞书、控制台、API/CLI、外部模型与通知/兼容服务 |
| 控制面 — Incident API | 模块化单体控制面，唯一状态权威 | API/身份、Incident 核心、执行编排、治理知识、事件与集成 |
| 执行面 — 主机侧 | 出向拉取 Job 与受控执行，只读 Agent 独立 | 自动分诊 Worker、Action Wrapper/Runners、主机脚本/运行时、只读机器 Agent |
| 数据与状态 | 权威状态与执行面短期状态分离 | PostgreSQL 控制面权威状态、SQLite 执行面本地状态 |

## Connections

| From | To | Direction | Kind | Style | Meaning |
| --- | --- | --- | --- | --- | --- |
| 外部服务 | 控制面 | ↑ | control | dashed | 控制面调用通知/兼容服务（外部依赖/可选） |
| 监控告警源 | 控制面 | ↓ | data | solid | Webhook 告警事件进入 Incident API |
| 飞书协作入口 | 控制面 | ↕ | data | solid | 群事件/卡片动作进入；回复与处理链接返回 |
| 运维管理控制台 | 控制面 | ↕ | control | solid | 登录/处置/审批请求；SSE 与视图数据返回 |
| API / CLI 客户端 | 控制面 | ↓ | data | solid | API/CLI 请求进入 |
| 自动分诊 Worker | 控制面 | ↕ | control | accent | 单一 Job 管线：拉取/认领/续约与结果回传 |
| 只读机器 Agent | 控制面 | ↑ | data | solid | 盘点、快照与心跳上报 |
| 控制面 | PostgreSQL | ↕ | data | solid | 权威状态、审批、Job、审计与 Outbox 读写 |
| 执行面 | 本地 SQLite | ↕ | data | solid | 执行面短期幂等/分诊/通知重试状态 |
| 自动分诊 Worker | 外部服务 | → | control | dashed | 调用模型供应商与飞书/通知接口 |
| 自动分诊 Worker | Action Wrapper | → | control | solid | Job 受控执行交给 Wrapper/Runners |
| Action Wrapper | 主机脚本与运行时 | → | control | solid | 白名单、参数校验、固定 argv 执行 |
| 主机脚本与运行时 | 只读机器 Agent | → | data | solid | 只读盘点发现既有脚本与运行时绑定 |

## Assumptions and open questions

- 采用当前已实现结构：模块化单体 FastAPI 控制面、PostgreSQL 权威状态、主机侧 `triage_worker` 同时承担 dsh-pi 诊断与 Job 拉取执行，`machine_agent` 保持只读。
- StackStorm、notification-hub 作为可选/既有外部适配器归入外部服务，不作为状态权威。
- 图中不区分具体模型供应商或飞书开放 API 版本；这些属于部署配置而非架构结构。

## Explicit exclusions

- 不包含版本号、日期、任务/ADR/SPEC ID、路由路径、文件/脚本名、计数、阈值、状态徽章。
- 不包含具体数据库表名、配置环境变量名、部署平台/主机名。
- 不展开审批状态机细粒度状态与 UI 细节。
- Path B image draft: skipped — no image-generation model configured in this session; SVG constructed directly from blueprint.

## Image-draft prompt (not executed)

> Publication-ready layered system architecture diagram on a white 16:9 canvas, Transformer-figure simplicity: four full-width horizontal layers with rounded containers and restrained slate-blue neutral pastel fills. Top layer "接入、人工协作与外部服务" with five channels: 外部服务 (模型供应商 / 飞书 API / notification-hub / optional StackStorm), 监控告警源 (Alertmanager, Zabbix), 飞书协作入口 (group mentions, approval card callbacks), 运维管理控制台 (login, incident handling, SSE views), API/CLI clients. Second layer highlighted as the focal control plane "控制面 — Incident API（模块化单体）" containing five modules: API 与身份, Incident 核心, 执行编排 (Job queue/lease, Runbook, Watchdog, schedules/rollouts), 治理与知识, 事件与集成 (Outbox, SSE, Feishu/notification adapters). Third layer "执行面 — 主机侧" with left-to-right chain: 自动分诊 Worker (dsh-pi diagnosis with primary/fallback models, Job claim/lease) → Action Wrapper (whitelist, schema validation, idempotency; Linux/Docker/K8s runners) → 主机脚本与运行时 (existing scripts, systemd, cron) → 只读机器 Agent (inventory, redacted secret scan, snapshots, heartbeat; no execution). Bottom layer "数据与状态": PostgreSQL control-plane authoritative state and execution-local SQLite short-lived state. Vertical arrows between layers; solid gray for main request/data flows; one blue bidirectional arrow for the single Job execution pipeline between control plane and triage Worker; dashed gray for asynchronous/optional/external calls (control plane to notification/compat services, worker to model/Feishu/notification services); bidirectional arrows for read/write state stores, Feishu, and Dashboard. Include a compact legend for solid, blue, and dashed arrows; one family of monochrome 24 px outline icons (Tabler style) for modules; one concise label and at most two short secondary lines per module; no versions, dates, IDs, paths, counts, status badges, or prose paragraphs inside boxes.
