---
schema_version: 1
id: TASK-025
type: Task
name: "Parent-child container deployment plan and repository layout"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-025 — 子母容器部署计划与目录结构

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local/Railway/lanshi-dev/lab checks; EPE approval gate pending)
Evidence: unknown
Evidence refs: none (planning document; no implementation evidence yet)
Supersedes: none
Superseded by: none

## Objective

按“简单分为子母容器，敏感的就放在本地”的思路，把平台部署拆成：

- **母容器（Railway 控制面）**：Incident API + Dashboard，以及 Railway
  PostgreSQL 服务；只保存平台状态、用户/Token 摘要、机器与盘点元数据、
  审计事件，不挂载本机脚本目录，不执行本机运维脚本。
- **子容器（每台机器本地）**：lanshi-dev、lab 等机器各自运行本地 agent
  容器，只读挂载本机清单、策略和脚本根目录，向 Railway 母容器上传盘点/
  快照/心跳；脚本原文、SSH 私钥、manifest/policy 和本地凭据文件留在本机。

Railway 项目 `unified-aiops` 已创建并链接；本文件确定拓扑、目录结构、敏感
数据边界和分阶段实施/验收项。阶段 1–4 均已完成：本地子容器 agent/镜像配置、
Railway PostgreSQL + 母容器 `aiops-api` 部署、`lanshi-dev` 与 `lab-frp`
子容器实机上报、敏感边界与回归收口。Railway 上验证产生的 script-audit
Incidents 仍待仓库所有者审批/处置（不是部署阻塞）。

## 拓扑与职责

```text
                  Railway 项目 unified-aiops
        ┌──────────────────────────────────────────┐
        │ 母容器 aiops-api (deploy/Dockerfile)      │
        │  Incident API + Dashboard + 迁移          │
        │       │                                   │
        │  Railway PostgreSQL (控制面数据库)         │
        └───────┬──────────────────────────────────┘
                │ HTTPS: inventory / heartbeat / incidents
        ┌───────┴────────────────┬─────────────────────────┐
        │ lanshi-dev 子容器       │ lab 子容器               │
        │ 只读挂载本地清单/策略/  │ 只读挂载本地清单/策略/   │
        │ 脚本目录；本地 env 注入 │ 脚本目录；本地 env 注入   │
        │ report + heartbeat     │ report + heartbeat       │
        └────────────────────────┴─────────────────────────┘
        本地执行侧仍为独立边界：StackStorm / Action Wrapper / SSH Runner
```

### 母容器

- 构建入口：仓库根 `railway.json` 指向 `deploy/Dockerfile`；默认 CMD 为
  `deploy/entrypoint.sh`，启动时执行幂等迁移并监听 Railway `$PORT`。
- 服务拆分保持简单：`aiops-api` 容器 + 一个 Railway PostgreSQL 服务；
  不在母容器内运行本地脚本、SSH 或高风险 Action。
- 母容器需要的非本地运行配置通过 Railway 环境变量注入：`DATABASE_URL`、
  `AIOPS_API_TOKEN`、`AIOPS_CALLBACK_SECRET` 等；变量名可记录，变量值不
  进入仓库、日志或计划文档。

### 子容器

- 复用同一个应用镜像（包含 `aiops.machine_report`、
  `aiops.machine_heartbeat`、盘点器与策略加载器），通过独立 entrypoint/
  compose 启动 agent 循环：先上报盘点/快照，再按间隔发送心跳。
- 只读挂载本机资源：
  - `data/machines.yaml`、`data/scripts-manifest.yaml`、
    `data/scripts-inventory-policy.yaml`
  - 清单 `roots` 中的脚本目录（在容器内映射到相同路径，保证盘点路径和
    manifest 摘要校验一致）
  - 运行时审计需要的 systemd/cron 目录只读挂载（默认 unit/cron 目录）
- 需要写入运行态的内容（如临时报告输出）放在本地临时卷或仅保留 stdout；
  不挂载宿主 Docker socket、不授予 `privileged`、不挂载 SSH 私钥到母容器。
- 本地 agent 环境文件（建议未入库 data/agent.env）保存父容器 URL、
  machine ID 和 bearer Token；子容器启动时通过 env-file 注入，不写入镜像。
- 真正的修复/危险 Action 不在子容器自动执行；Action Wrapper/StackStorm/
  SSH Runner 仍是独立本地执行边界，执行前继续经过审批和 allowlist。

### 敏感数据放在哪里

| 数据 | 位置 | 说明 |
| --- | --- | --- |
| 脚本原文、脚本内嵌凭据明文 | 本机磁盘，不上传 | 盘点只读 hash/路径/脱敏 finding 元数据 |
| SSH 私钥、SSH 配置文件、主机密钥 | 本机磁盘/本地 secret | 不挂载进 Railway 母容器 |
| 本机清单、策略、机器注册表 | 本机 `data/`（gitignored）和本地挂载 | 只复制脱敏后的报告字段到母容器 |
| 子容器 `agent.env`/API Token | 本机受限 env 文件 + Railway 对应服务变量 | 母容器必须能验证请求，因此最小鉴权 Token 需存在 Railway 环境；不提交、不打印 |
| Action 执行状态库、StackStorm/runner 凭据 | 本机/本地执行侧 | 不进入母容器 |
| 已上报盘点/快照/审计 | Railway 控制面数据库 | 当前快照完整报告仍包含脚本路径、hash、策略原因和脱敏 finding 元数据；如实说明，不含凭据明文/脚本内容/argv |

> 如需把“脚本路径”也完全留在本地，后续需额外实现路径脱敏或仅汇总上报
> 模式；本计划先保持现有脱敏报告格式，不擅自改变已有 API 契约。

## 计划中的仓库目录结构

```text
03_aiops/
├── railway.json                         # Railway 母容器构建/健康检查配置
├── deploy/
│   ├── Dockerfile                       # 母/子共用应用镜像
│   ├── entrypoint.sh                    # 母容器：迁移 + 监听 $PORT
│   ├── docker-compose.yml               # 本地/自托管母容器 API + PostgreSQL
│   ├── .env.example                     # 环境变量名模板（无真实值）
│   ├── machines.example.yaml            # 机器注册格式示例
│   ├── scripts.manifest.example.yaml    # 清单格式示例（含 roots）
│   ├── agent/                           # 计划新增：本地子容器配置
│   │   ├── docker-compose.example.yml   # agent report + heartbeat 服务
│   │   ├── agent.env.example            # URL/机器 ID/Token 变量名模板
│   │   ├── entrypoint.sh                # 子容器循环：盘点上报 + 心跳
│   │   └── README.md                    # 挂载、权限与运行说明
│   └── stackstorm/README.md             # 本地执行侧集成说明
├── docs/
│   ├── operations.md                    # 部署、子母容器运行与排障说明
│   └── plans/
│       └── TASK-025-parent-child-container-plan.md  # 本计划文档
├── data/                                # gitignored；本机运行/敏感文件
│   ├── machines.yaml                    # 本机机器注册（不入库）
│   ├── scripts-manifest.yaml            # 本机脚本清单（不入库）
│   ├── scripts-inventory-policy.yaml    # 本机策略处置（不入库）
│   ├── agent.env                        # 子容器本地环境文件（不入库）
│   └── aiops.db                         # 本机 SQLite/运行态（不入库）
├── src/aiops/                           # 平台代码（不存放真实脚本/密钥）
└── tests/                               # 单元、集成、浏览器与部署配置测试
```

宿主机上的真实脚本目录不在仓库内，例如本机的 `/home/lanshi/scripts`、
`/usr/local/bin` 等；子容器只按清单 roots 只读挂载，脚本原文不复制入库。

## 分阶段实施清单

1. **子容器配置（计划新增）**
   - 增加 deploy/agent/ 下的 compose 示例、env 变量名模板、entrypoint
     和 README；复用 `deploy/Dockerfile`，不新增另一套应用代码。
   - entrypoint 采用有限循环（盘点间隔 + 心跳间隔，收到 SIGTERM 退出），
     失败不吞掉退出码，不打印 Token。
   - compose 默认只读挂载本地清单/策略/脚本 roots/unit 目录；不挂载
     Docker socket，不启用 privileged。
2. **母容器部署到 Railway `unified-aiops`**
   - 在项目中创建 Railway PostgreSQL 服务，配置环境变量名（值通过本地/
     Railway secret 管理，不写入仓库）。
   - 部署 `railway.json` 对应的 `aiops-api`，验证 `/health`、
     `/dashboard/`、迁移 0001–0004 和数据库连接。
3. **本机 `lanshi-dev` 与 `lab` 子容器验证**
   - 先从 `lanshi-dev` 开始，挂载现有 15 个 roots、清单和策略；
   - 验证子容器上报结果与本地 CLI 一致（120 scanned/18 managed/102
     ignored/1 unreadable/21 manifest_ok、21 Actions、4 条脱敏发现、
     1 条 runtime 未覆盖），母容器只收到脱敏报告并持久化快照/历史；
   - 验证子容器不创建/挂载 SSH 私钥、不执行任何主机脚本；
   - `lab` 复制同样的模板，替换为 lab 自己的清单、roots 和本地 env。
4. **边界与回归测试**
   - 测试 compose 配置只读挂载、未出现秘密值、entrypoint 循环/退出码、
     report/heartbeat 调度顺序；更新部署文档和任务/证据记录。
   - 不修改主机脚本、不执行高风险 Action；实际 Railway 部署和远程连接
     仍需仓库所有者提供/确认账号、域名、机器地址和密钥引用。

## 实施进展

- 阶段 1：已新增本地子容器配置与循环（`src/aiops/machine_agent.py`、
  `deploy/agent/`、`deploy/Dockerfile` 复制 entrypoint），单元/静态测试与
  本地真实 `--once` 上报+心跳已验证；剩余阶段（Railway PostgreSQL/母容器部署
  与本机/`lab` 实际容器运行）待后续迭代。
- 阶段 2：Railway `unified-aiops` 项目已创建 PostgreSQL 服务（running/
  SUCCESS）和 `aiops-api` 服务；`railway up` 部署成功，日志显示
  `Applied 4 migration file(s)`，公开域名 `/health`（database ok）、
  `/dashboard/`、`/openapi.json` 均 200，服务 Token 认证为 admin，
  初始 machines/incidents 为空；本地未入库 `data/railway-parent.env` 保存
  服务 Token/回调密钥，未写入仓库或证据。CLI 创建的服务未自动读取
  `railway.json`，已通过 Railway API 设置 `dockerfilePath=deploy/Dockerfile`、
  `/health` 健康检查与 `ON_FAILURE/5` 重启策略。
- 阶段 3（lanshi-dev 部分）：Railway 注册机器 `lanshi-dev`，创建最小权限
  `operator` 用户 `lanshi-dev-agent`（`machine_scope=["lanshi-dev"]`）及其
  Token，本地未入库 `data/agent.env`（600）保存 Railway URL 与该用户 Token；
  本机真实 `machine_agent --once` 运行两轮成功：首轮快照 1 并创建 5 个
  script-audit Incident，次轮快照 2、diff 1→2 无变更、Incident 全去重 5；
  作用域外 `/machines/lab` 与 `/users` 返回 403；`/scripts` 120、
  `/actions` 21（inventory_report）、`/inventory/history` 2。子容器 Compose
  使用真实本地 env 配置校验通过；实际 Docker 镜像构建因当前沙箱网络限制
  尚未执行，`lab` 实机容器待后续阶段。
- 阶段 3（容器验证补全）：在配置本地代理后成功构建镜像
  `unified-aiops-agent:local-task029`；为兼容宿主 `/usr/local/bin` 等只读挂载，
  Dockerfile 在 `/app/.venv` 建立复制型 venv 并优先写入 PATH；Compose 示例
  增加宿主 UID/GID 与用户 systemd 目录挂载。以真实只读挂载（全部 15 个
  manifest roots、systemd/cron 目录及其引用路径）运行容器成功上报：
  120/18/0/102/1、manifest_ok 21、catalog 21、masked findings 4，快照 4，
  diff 3→4 无变更、心跳 online。容器以真实 HOME 扫描用户 systemd 单元，
  得到 runtime refs 12/uncovered 3（clipboard 缺失路径、archive-pack 与
  jupyter 脚本未纳管）；此前宿主测试因 HOME 被 harness 指向临时目录未扫描
  用户单元，故该差异已如实记录，Railway 上新增的 script-audit Incident
  需仓库所有者评审/处置。`lab` 实机容器仍待后续阶段。
- 阶段 4（边界与回归收口）：完成状态/密钥/镜像边界检查——4 个本地服务/
  agent Token 均未出现在 Git 跟踪文件，`data/railway-parent.env`、
  `data/agent.env`、`data/docker-config/config.json` 与本地 compose 均被
  gitignore；无跟踪的私钥标记；镜像内无本地 manifest/policy/env 文件，
  `python=/app/.venv/bin/python`、`user=aiops`；Railway 母容器 `/health`、
  `/dashboard/`、`/openapi.json` 仍 200；完整 pytest `120 passed, 3 skipped`，
  三个 Compose 配置均通过。
- 阶段 3（lab-frp 实机）：通过 `ssh lab-frp` 接入用户 `yangzs` 的 lab 主机；
  Railway 注册机器 `lab`/用户 `lab-agent`（`machine_scope=["lab"]`），Token
  仅保存在 lab 本机未入库 `/home/yangzs/.config/aiops/agent.env`（600）；
  在 lab 本机创建清单（7 Actions、roots 含脚本目录与 netroute.py）和策略
  （34 规则：5 managed、34 ignored，含 3 个 security_blocked proxy-panel）；
  传输已构建镜像并以只读容器运行 `--once` 成功：39 scanned/5 managed/34
  ignored/0 unmanaged/0 unreadable/manifest_ok 7、catalog 7、masked findings
  3、runtime refs 9/uncovered 0、`runtime_ok=true`、snapshot_id=5、2 个 high
  ScriptSecurityBlocked Incidents、心跳 online；`lab-agent` 的 `/machines`
  只有 `lab`，访问 `/machines/lanshi-dev` 与 `/users` 返回 403。
  为支持 lab 的 `/usr/local/bin/frpc -> /usr/local/frpc` 二进制符号链接，
  运行时审计将“指向非脚本可执行文件的符号链接”归类为
  `symlink_external_tool`（有单元测试），避免未覆盖告警。
- 当前 Railway 上 script-audit Incidents 合计 13 个（lanshi-dev 验证产生 11
  个 + lab 2 个），均保持 RECEIVED 等待所有者处置；本轮未处置/关闭。

## 验收条件（实施阶段）

- AC-1: 新增子容器示例配置可在一个本机 Docker 环境启动，使用本地 env
  文件和只读挂载完成盘点上报与心跳，不写宿主脚本目录。
- AC-2: 母容器只包含 `aiops-api` + Railway PostgreSQL（或本地 Compose
  验证路径），能从 Railway 域名访问健康检查和 Dashboard，不携带本地脚本/
  SSH 私钥。
- AC-3: 敏感数据边界经测试和文档确认：仓库/镜像/日志无本地脚本原文、无凭据
  值、无 SSH 私钥；`agent.env` 仅存在本地且 gitignored。
- AC-4: 本机子容器上报计数与本地报告一致；上传报告仍通过既有严格校验，
  5 个 script-audit Incident 去重，21 个 Action 目录可用。
- AC-5: 计划实施后更新任务/证据、文档链接检查、完整测试和部署配置检查；
  真实 Railway 部署/远程 lab 接入仍按所有者确认单独记录。

## Trace table (planning only)

| Entity | Planned implementation | Planned verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / 子容器 agent 配置 | 计划新增 `deploy/agent/*` | 配置/entrypoint 测试 |
| `MOD-ORCHESTRATION` / 母容器部署 | 既有 `railway.json`、`deploy/Dockerfile`、`deploy/entrypoint.sh` | Railway 健康检查 + 迁移检查 |
| 文档与敏感边界 | `docs/operations.md`、本计划、子容器 README | 文档链接/秘密检查、人工复核 |

## 风险与未决事项

- Railway 母容器必须保存最小鉴权/回调密钥才能验证子容器请求；若要求“Railway
  上完全没有秘密”，需要改为只读公开看板或额外网关方案，这会改变鉴权模型，
  需另行决策。
- 现有盘点快照包含脚本路径/策略元数据；如果这些也定义为敏感且不能离开
  本机，需要先实现路径脱敏/仅汇总上报模式。
- 容器内运行用户对宿主 root-owned 文件的读取权限与宿主机用户不同，需在
  子容器挂载/用户映射验证中确认 PermissionError/不可读分类与本地一致。
- Railway 母容器和 PostgreSQL 已部署，`lanshi-dev`/`lab` 的子容器已实机
  验证；本地 Action 执行侧仍按边界不执行，实际高风险 Action 仍需单独授权。
