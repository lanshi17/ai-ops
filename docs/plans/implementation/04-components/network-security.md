---
schema_version: 1
id: COMP-NETSEC
type: Component
name: "Network security component"
design_status: reviewed
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/application/network_security.py
  - path: src/aiops/interfaces/http/network_security_api.py
  - path: src/aiops/infrastructure/persistence/models_network_security.py
extensions:
  assets:
    - dashboard/network-security/index.html
    - dashboard/app.js
    - dashboard/styles.css
---

# COMP-NETSEC — 网络安全组件

Related: `MOD-NETSEC`, `ADR-008`, `TASK-052`

## 组成

- 领域服务：`src/aiops/application/network_security.py`
  （`NetworkSecurityService`、webhook 规范化、暴露面/风险发现、封禁名单状态机）。
- 持久化：`src/aiops/infrastructure/persistence/models_network_security.py`
  （`network_security_events`、`network_block_rules`）与
  `migrations/postgres/0014_network_security.sql`。
- HTTP 接口：`src/aiops/interfaces/http/network_security_api.py`
  （`/api/v1/network-security/*` 与 `/api/v1/webhooks/network-security`）。
- Dashboard：`dashboard/network-security/index.html` 与 `dashboard/app.js`
  （`data-page="network-security"`，侧栏“网络安全”）。

## 接口

| Surface | Contract | Notes |
| --- | --- | --- |
| 攻击事件录入 | `POST /api/v1/network-security/events` | operator；校验字段/IP、去重；高危默认创建 Incident |
| 安全设备 Webhook | `POST /api/v1/webhooks/network-security` | Webhook Token；批量事件最大值与大小限制 |
| 事件查询与处置 | `GET /api/v1/network-security/events`、`GET /events/{id}`、`POST /events/{id}/status` | 分页/过滤、`machine_scope`、状态机与审计 |
| 暴露面与发现 | `GET /api/v1/network-security/exposure`、`/exposure/{machine_id}`、`/findings` | 基于最新盘点，分页/过滤 |
| 网络漂移 | `GET /api/v1/network-security/machines/{machine_id}/drift` | 快照间监听端口/服务/证书/防火墙规则变化 |
| 预防封禁名单 | `POST/GET /api/v1/network-security/blocklist`、`POST /blocklist/{id}/approve|revoke` | operator 提议、admin 审批/撤销；`enforcement` 仅说明 |
| 聚合总览 | `GET /api/v1/network-security/overview` | 事件、名单、暴露发现计数与风险状态 |
| Dashboard | `/dashboard/network-security/` | 攻击监控、暴露面/风险、漂移、封禁名单与总览 |

## 测试

`tests/test_network_security.py`（正向/负向契约、去重、Incident 关联、机器范围、
状态机、暴露发现、漂移、封禁审批与审计、分页）、
`tests/test_pack_and_dashboard.py`（页面/JS 静态约束）、
`tests/test_migration_baseline.py`（迁移编号/表覆盖）。
