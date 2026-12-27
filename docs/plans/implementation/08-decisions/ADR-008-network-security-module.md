---
schema_version: 1
id: ADR-008
type: ADR
name: "Network security prevention and monitoring module"
design_status: reviewed
implementation_status: implemented
verification_status: passed
---

# ADR-008 — 网络安全（攻击预防与监控）模块

Status: reviewed (awaiting repository owner approval)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `MOD-NETSEC`, `TASK-052`

## 背景

平台已有统一 Incident、AI 分诊、审批、Job/Action 和资产目录，但缺少面向网络
攻击的监控与预防模块：安全设备告警没有统一入口与去重，盘点中的监听端口、
证书与防火墙规则未形成风险发现，也缺少受控的封禁名单记录。

## 决策

1. **新增 `MOD-NETSEC` 领域模块**：事件与暴露面风险归该模块；HTTP 路由按既有
   映射留在 `MOD-INCIDENT`，模型与持久化归 `MOD-CORE`，依赖方向单向
   `MOD-INCIDENT -> MOD-NETSEC -> MOD-CORE`，避免循环依赖。
2. **攻击监控事件与告警接入**：新增 `network_security_events` 表；提供认证手工
   录入与 Webhook Token 保护的 `POST /api/v1/webhooks/network-security`。输入
   限制字段白名单、大小/批次、IP/端口格式并脱敏；按稳定 fingerprint 幂等去重并
   累计 `occurrences`。高/危事件默认创建 `source=network-security` 的 Incident
   并关联，不重复创建；事件状态遵守
   `open -> acknowledged/mitigated -> closed/false_positive`，越权/非法流转
   被拒绝，操作写入平台审计。
3. **网络暴露面与预防发现**：盘点报告新增 `firewall_rules`（及别名）并纳入既有
   目录与快照漂移；`/api/v1/network-security/exposure`、`/findings` 与 `/drift`
   提供按 `machine_scope` 过滤、分页的暴露清单、风险发现（公网监听高危端口、
   证书过期/临期、任意来源放行高危端口或全部端口的防火墙规则）与漂移。
4. **受控预防封禁名单**：新增 `network_block_rules` 表；operator 提议
   IP/CIDR（拒绝超出合理前缀的超大网段与重复活跃/提议条目），admin 批准后
   `active`、可撤销并支持到期 `expired` 语义；审批/撤销/创建写平台审计。
   平台不自动修改主机防火墙，响应明确 `enforcement` 边界；实际封禁仍须经已注册
   Action 与 Job/人工审批。
5. **Dashboard 页面**：新增 `/dashboard/network-security/` 与侧栏“网络安全”，
   展示总览、攻击事件、暴露发现、机器漂移与封禁名单；保持无 Token 输入、
   无 `innerHTML`、`textContent` 渲染与既有登录态/分页约束。

## 后果

- 新增迁移 `0014_network_security.sql`；旧数据库需顺序执行。
- 事件/暴露 API 遵循现有 RBAC 与机器范围；封禁名单为全局控制面记录，仅 admin
  可批准/撤销。
- 不新增生产扫描能力，也不绕过 Action Wrapper/审批；网络攻击的自动阻断需后续
  通过受控 Action/Job 接入。
- Dashboard 暂不实时推送网络事件（复用既有页面刷新），后续可接入 SSE。
