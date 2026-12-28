---
schema_version: 1
id: MOD-NETSEC
type: Module
name: "Network attack prevention and monitoring"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/application/network_security.py
---

# MOD-NETSEC — 网络安全（攻击预防与监控）

## 职责

汇聚网络攻击监控事件与网络暴露面，提供只读风险发现和受控预防名单，不直接
操作主机防火墙。网络事件来自带 Webhook Token 的安全设备告警或认证用户手工
录入，按稳定 fingerprint 幂等去重；高危事件可关联统一 Incident 进入现有
dsh-pi 分诊、审批与 Job 执行闭环。

## 输入 / 输出

- 输入：
  - `POST /api/v1/webhooks/network-security` 安全设备告警批次（Webhook Token 鉴权）。
  - 认证用户手工/API 录入 `POST /api/v1/network-security/events`。
  - SSH 采集器只读汇总的 UFW/sshd 每日攻击拦截统计与样本事件：
    `POST /api/v1/machines/{machine_id}/network-attacks`（operator）。
  - 机器盘点报告中的 `listening_ports`、`services`、`certificates`、
    `firewall_rules`（及既有别名）。
- 输出：
  - 规范化网络攻击事件、状态流转与平台审计。
  - 每日攻击统计（尝试/拦截/独立攻击源/Top 来源/类型/传感器分布），
    `GET /api/v1/network-security/attacks` 与 `overview.attacks` 聚合；
    样本事件按稳定外部 ID 幂等更新 `occurrences` 且不自动创建 Incident。
  - 按机器快照计算的暴露面清单与 `listening_ports`/`services`/`certificates`/
    `firewall_rules` 漂移。
  - 暴露风险发现：公网监听的高危端口、过期/30 天内到期证书、任意来源放行
    高危端口或全部端口的防火墙规则。
  - 预防封禁名单（IP/CIDR）：`proposed -> active -> revoked/expired`，审批与
    撤销写入审计；平台只保存名单与 `enforcement` 说明，实际封禁必须经已注册
    Action 与 Job/人工审批执行。

## 信任边界

- Webhook 与手工事件输入均为非可信输入：限制大小、批次数量、字段白名单、
  IP/端口格式，文本与 `details` 统一脱敏。
- 网络事件与暴露面读取遵循既有 `machine_scope`；封禁名单为全局控制面记录，
  仅 operator 可提议、admin 可批准/撤销。
- 不执行任意 Shell，不自动修改生产防火墙；高/危事件创建的 Incident 使用
  `source=network-security`，不绕过既有风险策略、审批与 Action 白名单。

## 依赖方向

`MOD-NETSEC` 仅依赖 `MOD-CORE`（模型、配置、错误、安全与 Schema）；HTTP
路由文件按既有模块映射归入 `MOD-INCIDENT`，由接口层调用 `MOD-NETSEC` 服务
与 `IncidentService`，避免 `MOD-NETSEC <-> MOD-INCIDENT` 循环依赖。
