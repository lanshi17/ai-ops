---
schema_version: 1
id: MOD-ORCHESTRATION
type: Module
name: "Workflow orchestration and Action Wrapper"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/action_wrapper/wrapper.py
  - path: src/aiops/action_wrapper/registry.py
  - path: src/aiops/action_wrapper/idempotency.py
---

# MOD-ORCHESTRATION — 编排

StackStorm 是唯一工作流引擎；Action Wrapper 只接受注册 Action、Schema 与
目标白名单，统一 JSON 输出、超时、退出码、日志脱敏和幂等锁。既有脚本通过
固定 argv Wrapper 纳管，不重写脚本。对应契约见
[CONTRACT-ACTION-WRAPPER](../03-contracts/action-wrapper.md)。

机器注册表同时驱动只读观测采集器 `aiops-ssh-monitor`（`local` 本地固定命令、
`ssh` 通过 OpenSSH 严格主机指纹执行固定只读命令），采集硬件资源快照与每日
UFW/sshd 攻击拦截统计并上传 Incident API；采集器不接收任意命令、不修改主机，
详见 [COMP-SSH-MONITORING](../04-components/ssh-monitoring.md)。

机器注册列表查询 `GET /api/v1/machines` 支持 `q`（Machine ID/名称/地址/
环境/标签/别名关键字）与 `status`（online/offline/registered/disabled）及既有
`enabled`/`transport`/`environment`/`tag` 组合过滤，并保持 `limit`/`offset`
分页与 `machine_scope` 限制不变。
