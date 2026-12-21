# CONTRACT-ACTION-WRAPPER — 脚本 Action 契约

Contract version: v1
Status: approved
Related: `SPEC-001`, `MOD-ORCHESTRATION`, `MOD-EXECUTION`

## 输入

```json
{
  "incident_id": "INC-2026-000001",
  "action": "service.restart",
  "target": "host-or-workload",
  "params": {}
}
```

`action` 是注册表中的固定名称，`target` 必须命中允许的目标范围，`params` 通过 Action 专属 JSON Schema 校验。Wrapper 不接受拼接后的 Shell 命令。

## 输出

```json
{
  "success": true,
  "incident_id": "INC-2026-000001",
  "action": "service.restart",
  "target": "host-or-workload",
  "result": {},
  "error": null,
  "duration_ms": 1200
}
```

输出必须是单个 JSON 对象。进程退出码为 `0` 表示 Action 已按契约完成，非零值表示失败或拒绝。超时、取消、Schema 失败和目标不允许需要不同错误码。

## 执行约定

- 每个 Action 声明超时、重试、幂等键和健康检查。
- Wrapper 统一采集开始时间、结束时间、退出码、stdout/stderr 摘要和脱敏日志。
- 既有脚本保持原样，通过 Wrapper 传入受控参数。
- 失败重试必须由 StackStorm 策略决定，Wrapper 不自行无限重试。
- Action 结果必须带 `incident_id`，便于写入 Incident 时间线。

## 验证要求

正向测试覆盖合法参数、成功输出和重复调用。负向测试覆盖未知 Action、未授权 target、额外字段、Shell 元字符、超时和脚本非零退出。重复危险 Action 必须由幂等键或锁阻止重复副作用。
