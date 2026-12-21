# 03 契约目录

Status: approved
Related: `SPEC-001`, `ARCH-001`

契约先于组件实现。每个契约文件定义输入、输出、错误、认证、幂等、版本和验证项。公共字段变更需要增加版本或补充 ADR，不能只改调用方。

| 契约 ID | 文档 | 生产者 | 消费者 | 关键门禁 |
| --- | --- | --- | --- | --- |
| `CONTRACT-INCIDENT-API` | [Incident API](incident-api.md) | Incident API | StackStorm、Dashboard、notification-hub | 状态机、去重、审批绑定、幂等 |
| `CONTRACT-ACTION-WRAPPER` | [Action Wrapper](action-wrapper.md) | Wrapper/Runner | StackStorm | JSON、退出码、超时、注入防护 |
| `CONTRACT-AI-ADAPTER` | [AI Adapter](ai-adapter.md) | OpenClaw Adapter | Incident API、策略层 | Schema、非可信输出、风险重判 |
| `CONTRACT-APPROVAL-CALLBACK` | [审批回调](approval-callback.md) | notification-hub | Incident API | HMAC、过期、一次性、幂等 |

## 版本规则

契约文件中的 `Contract version` 采用 `v1` 起步。新增可选字段可保持同一主版本，改变语义、必填字段、状态转移或安全边界时必须升级主版本并记录 ADR。测试应同时覆盖合法输入和拒绝输入。
