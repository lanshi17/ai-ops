# 06 验证与灰度发布

Status: approved
Related: `SPEC-001`, `05-delivery-phases.md`, `07-operations-and-governance.md`

## 验证矩阵

| 验收条件 | 验证方式 | 当前状态 |
| --- | --- | --- |
| AC-1 监控 Webhook 生成 Incident | Alertmanager 或 Zabbix 契约/集成测试 | planned |
| AC-2 脚本符合 Action 契约 | Wrapper 契约测试和首批脚本回放 | planned |
| AC-3 三类执行域 | Linux、Docker、Kubernetes 隔离集成测试 | planned |
| AC-4 确定性修复闭环 | StackStorm workflow 集成测试 | planned |
| AC-5 AI 输出解析和拒绝 | Adapter Schema 单测、非法夹具 | planned |
| AC-6 通知和认证回调 | notification-hub 集成测试 | planned |
| AC-7 状态和时间线 | API/数据库测试、审计查询 | planned |
| AC-8 审批限制范围 | 参数摘要、过期和身份负向测试 | planned |
| AC-9 指纹去重和幂等 | 并发投递和重复回调测试 | planned |
| AC-10 自动与人工审计 | 时间线和审计导出测试 | planned |
| AC-11 失败、超时和重启 | 故障注入、服务重启和恢复演练 | planned |

## 实现验证状态（本地）

本地实现测试已覆盖 AC-1 至 AC-11 的主要契约与负向控制，证据记录见
`engineering/evidence/EVIDENCE-003.yaml`：

| 验收条件 | 实现验证 |
| --- | --- |
| AC-1 | `tests/test_ingest.py`（Alertmanager/Zabbix 规范化、去重与 Webhook 接口） |
| AC-2 | `tests/test_action_wrapper.py`（契约 JSON、脚本纳管、目标/Schema/元字符拒绝） |
| AC-3 | `tests/test_runners.py`（Linux/Docker/Kubernetes 正向、权限、超时与不可用） |
| AC-4 | `tests/test_incident_api.py`（确定性修复 → 健康检查 → 时间线闭环） |
| AC-5 | `tests/test_ai_adapter.py`（Schema/白名单/风险重判/脱敏/超时/5xx） |
| AC-6 | `tests/test_approval_callback.py`（通知模板、HMAC、时间窗、重放与映射） |
| AC-7 | `tests/test_incident_api.py`、`tests/test_persistence.py`（状态、时间线与重启持久化） |
| AC-8 | `tests/test_incident_api.py`、`tests/test_approval_callback.py`（参数摘要、过期、绑定） |
| AC-9 | `tests/test_incident_api.py`、`tests/test_action_wrapper.py`（并发去重、幂等锁） |
| AC-10 | `tests/test_incident_api.py`（审计查询与 JSONL 导出） |
| AC-11 | `tests/test_runners.py`、`tests/test_action_wrapper.py`、`tests/test_persistence.py`（超时、崩溃锁、重启） |

以上为本地测试与临时 PostgreSQL 容器验证，不等同于生产灰度演练；灰度顺序、
回退记录与生产授权要求仍按下文执行。

## 负向控制

新增的 Schema、签名、路径和文档检查都必须有故意失败的输入。负向控制要记录实际退出码和 `expected_exit_code: 1`，只有退出码符合预期时才记录 `result: passed`。

## 灰度顺序

1. 静态夹具和本地单元测试，不连接生产目标。
2. 隔离环境，使用无副作用 Action 和临时回调密钥。
3. 低风险服务只读诊断和人工触发，默认不自动执行。
4. 低风险确定性修复小范围灰度，保留原运维流程作为回退。
5. 评审指标、失败样本和审计记录后，再扩大范围。

## 回退条件

出现重复危险操作、审批绕过、签名校验失败、Incident 状态丢失、审计缺失、执行域越权或平台依赖不可恢复时，立即停止自动执行，切换为人工处理并保留事件。回退需要记录 Incident ID、触发原因、最后一次安全状态和恢复动作。

## 证据记录

每次验证记录 UTC 开始/结束时间、cwd、命令数组、退出码、预期退出码、工具版本、输入清单和产物哈希。文档检查使用仓库声明的 `check-docs-links.py`。平台代码落地后再补充各语言的单测、类型检查和集成命令。
