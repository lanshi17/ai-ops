# 07 运维与治理

Status: approved
Related: `AGENTS.md`, `SPEC-001`, `06-verification-and-rollout.md`

## 密钥和身份

StackStorm、Incident API、OpenClaw、notification-hub、SSH、Docker 和 Kubernetes 使用独立身份。文档只记录 Secret 引用名称、轮换责任人和过期策略，不记录值。日志、AI 请求、回调和 Dashboard 必须脱敏，受保护文件不能进入证据清单或提交。

## 审计

每个 Incident 至少记录事件来源、规范化结果、Action 名称、目标、参数摘要、退出码、健康检查、AI 请求/响应摘要、审批决定、操作者和时间戳。原始敏感载荷按保留策略存储，查询和导出都要带身份。

## 可靠性

PostgreSQL、StackStorm 依赖和 notification-hub 的备份策略分别记录恢复目标。平台重启后从 Incident API 恢复状态，不从工作流内存推断。人工等待不占用长期 Worker，恢复工作流必须可重入。

## 可观测性

首期指标至少包括事件接收量、去重量、各状态停留时间、Action 成功率、超时、AI 调用错误、审批等待、回调拒绝、重复回调和人工接管。日志关联 `incident_id`、`request_id` 和 workflow run ID，禁止把密钥或完整 token 写入日志。

## 运行职责

| 角色 | 责任 |
| --- | --- |
| 平台负责人 | 规格、架构批准、发布范围和风险接受 |
| 平台开发 | API、pack、Adapter、Runner 和测试 |
| 运维负责人 | 执行域权限、备份、演练和回退 |
| 值班人员 | 审批、接管、关闭和事件复盘 |
| 安全负责人 | 身份、密钥、审计和高风险策略评审 |

## 变更治理

架构、公共契约、权限边界和部署方式变更必须更新 ADR 和任务记录。任何生产副作用脚本仍遵循 `AGENTS.md` 的明确授权要求，本文档不产生部署授权。
