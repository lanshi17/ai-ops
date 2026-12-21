# 05 阶段交付计划

Status: approved
Related: `SPEC-001`, `06-verification-and-rollout.md`

## P0 基线与决策

输入是 `SPEC.md`、已跟踪 notification-hub、EPE 配置和现有脚本清单。输出是 ADR-001 草案、平台代码目录决定、首批脚本清单、权限清单和本地测试策略。出口条件是 ChangeSet、架构边界和所有保护路径已声明。

## P1 Incident 核心

实现 Incident API、PostgreSQL 迁移、状态机、fingerprint 去重、时间线和审批数据模型。出口条件是 AC-1、AC-7、AC-9 的 API/数据库测试通过，非法状态转移和重复危险操作被拒绝。

## P2 确定性自动化

实现 StackStorm pack 骨架、事件规范化、Action Wrapper、首批三至五个代表脚本和健康检查。出口条件是 AC-2、AC-4 的正向/负向测试通过，所有 Action 都有超时、日志、退出码和幂等约定。

## P3 AI 与人工审批

实现 OpenClaw Adapter、本地 Schema/策略复核、notification-hub 通知和 HMAC 回调。出口条件是 AC-5、AC-6、AC-8 的 Schema、签名、过期、参数摘要和重复回调测试通过。

## P4 执行域

按 Linux、Docker、Kubernetes 顺序接入 Runner，先隔离环境再灰度目标。出口条件是 AC-3 的执行域测试、权限边界测试、故障注入和回退记录通过。

## P5 灰度与交接

实现 Dashboard、指标、备份和重启恢复演练，选择一组低风险服务进行灰度。出口条件是 AC-10、AC-11 的审计查询、重启恢复、超时处理、人工接管和回退演练通过，运行手册完成交接。

## 每阶段固定产出

每阶段提交一份任务记录、契约或架构更新、实现映射、测试结果和证据文件。设计、实现、验证和证据状态分开维护，历史证据因输入变更而失效时保留旧结果并重新运行检查。
