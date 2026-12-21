---
schema_version: 1
id: COMP-EXECUTION-RUNNERS
type: Component
name: "Execution-domain runners"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/runners/base.py
  - path: src/aiops/runners/linux.py
  - path: src/aiops/runners/docker.py
  - path: src/aiops/runners/kubernetes.py
---

# COMP-EXECUTION-RUNNERS — 执行域实施方案

Status: approved
Related: `CONTRACT-ACTION-WRAPPER`, `MOD-EXECUTION`

## 执行域

| 执行域 | 适配方式 | 权限要求 | 首批验证 |
| --- | --- | --- | --- |
| Linux | SSH Bastion 或受控 Local Runner | 独立最小权限账号、目标白名单 | 服务重启、健康检查、超时 |
| Docker | Docker SDK 或受控 API | 仅允许指定 socket/API 操作 | 容器重启、日志读取、重复调用 |
| Kubernetes | Python Client 或受控 kubectl | 最小权限 ServiceAccount、命名空间白名单 | Deployment 检查、滚动重启、拒绝越权 |

## 共同约束

Runner 接收 Action 名称和已校验参数，拒绝任意命令字符串。每次操作设置超时、取消和输出大小限制，失败结果必须保留退出码和脱敏摘要。生产账号和 API 凭证由外部 Secret 管理，文档只记录引用名称。

## 验证与回退

每类 Runner 先在隔离环境完成正向和负向测试，再进入灰度目标。测试覆盖网络断开、权限不足、目标不存在、超时、重试和幂等。回退由人工批准的反向 Action 或原有运维流程完成，不能由 AI 自行选择。
