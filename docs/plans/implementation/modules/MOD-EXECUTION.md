---
schema_version: 1
id: MOD-EXECUTION
type: Module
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

# MOD-EXECUTION — 执行域

Linux（Local/SSH）、Docker、Kubernetes Runner 只接受注册 Action 名称和
校验参数，按目标白名单/命名空间/容器许可、超时和输出限制执行，并拒绝任意
命令字符串。对应组件方案见
[执行域实施方案](../04-components/execution-runners.md)。

