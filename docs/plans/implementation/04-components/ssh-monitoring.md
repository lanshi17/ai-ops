---
schema_version: 1
id: COMP-SSH-MONITORING
type: Component
name: "SSH hardware resource and network attack monitoring collector"
design_status: reviewed
implementation_status: not_started
verification_status: pending
---

# COMP-SSH-MONITORING — SSH 硬件资源与网络攻击只读采集

Status: reviewed
Related: `ADR-009`, `MOD-ORCHESTRATION`, `MOD-NETSEC`, `TASK-054`

## 责任边界

在受控主机侧（通常是 `home` runner）读取 `AIOPS_MACHINE_REGISTRY`，按机器
`transport` 选择本机固定命令或系统 OpenSSH 客户端，只读采集硬件资源与
UFW/sshd 攻击日志并上传控制面 API。采集器不接收用户命令、不写主机、不修改
防火墙，不自动创建 Incident。

## 采集内容

- 资源：`/proc/stat` 两次采样 CPU 使用率、`/proc/loadavg`、`nproc`、
  `/proc/meminfo`（内存/swap）、`df -B1 /`、`/proc/net/dev`（非回环接口
  收发字节/包/错误）、`/proc/uptime`、主机/内核，以及可选 `nvidia-smi`
  （GPU 型号、显存、利用率、温度）。
- 网络攻击：最近 7 天 `/var/log/ufw.log`（`[UFW BLOCK|DROP|REJECT]`）与
  `/var/log/auth.log` 的 sshd 拒绝/失败登录记录；私有/回环来源不计入攻击统计；
  按 UTC 日聚合尝试数、拦截数、独立来源数、Top 来源、类型/传感器/动作分布
  与来源 IP 列表，并生成有界的 Top 聚合样本事件。

## SSH 安全约束

- 使用 `BatchMode=yes`、`StrictHostKeyChecking=yes`，可选
  `AIOPS_SSH_KNOWN_HOSTS` 指定 known_hosts；`ssh_key_env` 只引用环境变量名，
  未设置即失败关闭。
- 远程命令为固定只读脚本（仅内部日期参数），无用户输入拼接；日志不可读时
  仅尝试固定 `sudo -n` 只读回退，失败则标记传感器不可用。
- 上传走 HTTPS API Bearer 凭据（环境变量名），输出/错误经脱敏，不打印凭据。

## 交付与配置

- CLI：`aiops-ssh-monitor` / `python -m aiops.workers.monitoring_collector`。
- 配置：`AIOPS_MACHINE_REGISTRY`、`AIOPS_INCIDENT_API_URL`、
  `AIOPS_API_TOKEN`、`AIOPS_MONITOR_INTERVAL_SECONDS`（默认 60）、
  `AIOPS_MONITOR_ATTACK_INTERVAL_SECONDS`（默认 300）、
  `AIOPS_MONITOR_SSH_TIMEOUT_SECONDS`、`AIOPS_SSH_KNOWN_HOSTS`、
  `AIOPS_SSH_KEY_PATH`、`--once`/`--machine-id`。
- 上传接口：`POST /api/v1/machines/{machine_id}/resources`、
  `POST /api/v1/machines/{machine_id}/network-attacks`。
