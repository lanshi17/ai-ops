---
schema_version: 1
id: ADR-009
type: ADR
name: "SSH hardware resource and daily network attack monitoring"
design_status: reviewed
implementation_status: not_started
verification_status: pending
---

# ADR-009 — SSH 硬件资源与每日网络攻击拦截监控

Status: reviewed (awaiting repository owner approval)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `MOD-ORCHESTRATION`, `MOD-NETSEC`, `MOD-DASHBOARD`, `COMP-SSH-MONITORING`, `TASK-054`

## 背景

Dashboard 的机器中心只展示心跳、盘点与 Runtime 状态，缺少 CPU/GPU、内存、
磁盘和网络流量等硬件资源观测；网络安全模块只有 Webhook 与手工事件入口，部署
环境没有任何网络攻击数据来源，导致“网络监控没有一条信息”。现有 `home`、
`lanshi-dev`、`lab` 机器已登记为 `local` / `ssh` 传输，主机侧具备 OpenSSH 与
可读的 UFW/auth 日志，可以用只读 SSH 采集真实主机数据并回传控制面，无需在
每台机器新装容器或授予平台任意 Shell。

## 决策

1. **控制面新增只读观测接口与持久化**：
   - `machine_resource_snapshots` 保存一次规范化硬件资源快照（CPU 使用率/
     load/核数、内存/swap、根分区磁盘、GPU 设备与利用率/显存/温度、网络接口
     字节计数、uptime、主机与内核），保留历史并按 `machine_id + collected_at`
     幂等写入。
   - `network_attack_daily_stats` 按 `machine_id + day` 保存每日攻击尝试数、
     拦截数、独立攻击源数、Top 来源、按类型/传感器/动作分布与来源 IP 列表。
   - 新增 `POST/GET /api/v1/machines/{machine_id}/resources`、
     `POST/GET /api/v1/machines/{machine_id}/network-attacks`、
     `GET /api/v1/network-security/attacks`；`GET /api/v1/dashboard/machines/
     summary` 增加 `resources` 汇总，`GET /api/v1/network-security/overview`
     增加 `attacks` 今日/7 天趋势与 Top 统计。写入要求 operator 权限并写平台
     审计，读取遵循 `machine_scope`。
2. **独立只读 SSH 采集器 `aiops-ssh-monitor`**：在受控主机侧运行（沿用
   `AIOPS_MACHINE_REGISTRY`，`local` 传输执行本地固定命令，`ssh` 传输调用系统
   OpenSSH 客户端）。固定命令只读取 `/proc`、`df`、可选 `nvidia-smi`，以及
   带 `sudo -n` 只读回退的 `/var/log/ufw.log`、`/var/log/auth.log`；使用
   `BatchMode=yes` + `StrictHostKeyChecking=yes`（可选
   `AIOPS_SSH_KNOWN_HOSTS`），不接收用户命令、不修改主机、不记录凭据值。
   采集输出解析为白名单 Schema 负载后通过 Bearer 凭据上传 HTTPS API。
3. **每日攻击统计与代表性事件**：采集器按 UTC 日汇总最近 7 天 UFW
   BLOCK/DROP/REJECT 与 sshd 拒绝/失败登录记录，仅把全局可路由来源 IP 计入
   攻击尝试；每日同时生成有界的 Top 聚合样本事件（action=`blocked`、
   status=`mitigated`、不自动创建 Incident），按稳定外部 ID 幂等更新
   `occurrences`（取最大值而非累加），避免重复采集膨胀。平台仍不修改主机
   防火墙，阻断执行边界不变。
4. **Dashboard 展示**：机器中心入口增加平均 CPU/内存/磁盘与 GPU 利用率 KPI
   和按机器资源图表；机器详情新增“硬件资源”分区展示最新资源、GPU/网卡明细
   与历史；网络安全入口增加今日拦截攻击、今日攻击来源、近 7 天拦截 KPI 与
   每日攻击/拦截趋势，并在事件子页增加每日攻击拦截统计表。继续使用
   `textContent` 渲染，不引入 `innerHTML`、页面存储或 Token 字样。

## 后果

- 新增 `migrations/postgres/0015_monitoring.sql`；旧数据库需顺序执行。
- 采集器默认 60s 采集资源、300s 汇总攻击日志，写入频率与保留策略由服务端
  有界控制（资源快照按机器保留最近 2000 条）。
- SSH 登录沿用部署主机既有的严格 known_hosts/密钥环境变量；采集器只读，不
  赋予平台交互式 Shell 或防火墙修改能力。
- 攻击来源判定依赖机器本地 UFW 与 sshd 日志格式/权限；日志缺失、不可读或
  轮转时当日统计可能偏低，采集器输出中保留传感器可用性标记以便排查。
