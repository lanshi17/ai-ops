---
schema_version: 1
id: ADR-006
type: ADR
name: "Feishu interactive approval cards and card action callbacks"
design_status: approved
implementation_status: in_progress
verification_status: pending
---

# ADR-006 — 飞书交互式审批卡片与卡片回调

Status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `ADR-004`, `ADR-005`, `TASK-045`

## 背景

现有自动分诊 Worker 通过 notification-hub 发送审批通知与 Dashboard 链接，值班人
需打开浏览器完成审批；SPEC 原始评审提出“飞书交互式审批卡片，让值班人在 IM 中完成
审批/拒绝/补充指令”。仓库已有飞书自建应用机器人事件接入（验证 Token/Encrypt Key、
白名单、加密事件解密与去重），但尚未发送交互式卡片，也不处理卡片 action 回调。

## 决策

1. **卡片发送**：新增 `AIOPS_FEISHU_APPROVAL_CARDS_ENABLED` 与
   `AIOPS_FEISHU_APPROVAL_CHAT_ID`（默认关闭）。启用后 Worker 在
   `AWAITING_HUMAN` 通知阶段直接调用 `FeishuClient.send_card` 向指定 Chat 发送
   interactive card，不再走 notification-hub 文本路径；卡片携带 Incident/告警/
   目标/等级/动作/参数摘要/AI 摘要/过期时间与 Dashboard 多端链接，按钮 `value`
   绑定 `kind=approval_card`、`decision=approve|reject`、`incident_id`、
   `approval_id`、`approved_action`、`approved_params_hash`。发送失败写入 Worker
   本地状态 `notify_approval` 并按既有轮询重试。
2. **卡片回调**：扩展 `POST /api/v1/feishu/events` 识别 v2 `card.action.trigger`
   事件与旧版 `{open_id, token, action}` 回调载荷；沿用 Verification Token/Encrypt
   Key 签名/解密、Chat/Sender 白名单校验。只接受 `kind=approval_card` 的
   approve/reject 动作且要求完整绑定字段；通过既有 `approve_incident` /
   `reject_incident` 校验审批 ID、动作、参数哈希、过期与状态机，不绕过审批规则。
   操作者记录为 `feishu:<open_id>`，不视为平台账号认证；非法请求返回 JSON toast
   错误且不改变 Incident 状态。
3. **安全边界**：卡片 `value` 只包含非敏感标识和参数摘要，不含参数明文或凭据；
   卡片 HTTP 客户端使用应用凭据换取的 tenant token；卡片发送与回调不新增任何
   AI 直接执行通道。审批通过后的执行仍经 Job 派发与 Action Wrapper。

## 后果

- 新增两个配置项，无新增数据库迁移；卡片回调复用 Feishu event endpoint 与既有
  approval/audit 记录。
- 默认关闭卡片功能，现有 notification-hub 文本通知与 Dashboard 流程保持兼容。
- 卡片审批操作者标识以飞书 open_id 形式进入审批/事件记录；如需映射到平台用户，
  后续需单独设计账号绑定，不自动把群成员视为平台认证。
