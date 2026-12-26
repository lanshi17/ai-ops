"""Notification-hub adapter and incident summary template."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

import httpx

from aiops.domain.errors import ApiError
from aiops.infrastructure.security import redact_data, redact_text

MAX_CONTENT = 4800
MAX_METADATA_BYTES = 4000


def dashboard_incident_url(dashboard_url: str, incident_id: str) -> str:
    """Stable deep link to a single Incident detail page."""

    return dashboard_url.rstrip("/") + "/incidents/" + quote(str(incident_id), safe="")


def _severity_level(severity: str) -> str:
    value = str(severity or "").lower()
    if value in {"critical", "high", "error"}:
        return "error"
    if value in {"medium", "warning"}:
        return "warning"
    if value in {"low", "info"}:
        return "info"
    return "warning"


def _short(value: Any, limit: int, fallback: str = "-") -> str:
    if value is None or value == "":
        return fallback
    if not isinstance(value, str):
        try:
            value = json.dumps(redact_data(value), ensure_ascii=False)
        except (TypeError, ValueError):
            value = str(value)
    text = redact_text(value, max_length=limit)
    return text or fallback


def build_approval_notification(
    incident: dict[str, Any],
    approval: dict[str, Any],
    *,
    dashboard_url: str,
    callback_url: str | None = None,
    channel: str | None = None,
    remediation_result: Any = None,
    action_ttl_seconds: int = 3600,
    include_actions: bool = True,
) -> dict[str, Any]:
    incident_id = _short(incident.get("incident_id"), 64)
    alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
    alert_name = _short(
        alert.get("alert_name")
        or alert.get("alertname")
        or (alert.get("trigger") if isinstance(alert.get("trigger"), dict) else None)
        or incident.get("service"),
        120,
    )
    target = _short(incident.get("target"), 160)
    machine_id = _short(incident.get("machine_id"), 64) if incident.get("machine_id") else None
    severity = _short(incident.get("severity"), 32)
    diagnosis = incident.get("ai_diagnosis") if isinstance(incident.get("ai_diagnosis"), dict) else {}
    ai_summary = _short(
        diagnosis.get("diagnosis") or diagnosis.get("recommendation") or "N/A",
        600,
    )
    recommendation = _short(diagnosis.get("recommendation") or "N/A", 400)
    action = _short(
        approval.get("approved_action")
        or diagnosis.get("proposed_action")
        or "N/A",
        128,
    )
    raw_hash = approval.get("approved_params_hash") or diagnosis.get("approved_params_hash")
    params_hash = str(raw_hash)[:80] if raw_hash else "sha256:pending"
    risk = _short(
        diagnosis.get("risk_level") or incident.get("risk_level") or "unknown",
        32,
    )
    expires_at = _short(approval.get("expires_at"), 40)
    if remediation_result is None:
        remediation_result = "see incident timeline"
    fix_summary = _short(remediation_result, 500)
    link = dashboard_incident_url(dashboard_url, incident_id)
    title = f"[AIOps 审批] {severity} {alert_name} · {incident_id}"[:200]
    lines = [
        f"Incident: {incident_id}",
        f"告警: {alert_name}",
        f"目标: {target}",
    ]
    if machine_id:
        lines.append(f"机器: {machine_id}")
    lines.extend(
        [
            f"等级: {severity}",
            f"确定性修复结果: {fix_summary}",
            f"AI 诊断摘要: {ai_summary}",
            f"推荐操作: {recommendation}",
            f"待审批动作: {action}",
            f"参数摘要: {params_hash}",
            f"风险等级: {risk}",
            f"审批过期时间: {expires_at}",
            f"处理链接: {link}",
            "",
            "在事件详情页可直接查看最新诊断并批准或拒绝待审批动作；"
            "也可以发送提示词让 Agent 继续排查。发送提示词会替代当前待审批方案"
            "（旧方案标记为 superseded），且发送提示词不代表批准任何方案，"
            "新的分析结果仍需按原策略和审批流程确认。",
            "操作链接仅表示可确认或取消该待审批能力，不代表已批准；"
            "Incident API 会校验签名、过期时间、动作和参数摘要。",
        ]
    )
    content = "\n".join(lines)
    if len(content) > MAX_CONTENT:
        content = content[: MAX_CONTENT - 15] + "\n...[TRUNCATED]"
    metadata = redact_data(
        {
            "incident_id": incident_id,
            "approval_id": approval.get("approval_id"),
            "approved_action": approval.get("approved_action"),
            "approved_params_hash": approval.get("approved_params_hash"),
            "risk_level": risk,
            "severity": severity,
            "service": incident.get("service"),
            "target": incident.get("target"),
            "machine_id": incident.get("machine_id"),
        }
    )
    while len(json.dumps(metadata, ensure_ascii=False).encode("utf-8")) > MAX_METADATA_BYTES:
        metadata.pop("target", None)
        metadata.pop("service", None)
    ttl = max(60, min(int(action_ttl_seconds), 604800))
    payload: dict[str, Any] = {
        "title": title,
        "content": content,
        "level": _severity_level(severity),
        "type": "markdown",
        "tags": ["aiops", "approval", _short(severity, 40)],
        "metadata": metadata,
    }
    if channel:
        payload["channel"] = str(channel)[:100]
    if include_actions:
        payload["actions"] = True
        payload["action_ttl_seconds"] = ttl
        if callback_url:
            payload["callback_url"] = str(callback_url)
    return payload


def build_triage_escalation_notification(
    incident: dict[str, Any],
    *,
    reason: str,
    dashboard_url: str,
    channel: str | None = None,
    diagnosis: dict[str, Any] | None = None,
    action: str | None = None,
) -> dict[str, Any]:
    """Build a generic escalation message for human intervention."""

    incident_id = _short(incident.get("incident_id"), 64)
    alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
    alert_name = _short(
        alert.get("alert_name")
        or alert.get("alertname")
        or alert.get("kind")
        or incident.get("service"),
        120,
    )
    severity = _short(incident.get("severity"), 32)
    diagnosis = diagnosis if isinstance(diagnosis, dict) else {}
    summary = _short(diagnosis.get("diagnosis"), 800, "暂无")
    recommendation = _short(diagnosis.get("recommendation"), 600, "暂无")
    proposed = _short(
        action or diagnosis.get("proposed_action") or "N/A",
        128,
    )
    risk = _short(diagnosis.get("risk_level") or "unknown", 32)
    link = dashboard_incident_url(dashboard_url, incident_id)
    lines = [
        f"Incident: {incident_id}",
        f"告警: {alert_name}",
        f"目标/机器: {_short(incident.get('target'), 160)} / "
        f"{_short(incident.get('machine_id'), 64, '-')}",
        f"等级/状态: {severity} / {_short(incident.get('status'), 32)}",
        f"dsh-pi 诊断: {summary}",
        f"建议: {recommendation}",
        f"建议动作: {proposed} · 风险: {risk}",
        f"人工介入原因: {_short(reason, 1000)}",
        f"处理链接: {link}",
        "",
        "打开同一事件详情可查看最新诊断、批准或拒绝待审批方案，"
        "也可以发送提示词让 Agent 继续排查（发送提示词会替代当前待审批方案，"
        "不代表批准任何方案）。",
    ]
    content = "\n".join(lines)
    if len(content) > MAX_CONTENT:
        content = content[: MAX_CONTENT - 15] + "\n...[TRUNCATED]"
    metadata = redact_data(
        {
            "incident_id": incident_id,
            "machine_id": incident.get("machine_id"),
            "service": incident.get("service"),
            "target": incident.get("target"),
            "severity": severity,
            "proposed_action": proposed,
            "reason": _short(reason, 300),
        }
    )
    payload: dict[str, Any] = {
        "title": f"[AIOps 人工介入] {severity} {alert_name} · {incident_id}"[:200],
        "content": redact_text(content, max_length=MAX_CONTENT),
        "level": _severity_level(severity),
        "type": "markdown",
        "tags": ["aiops", "auto-triage", "human-intervention", severity[:40]],
        "metadata": metadata,
    }
    if channel:
        payload["channel"] = str(channel)[:100]
    return payload


def _recovery_diagnosis_summary(incident: dict[str, Any]) -> str:
    diagnosis = incident.get("ai_diagnosis") if isinstance(incident.get("ai_diagnosis"), dict) else {}
    return _short(
        diagnosis.get("diagnosis") or diagnosis.get("recommendation") or "暂无",
        600,
    )


def _recovery_machine(incident: dict[str, Any], target: Any = None) -> str:
    return _short(
        incident.get("machine_id") or target or incident.get("target"),
        160,
    )


def _recovery_outcome_text(recovered: bool) -> str:
    if recovered:
        return "健康检查已确认恢复（healthy=true，自动关闭）"
    return "动作执行成功，未独立确认恢复（缺少独立健康检查证据）"


def build_recovery_feedback_notification(
    incident: dict[str, Any],
    *,
    action: str,
    recovered: bool,
    dashboard_url: str,
    target: Any = None,
    channel: str | None = None,
) -> dict[str, Any]:
    """Build a sanitized recovery result notification for notification-hub."""

    incident_id = _short(incident.get("incident_id"), 64)
    alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
    alert_name = _short(
        alert.get("alert_name")
        or alert.get("alertname")
        or incident.get("service"),
        120,
    )
    severity = _short(incident.get("severity"), 32)
    machine = _recovery_machine(incident, target)
    action_name = _short(action, 128)
    diagnosis_summary = _recovery_diagnosis_summary(incident)
    outcome = _recovery_outcome_text(recovered)
    link = dashboard_incident_url(dashboard_url, incident_id)
    lines = [
        f"Incident: {incident_id}",
        f"机器: {machine}",
        f"动作: {action_name}",
        f"处置结果: {outcome}",
        f"AI 诊断摘要: {diagnosis_summary}",
        f"处理链接: {link}",
    ]
    content = "\n".join(lines)
    if len(content) > MAX_CONTENT:
        content = content[: MAX_CONTENT - 15] + "\n...[TRUNCATED]"
    metadata = redact_data(
        {
            "incident_id": incident_id,
            "machine_id": incident.get("machine_id"),
            "target": incident.get("target") or target,
            "action": action_name,
            "outcome": "recovered" if recovered else "action_completed",
            "service": incident.get("service"),
            "severity": severity,
        }
    )
    payload: dict[str, Any] = {
        "title": f"[AIOps 处置结果] {severity} {alert_name} · {incident_id}"[:200],
        "content": redact_text(content, max_length=MAX_CONTENT),
        "level": _severity_level(severity),
        "type": "markdown",
        "tags": [
            "aiops",
            "auto-triage",
            "recovery-feedback",
            "recovered" if recovered else "action-completed",
            severity[:40],
        ],
        "metadata": metadata,
    }
    if channel:
        payload["channel"] = str(channel)[:100]
    return payload


def build_recovery_feedback_card(
    incident: dict[str, Any],
    *,
    action: str,
    recovered: bool,
    dashboard_url: str,
    target: Any = None,
) -> dict[str, Any]:
    """Build a buttonless Feishu result card for a recovery feedback message."""

    incident_id = _short(incident.get("incident_id"), 64)
    machine = _recovery_machine(incident, target)
    action_name = _short(action, 128)
    diagnosis_summary = _recovery_diagnosis_summary(incident)
    outcome = _recovery_outcome_text(recovered)
    link = dashboard_incident_url(dashboard_url, incident_id)
    content = "\n".join(
        [
            f"**Incident**: {incident_id}",
            f"**机器**: {machine}",
            f"**动作**: `{action_name}`",
            f"**处置结果**: {outcome}",
            f"**AI 诊断摘要**: {diagnosis_summary}",
            f"**处理链接**: {link}",
        ]
    )
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "title": {
                "tag": "plain_text",
                "content": f"AIOps 处置结果 · {incident_id}"[:200],
            },
            "template": "green" if recovered else "orange",
        },
        "elements": [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": redact_text(content, max_length=MAX_CONTENT),
                },
            }
        ],
    }


def build_triage_diagnostic_card(
    incident: dict[str, Any],
    *,
    reason: str,
    dashboard_url: str,
    diagnosis: dict[str, Any] | None = None,
    action: str | None = None,
) -> dict[str, Any]:
    """Build a buttonless Feishu diagnosis card with same-incident follow-up usage."""

    incident_id = _short(incident.get("incident_id"), 64)
    alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
    alert_name = _short(
        alert.get("alert_name")
        or alert.get("alertname")
        or alert.get("kind")
        or incident.get("service"),
        120,
    )
    severity = _short(incident.get("severity"), 32)
    diagnosis = diagnosis if isinstance(diagnosis, dict) else {}
    summary = _short(diagnosis.get("diagnosis"), 800, "暂无")
    recommendation = _short(diagnosis.get("recommendation"), 600, "暂无")
    proposed = _short(action or diagnosis.get("proposed_action") or "N/A", 128)
    risk = _short(diagnosis.get("risk_level") or "unknown", 32)
    link = dashboard_incident_url(dashboard_url, incident_id)
    prompt = f"@机器人 {incident_id} 提示词"
    content = "\n".join(
        [
            f"**Incident**: {incident_id}",
            f"**告警**: {alert_name}",
            f"**目标/机器**: {_short(incident.get('target'), 160)} / "
            f"{_short(incident.get('machine_id'), 64, '-')}",
            f"**等级/状态**: {severity} / {_short(incident.get('status'), 32)}",
            f"**dsh-pi 诊断**: {summary}",
            f"**建议**: {recommendation}",
            f"**建议动作**: {proposed} · 风险: {risk}",
            f"**人工介入原因**: {_short(reason, 1000)}",
            f"**处理链接**: {link}",
            "",
            f"**群内追问用法**: `{prompt}`",
            "发送提示词会替代当前待审批方案（旧方案标记为 superseded），"
            "且不代表批准任何方案；新分析仍按原策略和审批流程确认。",
        ]
    )
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "title": {
                "tag": "plain_text",
                "content": f"AIOps 诊断 · {incident_id}"[:200],
            },
            "template": "orange",
        },
        "elements": [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": redact_text(content, max_length=MAX_CONTENT),
                },
            }
        ],
    }


class NotificationError(Exception):
    def __init__(self, code: str, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class NotificationHubClient:
    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_seconds = timeout_seconds
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
            trust_env=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.token:
            raise NotificationError(
                "NOTIFICATION_NOT_CONFIGURED", "Notification-hub token is not configured"
            )
        url = f"{self.base_url}/notify"
        try:
            response = self._client.post(
                url,
                json=payload,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                    "User-Agent": "unified-aiops-notification-adapter/0.1",
                },
                timeout=self.timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            raise NotificationError("NOTIFICATION_TIMEOUT", "notification-hub request timed out") from exc
        except httpx.HTTPError as exc:
            raise NotificationError("NOTIFICATION_UPSTREAM_ERROR", "notification-hub request failed") from exc
        try:
            body = response.json()
        except ValueError as exc:
            raise NotificationError("NOTIFICATION_UPSTREAM_ERROR", "notification-hub returned non-JSON") from exc
        if response.status_code >= 400 or not body.get("delivered"):
            message = redact_text(
                str(body.get("error") or "notification delivery failed"),
                max_length=300,
            )
            raise NotificationError(
                "NOTIFICATION_FAILED", message, status_code=response.status_code
            )
        return body


class NotificationAdapter:
    def __init__(
        self,
        client: NotificationHubClient,
        *,
        dashboard_url: str = "http://127.0.0.1:8080/dashboard/",
        default_channel: str | None = None,
        callback_url: str | None = None,
        actions_enabled: bool = True,
    ) -> None:
        self.client = client
        self.dashboard_url = dashboard_url
        self.default_channel = default_channel
        self.callback_url = callback_url
        self.actions_enabled = bool(actions_enabled)

    def send_approval(
        self,
        incident: dict[str, Any],
        approval: dict[str, Any],
        *,
        remediation_result: Any = None,
        callback_url: str | None = None,
        channel: str | None = None,
        action_ttl_seconds: int = 3600,
        actions_enabled: bool | None = None,
    ) -> dict[str, Any]:
        include_actions = (
            self.actions_enabled if actions_enabled is None else bool(actions_enabled)
        )
        payload = build_approval_notification(
            incident,
            approval,
            dashboard_url=self.dashboard_url,
            callback_url=callback_url or self.callback_url,
            channel=channel or self.default_channel,
            remediation_result=remediation_result,
            action_ttl_seconds=action_ttl_seconds,
            include_actions=include_actions,
        )
        return self.client.send(payload)
