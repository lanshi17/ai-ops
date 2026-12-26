"""Feishu interactive approval card builder."""

from __future__ import annotations

from typing import Any, Mapping

from aiops.infrastructure.security import redact_text
from aiops.infrastructure.integrations.approvals.notification import dashboard_incident_url


def build_approval_card(
    incident: Mapping[str, Any],
    approval: Mapping[str, Any],
    *,
    dashboard_url: str,
) -> dict[str, Any]:
    """Build a Feishu interactive approval card with bound action values."""

    incident_id = str(incident.get("incident_id") or "")
    approval_id = str(approval.get("approval_id") or "")
    action_name = str(approval.get("approved_action") or "")
    params_hash = str(approval.get("approved_params_hash") or "")
    alert = incident.get("alert") if isinstance(incident.get("alert"), Mapping) else {}
    alert_name = str(alert.get("alert_name") or alert.get("alertname") or "Incident")
    diagnosis = incident.get("ai_diagnosis") if isinstance(incident.get("ai_diagnosis"), Mapping) else {}
    summary = redact_text(
        str(diagnosis.get("diagnosis") or diagnosis.get("recommendation") or "N/A"),
        max_length=400,
    )
    link = dashboard_incident_url(dashboard_url, incident_id)
    content = "\n".join(
        [
            f"**Incident**: {incident_id}",
            f"**告警**: {redact_text(alert_name, max_length=120)}",
            f"**目标**: {incident.get('machine_id') or incident.get('target') or '-'}",
            f"**等级**: {incident.get('severity') or '-'}",
            f"**待审批动作**: `{redact_text(action_name, max_length=128)}`",
            f"**参数摘要**: `{params_hash[:80]}`",
            f"**AI 诊断摘要**: {summary}",
            f"**审批过期时间**: {approval.get('expires_at') or '-'}",
            f"**继续追问（可复制）**: @机器人 {incident_id} <提示词>，"
            "或直接回复本话题 @机器人 <提示词>",
            "发送提示词会让 dsh-pi 重新分析并替代当前待审批方案，不代表批准。",
        ]
    )
    base_value = {
        "kind": "approval_card",
        "incident_id": incident_id,
        "approval_id": approval_id,
        "approved_action": action_name,
        "approved_params_hash": params_hash,
    }
    buttons = [
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "批准"},
            "type": "primary",
            "value": {**base_value, "decision": "approve"},
        },
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "拒绝"},
            "type": "danger",
            "value": {**base_value, "decision": "reject"},
        },
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "打开 Dashboard"},
            "type": "default",
            "multi_url": {
                "url": link,
                "pc_url": link,
                "android_url": link,
                "ios_url": link,
            },
        },
    ]
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "title": {
                "tag": "plain_text",
                "content": f"AIOps 审批 · {incident_id}"[:200],
            },
            "template": "orange",
        },
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": content}},
            {"tag": "action", "actions": buttons},
        ],
    }
