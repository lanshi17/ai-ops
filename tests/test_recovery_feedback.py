from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import httpx

from aiops.feishu import FeishuApiError
from aiops.ai.client import OpenClawError
from aiops.security import isoformat_z, utcnow
from aiops.triage_worker import IncidentApiClient, TriageStateStore, TriageWorker

from conftest import make_settings
from test_triage_worker import (
    FakeDshClient,
    FakeHub,
    FakeIncidentApi,
    FakeWrapper,
    _custom_registry,
    _incident,
    _output,
)


CHAT_ID = "oc_feedback_group"


class _CardClient:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def send_card(self, chat_id: str, card: dict[str, Any]) -> str:
        if self.fail:
            raise FeishuApiError("card upstream down")
        self.sent.append((chat_id, dict(card)))
        return "om_feedback_1"

    def close(self) -> None:
        return None


class _ResultWrapper(FakeWrapper):
    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__()
        self.result = result

    def execute(self, payload: dict[str, Any]) -> tuple[dict[str, Any], int]:
        self.calls.append(dict(payload))
        return {
            "success": True,
            "result": dict(self.result),
            "error": None,
            "duration_ms": 7,
        }, 0


class _ManualCloseApi(FakeIncidentApi):
    def record_health_check(
        self, incident_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        self.health_checks.append(dict(payload))
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        self.incident["resolution"] = {
            "summary": "manual close",
            "manual_close": True,
            "operator": "oncall-a",
            "health_check": {
                "action": self.jobs[-1]["action"] if self.jobs else None,
                "success": True,
                "result": result,
            },
            "resolved_at": isoformat_z(utcnow()),
        }
        self.incident["status"] = "CLOSED"
        return dict(self.incident)


def _settings(tmp_path, **overrides: Any):
    base = dict(
        triage_notification_channel="feishu",
        notification_actions_enabled=False,
    )
    base.update(overrides)
    return make_settings(tmp_path, **base)


def _auto_output(incident: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    output = _output(
        incident["incident_id"],
        proposed_action="test.repair",
        risk_level="low",
        require_human=False,
        diagnosis="worker stuck token=supersecretvalue",
        proposed_params={"service": "payments"},
    )
    output.update(overrides)
    return output


def _build_worker(
    tmp_path,
    *,
    settings,
    api,
    dsh=None,
    wrapper=None,
    hub=None,
    cards=None,
    state_path: str | None = None,
) -> TriageWorker:
    settings = replace(
        settings,
        triage_machine_id=settings.triage_machine_id or "lanshi-dev",
    )
    return TriageWorker(
        settings,
        api=api,
        registry=_custom_registry(),
        dsh_client=dsh or FakeDshClient(_auto_output(api.incident)),
        action_wrapper=wrapper or _ResultWrapper({"health_check": {"healthy": True}}),
        notification_hub=hub or FakeHub(),
        state_store=TriageStateStore(
            state_path or str(tmp_path / "feedback-state.db")
        ),
        feishu_card_client=cards,
    )


def test_recovery_feedback_reports_recovered_incident_with_sanitized_fields(tmp_path):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    wrapper = _ResultWrapper({"health_check": {"healthy": True}})
    hub = FakeHub()
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident)),
        wrapper=wrapper,
        hub=hub,
    )
    try:
        summary = worker.poll_once(now=now)
        feedback = worker.state.get_recovery_feedback(incident["incident_id"])
        triage_state = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    assert api.incident["status"] == "CLOSED"
    assert len(wrapper.calls) == 1 and len(api.executions) == 1
    assert summary["executed"] == 1 and summary["notified"] == 1
    assert len(hub.sent) == 1
    payload = hub.sent[0]
    content = payload["content"]
    incident_id = incident["incident_id"]
    assert incident_id in content
    assert "lanshi-dev" in content
    assert "test.repair" in content
    assert "worker stuck" in content
    assert f"/dashboard/incidents/{incident_id}" in content
    assert "健康检查已确认恢复" in content
    assert "supersecretvalue" not in json.dumps(payload, ensure_ascii=False)
    assert "actions" not in payload
    assert feedback is not None and feedback["status"] == "sent"
    assert feedback["attempts"] == 0
    assert triage_state is not None and triage_state["stage"] == "done"


def test_recovery_feedback_distinguishes_action_completed_without_health_evidence(
    tmp_path,
):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    wrapper = _ResultWrapper({"repaired": True})
    hub = FakeHub()
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident)),
        wrapper=wrapper,
        hub=hub,
    )
    try:
        worker.poll_once(now=now)
        feedback = worker.state.get_recovery_feedback(incident["incident_id"])
    finally:
        worker.close()
    assert api.incident["status"] == "CLOSED"
    assert api.health_checks[-1]["result"]["source"] == "action_wrapper"
    assert len(hub.sent) == 1
    content = hub.sent[0]["content"]
    assert "动作执行成功" in content
    assert "未独立确认恢复" in content
    assert "健康检查已确认恢复" not in content
    assert feedback is not None and feedback["status"] == "sent"
    assert feedback["context"]["outcome"] == "action_completed"


def test_recovery_feedback_does_not_report_unrecovered_or_manual_close(tmp_path):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    wrapper = _ResultWrapper({"health_check": {"healthy": False}})
    hub = FakeHub()
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident)),
        wrapper=wrapper,
        hub=hub,
    )
    try:
        worker.poll_once(now=now)
        unrecovered_feedback = worker.state.get_recovery_feedback(
            incident["incident_id"]
        )
    finally:
        worker.close()
    assert api.incident["status"] == "AI_ANALYZING"
    assert len(wrapper.calls) == 1
    assert hub.sent == []
    assert unrecovered_feedback is None

    manual_dir = tmp_path / "manual"
    manual_dir.mkdir()
    manual_settings = _settings(manual_dir)
    manual_incident = _incident(now)
    manual_api = _ManualCloseApi(_custom_registry(), manual_settings, manual_incident)
    manual_wrapper = _ResultWrapper({"health_check": {"healthy": True}})
    manual_hub = FakeHub()
    manual_worker = _build_worker(
        manual_dir,
        settings=manual_settings,
        api=manual_api,
        dsh=FakeDshClient(_auto_output(manual_incident)),
        wrapper=manual_wrapper,
        hub=manual_hub,
    )
    try:
        manual_worker.poll_once(now=now)
        manual_feedback = manual_worker.state.get_recovery_feedback(
            manual_incident["incident_id"]
        )
    finally:
        manual_worker.close()
    assert manual_api.incident["status"] == "CLOSED"
    assert manual_api.incident["resolution"]["manual_close"] is True
    assert len(manual_wrapper.calls) == 1
    assert manual_hub.sent == []
    assert manual_feedback is None


def test_recovery_feedback_retry_persists_across_restart_without_rerunning_action(
    tmp_path,
):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    wrapper = _ResultWrapper({"health_check": {"healthy": True}})
    hub = FakeHub(fail=True)
    state_path = str(tmp_path / "retry-state.db")
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident)),
        wrapper=wrapper,
        hub=hub,
        state_path=state_path,
    )
    try:
        first = worker.poll_once(now=now)
        pending = worker.state.get_recovery_feedback(incident["incident_id"])
        triage_state = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    assert len(wrapper.calls) == 1
    assert len(api.jobs) == 1 and len(api.executions) == 1
    assert hub.sent == [] and first["errors"]
    assert pending["status"] == "pending" and pending["attempts"] == 1
    assert pending["context"] is not None
    assert triage_state["stage"] == "done"

    hub.fail = False
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(),
        wrapper=wrapper,
        hub=hub,
        state_path=state_path,
    )
    try:
        second = worker.poll_once(now=now)
        sent = worker.state.get_recovery_feedback(incident["incident_id"])
        triage_after = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    assert len(wrapper.calls) == 1
    assert len(api.jobs) == 1 and len(api.executions) == 1
    assert sent["status"] == "sent" and sent["last_error"] is None
    assert len(hub.sent) == 1 and second["notified"] == 1
    assert triage_after["stage"] == "done"

    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(),
        wrapper=wrapper,
        hub=hub,
        state_path=state_path,
    )
    try:
        worker.poll_once(now=now)
    finally:
        worker.close()
    assert len(wrapper.calls) == 1 and len(hub.sent) == 1


def test_feishu_result_card_retries_and_notifies_while_hub_fails_without_duplicate(
    tmp_path,
):
    now = utcnow()
    settings = _settings(
        tmp_path,
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
    )
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    wrapper = _ResultWrapper({"health_check": {"healthy": True}})
    hub = FakeHub(fail=True)
    cards = _CardClient(fail=True)
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident)),
        wrapper=wrapper,
        hub=hub,
        cards=cards,
    )
    try:
        first = worker.poll_once(now=now)
        pending = worker.state.get_recovery_feedback(incident["incident_id"])
        cards.fail = False
        second = worker.poll_once(now=now)
        sent = worker.state.get_recovery_feedback(incident["incident_id"])
        third = worker.poll_once(now=now)
    finally:
        worker.close()
    assert first["errors"] and pending["status"] == "pending"
    assert pending["attempts"] == 1
    assert len(wrapper.calls) == 1 and len(api.executions) == 1
    assert hub.sent == []
    assert sent["status"] == "sent" and second["notified"] == 1
    assert len(cards.sent) == 1
    assert cards.sent[0][0] == CHAT_ID
    card = cards.sent[0][1]
    assert "action" not in {element.get("tag") for element in card["elements"]}
    content = card["elements"][0]["text"]["content"]
    incident_id = incident["incident_id"]
    assert incident_id in card["header"]["title"]["content"]
    for expected in (
        incident_id,
        "lanshi-dev",
        "test.repair",
        "worker stuck",
        f"/dashboard/incidents/{incident_id}",
        "健康检查已确认恢复",
    ):
        assert expected in content
    assert third["notified"] == 0
    assert len(cards.sent) == 1 and len(wrapper.calls) == 1


def test_escalation_card_mode_sends_diagnostic_followup_card_without_hub_and_retries(
    tmp_path,
):
    now = utcnow()
    settings = _settings(
        tmp_path,
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
    )
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    hub = FakeHub(fail=True)
    cards = _CardClient(fail=True)
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(error=OpenClawError("AI_INVALID_OUTPUT", "bad JSON output")),
        hub=hub,
        cards=cards,
    )
    try:
        first = worker.poll_once(now=now)
        pending = worker.state.get(incident["incident_id"])
        assert cards.sent == [] and hub.sent == []
        cards.fail = False
        second = worker.poll_once(now=now)
        third = worker.poll_once(now=now)
        final_state = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    incident_id = incident["incident_id"]
    assert api.incident["status"] == "ESCALATED"
    assert first["escalated"] == 1 and first["notified"] == 0 and first["errors"]
    assert pending["stage"] == "notify_escalation" and pending["attempts"] == 1
    assert second["notified"] == 1
    assert len(cards.sent) == 1
    assert cards.sent[0][0] == CHAT_ID
    card = cards.sent[0][1]
    assert "action" not in {element.get("tag") for element in card["elements"]}
    content = card["elements"][0]["text"]["content"]
    assert f"@机器人 {incident_id} 提示词" in content
    assert "提示词" in content
    assert "bad JSON output" in content
    assert f"/dashboard/incidents/{incident_id}" in content
    assert hub.sent == []
    assert final_state["stage"] == "done"
    assert third["notified"] == 0
    assert len(cards.sent) == 1 and hub.sent == []


def test_escalation_retry_skips_stale_notification_when_incident_left_escalated(
    tmp_path,
):
    now = utcnow()
    settings = _settings(
        tmp_path,
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
    )
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    hub = FakeHub()
    cards = _CardClient(fail=True)
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(error=OpenClawError("AI_INVALID_OUTPUT", "bad JSON output")),
        hub=hub,
        cards=cards,
    )
    try:
        first = worker.poll_once(now=now)
        pending = worker.state.get(incident["incident_id"])
        assert first["escalated"] == 1 and first["notified"] == 0
        assert pending["stage"] == "notify_escalation" and pending["attempts"] == 1
        api.incident["status"] = "AWAITING_HUMAN"
        cards.fail = False
        second = worker.poll_once(now=now)
        state = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    assert second["notified"] == 0
    assert cards.sent == [] and hub.sent == []
    assert state["stage"] == "done"
    assert "incident status changed to AWAITING_HUMAN" in (state["last_error"] or "")


def test_approval_retry_skips_superseded_original_approval_card(tmp_path):
    now = utcnow()
    settings = _settings(
        tmp_path,
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
    )
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    hub = FakeHub()
    cards = _CardClient(fail=True)
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident, require_human=True)),
        hub=hub,
        cards=cards,
    )
    try:
        first = worker.poll_once(now=now)
        pending = worker.state.get(incident["incident_id"])
        assert first["notified"] == 0 and first["errors"]
        assert pending["stage"] == "notify_approval" and pending["attempts"] == 1
        assert pending["approval_id"] == "apr-test-1"
        original = dict(api.approvals[0])
        api.approvals[0]["decision"] = "superseded"
        api.approvals.append(
            {**original, "approval_id": "apr-test-2", "decision": "pending"}
        )
        cards.fail = False
        second = worker.poll_once(now=now)
        state = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    assert api.incident["status"] == "AWAITING_HUMAN"
    assert second["notified"] == 0
    assert cards.sent == [] and hub.sent == []
    assert state["stage"] == "done"


def test_worker_sends_current_round_guidance_request_id_overriding_model_value(
    tmp_path,
):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(
        now,
        status="AI_ANALYZING",
        triage_guidance={
            "guidance": "先检查服务状态",
            "operator": "oncall-a",
            "request_id": "guide-round-2",
            "requested_at": isoformat_z(now),
            "previous_status": "AWAITING_HUMAN",
        },
    )
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    forged_output = _auto_output(
        incident,
        require_human=True,
        guidance_request_id="model-forged",
    )
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(),
        hub=FakeHub(),
    )
    worker.adapter = SimpleNamespace(
        evaluate=lambda context: SimpleNamespace(output=forged_output)
    )
    try:
        summary = worker.poll_once(now=now)
    finally:
        worker.close()
    assert summary["diagnosed"] == 1
    assert api.guidance_request_ids == ["guide-round-2"]
    assert forged_output["guidance_request_id"] == "model-forged"


def test_worker_binds_stale_round_snapshot_when_new_guidance_arrives_during_ai(
    tmp_path,
):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(
        now,
        status="AI_ANALYZING",
        triage_guidance={
            "guidance": "旧轮指示",
            "operator": "oncall-a",
            "request_id": "guide-round-1",
            "requested_at": isoformat_z(now),
            "previous_status": "AWAITING_HUMAN",
        },
    )
    api = FakeIncidentApi(_custom_registry(), settings, incident)

    class _AdvancingDsh(FakeDshClient):
        def request_diagnosis(self, ai_input: dict[str, Any]) -> dict[str, Any]:
            self.calls.append(dict(ai_input))
            api.incident["triage_guidance"] = {
                "guidance": "新轮指示",
                "operator": "oncall-b",
                "request_id": "guide-round-new",
                "requested_at": isoformat_z(utcnow()),
                "previous_status": "AI_ANALYZING",
            }
            return dict(self.output)

    dsh = _AdvancingDsh(_auto_output(incident, require_human=True))
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=dsh,
        hub=FakeHub(),
    )
    try:
        worker.poll_once(now=now)
    finally:
        worker.close()
    assert api.guidance_request_ids == ["guide-round-1"]
    assert api.incident["triage_guidance"]["request_id"] == "guide-round-new"


def test_worker_sends_empty_guidance_request_id_without_guidance(tmp_path):
    now = utcnow()
    settings = _settings(tmp_path)
    incident = _incident(now)
    api = FakeIncidentApi(_custom_registry(), settings, incident)
    worker = _build_worker(
        tmp_path,
        settings=settings,
        api=api,
        dsh=FakeDshClient(_auto_output(incident, require_human=True)),
        hub=FakeHub(),
    )
    try:
        worker.poll_once(now=now)
    finally:
        worker.close()
    assert api.guidance_request_ids == [""]


def test_incident_api_client_record_diagnosis_sends_empty_guidance_request_id():
    bodies: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"incident_id": "INC-1"})

    api = IncidentApiClient(
        "http://incident-api.test",
        None,
        transport=httpx.MockTransport(_handler),
    )
    try:
        api.record_diagnosis("INC-1", {"diagnosis": "no guidance"})
    finally:
        api.close()
    assert bodies == [
        {"diagnosis": "no guidance", "guidance_request_id": ""}
    ]


def test_incident_api_client_record_diagnosis_preserves_guidance_request_id():
    bodies: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"incident_id": "INC-1"})

    api = IncidentApiClient(
        "http://incident-api.test",
        None,
        transport=httpx.MockTransport(_handler),
    )
    try:
        api.record_diagnosis(
            "INC-1",
            {"diagnosis": "guided", "guidance_request_id": "guide-round-2"},
        )
    finally:
        api.close()
    assert bodies == [
        {"diagnosis": "guided", "guidance_request_id": "guide-round-2"}
    ]
