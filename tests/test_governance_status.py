from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IMPLEMENTATION = REPO / "docs" / "plans" / "implementation"
DECISIONS = IMPLEMENTATION / "08-decisions"

ALLOWED_DESIGN = {"draft", "reviewed", "approved"}
ALLOWED_IMPLEMENTATION = {"not_started", "in_progress", "implemented"}
ALLOWED_VERIFICATION = {"pending", "passed", "failed"}


def _frontmatter(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            break
        match = re.match(r"^([a-z_]+):\s*(.+)$", line)
        if match:
            values[match.group(1)] = match.group(2).strip()
    return values


def test_adr_frontmatter_enums_and_index_status_match():
    index = (DECISIONS / "README.md").read_text(encoding="utf-8")
    rows: dict[str, list[str]] = {}
    for line in index.splitlines():
        if line.startswith("| [ADR-"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            match = re.search(r"ADR-(\d{3})", cells[0])
            if match:
                rows[match.group(1)] = cells
    for path in sorted(DECISIONS.glob("ADR-*.md")):
        frontmatter = _frontmatter(path)
        assert frontmatter["design_status"] in ALLOWED_DESIGN
        assert frontmatter["implementation_status"] in ALLOWED_IMPLEMENTATION
        assert frontmatter["verification_status"] in ALLOWED_VERIFICATION
        number = path.name[4:7]
        assert number in rows, f"ADR-{number} missing from index"
        assert rows[number][2] == frontmatter["design_status"], (
            f"ADR-{number} index status disagrees with frontmatter"
        )


def test_task_status_metadata_uses_allowed_values():
    draft_count = 0
    approved_count = 0
    for path in sorted((REPO / "docs" / "plans").glob("TASK-*.md")):
        frontmatter = _frontmatter(path)
        if "design_status" not in frontmatter:
            continue
        assert frontmatter["design_status"] in ALLOWED_DESIGN
        assert frontmatter["implementation_status"] in ALLOWED_IMPLEMENTATION
        assert frontmatter["verification_status"] in ALLOWED_VERIFICATION
        if frontmatter["design_status"] == "draft":
            draft_count += 1
        if frontmatter["design_status"] == "approved":
            approved_count += 1
    assert draft_count == 0
    assert approved_count == 46


def test_stage5_audit_register_records_owner_approval():
    audit = (DECISIONS / "README.md").read_text(encoding="utf-8")
    register = audit.split("## 状态审计（ADR-007 阶段 5）", 1)[1]
    for path in sorted(DECISIONS.glob("ADR-*.md")):
        frontmatter = _frontmatter(path)
        if path.name.startswith(("ADR-002", "ADR-003", "ADR-004", "ADR-005", "ADR-006", "ADR-007")):
            assert frontmatter["design_status"] == "approved"
            assert path.name[:7] in register
    assert _frontmatter(DECISIONS / "ADR-002-multi-user-multi-machine.md")[
        "implementation_status"
    ] == "implemented"
    draft_spec_headings = [
        "Multi-user and multi-machine expansion",
        "Admin session login for Dashboard",
        "Automated dsh-pi triage and human escalation",
        "Reliable execution closure: jobs, alert lifecycle, SSH pinning, watchdog",
        "Full-lifecycle operations and governance modules",
        "Realtime Dashboard stream and operational telemetry",
        "Feishu interactive approval cards",
    ]
    spec = (REPO / "SPEC.md").read_text(encoding="utf-8")
    assert spec.count("Status: draft") == 0
    for heading in draft_spec_headings:
        assert heading in spec
    for task_id in (
        "TASK-005",
        "TASK-037",
        "TASK-038",
        "TASK-042",
        "TASK-043",
        "TASK-044",
        "TASK-045",
    ):
        assert task_id in register
    assert "43 份" in register
    assert "TASK-004" in register and "TASK-046" in register
    assert "2026-12-25" in register
    assert "EPE" in register


def test_implementation_baseline_points_to_layered_paths():
    readme = (IMPLEMENTATION / "README.md").read_text(encoding="utf-8")
    for path in (
        "src/aiops/interfaces/http/api.py",
        "src/aiops/application/services/",
        "src/aiops/infrastructure/execution/action_wrapper/",
        "src/aiops/infrastructure/integrations/ai/",
        "src/aiops/infrastructure/integrations/approvals/",
        "src/aiops/infrastructure/execution/runners/",
    ):
        assert path in readme
