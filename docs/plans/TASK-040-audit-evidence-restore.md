---
schema_version: 1
id: TASK-040
type: feature
name: "Restore missing historical evidence bundles referenced by audit log"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-040 — 恢复历史审计事件引用的缺失 evidence 运行记录

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-24)
Risk: low
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (hash-matched restoration, audit verify, EPE checks, pytest)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-041.yaml`
Supersedes: none
Superseded by: none

## Objective

恢复 `engineering/audit/events.jsonl` 中 `evidence_committed` 事件引用但
目录已被清理的历史 RUN evidence bundle（共 6 个 RUN，其中
`RUN-43d18cbe7466424f9656c6599cbf87b8` 先行恢复，随后发现另外 5 个），
使 `evidence.json` / `output.log` 字节级哈希与审计事件和记录内 artifacts
完全一致，消除全量 `epe check` 的 `EPE-EVIDENCE-AUDIT` 阻塞。

## Acceptance conditions

- AC-1: 从保存的 EPE 输出与既有同哈希产物恢复全部缺失 RUN 的
  `evidence.json` 与 `output.log`；每个 `evidence.json` 的 sha256 与对应审计
  事件 `record_sha256` 完全一致，`output.log` 的 sha256 与记录内 artifacts
  完全一致。
- AC-2: `epe audit verify` 通过；全量 `epe check`（不带 `--task`）不再出现
  `EPE-EVIDENCE-AUDIT`；`epe check --task TASK-026` 不再出现该证据审计错误。
- AC-3: `epe verify TASK-040` 通过；`epe check --task TASK-040` 通过；全量
  pytest 与文档链接检查通过。
- AC-4: 记录重建来源、hash 校验与脱敏证据并提交；不改写历史审计事件、
  不修改运行时代码与主机配置。

## Scope

- Target entities: `MOD-CORE`, `TASK-026`, `TASK-040`
- ChangeSet: `CHANGE-040`
- Write scope: `engineering/evidence/RUN-43d18cbe7466424f9656c6599cbf87b8/**`,
  `engineering/evidence/RUN-*/**`,
  `docs/plans/TASK-040-audit-evidence-restore.md`,
  `engineering/tasks/TASK-040.*`, `engineering/changesets/CHANGE-040.*`,
  `engineering/evidence/EVIDENCE-041.yaml`, `engineering/audit/events.jsonl`,
  `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`,
  `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`,
  `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`,
  `data/railway-owner.env`, `data/aiops-agent-worker.env`,
  `data/railway-notification-hub-vars.json`, `data/agent.env`,
  `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline,
  `AGENTS.md` current, `docs/plans/task-record.md` v2,
  `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 缺失记录不是重新生成/伪造新证据，而是从先前保存的 EPE 检查输出
  （`data/epe-check-task026.txt`、`data/epe-check-task027.txt`、
  `data/epe-check-task029.txt`、`data/epe-check-task031.txt`）中提取原始
  evidence 记录对象，恢复其创建时的 `validity: valid`，用
  `json.dumps(..., ensure_ascii=False, sort_keys=True, indent=2) + "\n"`
  重新序列化；每个文件的 SHA-256 均与审计事件 payload 的
  `record_sha256` 精确匹配，证明字节级还原。
- `output.log` 的 artifacts sha256 均为
  `21aae75591abea7b85c2465d008a9bb3954b7afa8b721c35a9486e96e6fd515c`，
  与仓库中多个既有 RUN 的 `output.log` 完全一致；复制同哈希文件恢复，
  不修改内容。
- 恢复的 RUN 对应 `TASK-026`（43d18cbe、ccddd199、cfe055f1）、
  `TASK-027`（95bca1aa）、`TASK-029`（69a544e1）、`TASK-031`（e1e0732f）。
  不修改 `engineering/audit/events.jsonl` 的任何历史事件，不修改运行时代码
  与主机配置。
- 全量 `epe check` 不带 `--task` 时仍会因 CLI 无任务上下文产生
  `EPE-CHANGESET-MISSING` / `EPE-GATE-SCOPE` / `EPE-GATE-EVIDENCE`，但
  `EPE-EVIDENCE-AUDIT` 及缺失文件阻塞已消除。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `TASK-026` / evidence bundles | `engineering/evidence/RUN-43d18cbe7466424f9656c6599cbf87b8`, `engineering/evidence/RUN-ccddd199561544dc8d3fe7a5868adcf6`, `engineering/evidence/RUN-cfe055f1977047e2996b3dc6c363a82c` | hash audit + `epe check --task TASK-026` |
| `TASK-027` / evidence bundle | `engineering/evidence/RUN-95bca1aa43dc4f2a96be7eaa474c17cf` | hash audit + audit verify |
| `TASK-029` / evidence bundle | `engineering/evidence/RUN-69a544e14e0444a0a091ae05299ca12f` | hash audit + audit verify |
| `TASK-031` / evidence bundle | `engineering/evidence/RUN-e1e0732f34324f4f9fdb918285433b7a` | hash audit + audit verify |
| `TASK-040` / governance record | `engineering/evidence/EVIDENCE-041.yaml`, this record | EPE verify/check + docs check |

## Baseline / reproduction

Feature baseline at 2026-12-24T05:20:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `d7c93d2` (clean worktree).
`epe check` failed with `EPE-EVIDENCE-AUDIT` because 6 historical RUN
directories referenced by `evidence_committed` events were absent. Saved check
outputs and same-hash existing artifacts were used to restore byte-identical
records; audit events were not rewritten; no secret contents were read or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Evidence restoration hashes | restore from saved check outputs / same-hash artifacts; compare SHA-256 to audit `record_sha256` and artifact hashes | passed (6 restored bundles; `all_evidence_hashes_match=true`, `all_artifacts_match=true`) | `data/audit-evidence-restore-task040.json` |
| Audit chain verify | `/home/lanshi/.local/bin/epe --root . audit verify` | passed (exit 0; 248 events, valid true) | `data/epe-audit-verify-task040.txt` |
| Full epe check (no --task) | `/home/lanshi/.local/bin/epe --root . check` | blocked (exit 1; `EPE-EVIDENCE-AUDIT` absent; only task-context diagnostics `EPE-CHANGESET-MISSING` / `EPE-GATE-SCOPE` / `EPE-GATE-EVIDENCE`; `architecture_ok=true`) | `data/epe-check-all-20261224-after-evidence-fix.txt` |
| TASK-026 epe check | `/home/lanshi/.local/bin/epe --root . check --task TASK-026` | blocked (exit 1; `EPE-EVIDENCE-AUDIT` absent; remaining pre-existing approval/scope/design gates) | `data/epe-check-task026-after-evidence-fix.txt` |
| TASK-040 EPE verify | `/home/lanshi/.local/bin/epe --root . verify TASK-040` | passed (exit 0; fresh valid RUN evidence) | `data/epe-verify-task040.txt` |
| TASK-040 EPE check | `/home/lanshi/.local/bin/epe --root . check --task TASK-040` | passed (`architecture_ok=true`; no evidence-audit error) | `data/epe-check-task040.txt`, `data/epe-graph-task040.log` |
| Full pytest | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-24T05:22Z) | passed (exit 0; 174 passed, 3 skipped, 1 warning in 8.11s) | `data/full-pytest-task040.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/*.md` | passed after final edit (exit 0; see log) | `data/docs-check-task040.log` |

## Risks / open questions

- `epe check` 不带 `--task` 的剩余诊断（ChangeSet/evidence 门禁）来自 CLI
  未提供任务上下文，无法通过仓库内容修复；带任务检查继续按任务范围执行。
- 恢复依赖 `data/` 中保存的历史 EPE 输出与同哈希既有 artifacts；这些
  恢复文件已按原始字节和 SHA-256 校验，未来不应再清理 `engineering/evidence/RUN-*`
  中被审计事件引用的目录。
- 未改写历史审计事件，未修改运行时代码或主机配置。
