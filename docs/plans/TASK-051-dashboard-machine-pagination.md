# TASK-051 机器中心分区拆分与全查询分页

Protocol: v2
Tooling: repo-native (client=dsh-pi, date=2026-12-26)
Type: feature
Tier: T2
Design: draft
Implementation: implemented
Verification: passed (local pytest; browser E2E skipped without Chromium)
Evidence: unknown

[平台规格](../../SPEC.md) MOD-DASHBOARD。机器详情按集合拆分为子路由，机器中心及 Dashboard 列表查询统一使用 `limit`/`offset` 分页。

## Acceptance conditions

- AC-1: `/dashboard/machines/{machine_id}` 仅加载概览；`/scripts`、`/runtime`、`/secrets`、`/notes`、`/history`、`/actions` 分别加载对应集合，未知分区返回 404。
- AC-2: `GET /api/v1/machines`、`/machines/{id}/scripts`（支持 `include_details=false`）、`/actions`、`/inventory/history` 及 `/inventory/{runtime-findings,secret-findings,secret-unreadable,unreadable,duplicate-groups}` 均返回 `total`/`limit`/`offset` 且按分页切片；machine scope 在分页前生效。
- AC-3: 机器列表、脚本/Action/历史/Runtime/凭据/不可读/重复组，以及用户、平台审计和审计事件页面均发送 `limit`/`offset` 并渲染分页控件。
- AC-4: 新增 API 分页与子路由测试，现有 API/静态/浏览器流程测试更新保持通过（无 Chromium 时按既有约定跳过浏览器用例）。

## Verification

| Check | Command | Result |
| --- | --- | --- |
| Full pytest | `.venv/bin/python -m pytest -q --disable-warnings` (2026-12-26T12:58:29Z–12:59:05Z) | passed (exit 0) |
| Dashboard & pagination focused | `.venv/bin/python -m pytest -q -o addopts='' tests/test_pack_and_dashboard.py tests/test_machine_pagination.py tests/test_dashboard_browser.py --disable-warnings` | passed (exit 0; 11 passed, 2 skipped: Chromium unavailable) |
| JS syntax | `node --check dashboard/app.js` | passed (exit 0) |
| Docs links | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py README.md docs/operations.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/04-components/dashboard.md` | passed (exit 0) |
