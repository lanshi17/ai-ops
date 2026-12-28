from __future__ import annotations

import json
from datetime import datetime, timezone

import httpx
import pytest

from aiops.infrastructure.machine_config import MachineDefinition
from aiops.infrastructure.monitoring import (
    ATTACK_LOG_SCRIPT,
    RESOURCE_SCRIPT,
    CommandResult,
    MonitoringError,
    build_ssh_command,
    collect_network_attacks,
    collect_resources,
    parse_attack_logs,
    parse_resource_output,
)
from aiops.workers import monitoring_collector


RESOURCE_OUTPUT = """===HOST===
monitor-host
===KERNEL===
Linux 6.8.0-test
===NPROC===
8
===LOAD===
1.50 0.75 0.25 1/100 12345
===UPTIME===
7200.5 14000.0
===MEM===
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          100000 kB
Cached:          2000000 kB
SwapTotal:       2097152 kB
SwapFree:        1048576 kB
===CPU1===
cpu  100 0 50 850 0 0 0 0 0 0
===CPU2===
cpu  120 0 60 920 0 0 0 0 0 0
===DISK===
/dev/sda1 107374182400 42949672960 64424509440 40% /
===NET===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 1000 10 1 0 0 0 0 0 2000 20 2 0 0 0 0 0
===GPU===
0, NVIDIA GeForce RTX 5060 Ti, 16384, 4096, 25, 42.5
"""

ATTACK_OUTPUT = """===UFW===
2026-12-28T01:00:00.000000+00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=8.8.8.8 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=22
2026-12-28T01:01:00.000000+00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=192.168.1.5 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=22
2026-12-28T01:02:00.000000+00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=443
Dec 27 00:00:10 remote kernel: [UFW BLOCK] IN=eth0 SRC=9.9.9.9 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=3389
===AUTH===
2026-12-28T02:00:00.000000+00:00 host sshd[123]: Failed password for invalid user root from 8.8.8.8 port 2222 ssh2
2026-12-28T02:01:00.000000+00:00 host sshd[123]: Failed password for root from 127.0.0.1 port 2222 ssh2
"""


def test_parse_resource_output_extracts_hardware_metrics():
    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    payload = parse_resource_output(RESOURCE_OUTPUT, collected_at=now)
    assert payload["hostname"] == "monitor-host"
    assert payload["kernel"] == "Linux 6.8.0-test"
    assert payload["cpu"]["cores"] == 8
    assert payload["cpu"]["load_1"] == 1.5
    assert payload["cpu"]["usage_percent"] == 30.0
    assert payload["memory"]["total_bytes"] == 16384000 * 1024
    assert payload["memory"]["used_bytes"] == (16384000 - 8192000) * 1024
    assert payload["memory"]["usage_percent"] == 50.0
    assert payload["memory"]["swap_usage_percent"] == 50.0
    assert payload["disk"]["total_bytes"] == 107374182400
    assert payload["disk"]["usage_percent"] == 40.0
    assert payload["network"]["rx_bytes_total"] == 1000
    assert payload["network"]["tx_bytes_total"] == 2000
    assert [item["name"] for item in payload["network"]["interfaces"]] == ["eth0"]
    assert payload["gpu"]["available"] is True
    assert payload["gpu"]["count"] == 1
    assert payload["gpu"]["devices"][0]["temperature_c"] == 42.5
    assert payload["uptime_seconds"] == 7200.5


def test_parse_attack_logs_filters_private_and_builds_daily_and_sample_events():
    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    payload = parse_attack_logs(
        ATTACK_OUTPUT,
        now=now,
        window_days=7,
        machine_id="host-a",
    )
    assert payload["schema_version"] == 1
    assert payload["window_days"] == 7
    assert len(payload["daily"]) == 7
    today = payload["daily"][-1]
    assert today["day"] == "2026-12-28"
    assert today["attempts"] == 3
    assert today["blocked"] == 3
    assert today["unique_sources"] == 2
    assert today["source_ips"] == ["8.8.8.8", "1.1.1.1"]
    assert today["by_type"] == {"ssh_auth_failure": 1, "ufw_block": 2}
    assert today["by_sensor"] == {"sshd": 1, "ufw": 2}
    assert payload["events"]
    assert all("192.168." not in json.dumps(item) for item in payload["events"])
    assert all("127.0.0.1" not in json.dumps(item) for item in payload["events"])
    assert payload["events"][0]["action"] == "blocked"
    assert any(item["external_id"].startswith("collector:host-a:2026-12-28:") for item in payload["events"])


def test_collect_functions_use_fixed_scripts_and_runner_injection():
    machine = MachineDefinition(
        machine_id="host-a",
        name="host-a",
        address="host-a.example.invalid",
        transport="ssh",
    )
    calls = []

    def runner(machine_definition, script, timeout, environ):
        calls.append((machine_definition.machine_id, script, timeout))
        if script == RESOURCE_SCRIPT:
            return CommandResult(0, RESOURCE_OUTPUT, "")
        if script == ATTACK_LOG_SCRIPT:
            return CommandResult(0, ATTACK_OUTPUT, "")
        return CommandResult(1, "", "unexpected script")

    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    resources = collect_resources(machine, runner=runner, now=now)
    attacks = collect_network_attacks(machine, runner=runner, now=now)
    assert resources["hostname"] == "monitor-host"
    assert attacks["daily"][-1]["attempts"] == 3
    assert calls[0][0] == "host-a"
    assert calls[0][1] == RESOURCE_SCRIPT
    assert calls[1][1] == ATTACK_LOG_SCRIPT
    assert "curl" not in RESOURCE_SCRIPT
    assert "nvidia-smi" in RESOURCE_SCRIPT
    assert "UFW" in ATTACK_LOG_SCRIPT

    def bad_runner(_machine, _script, _timeout, _environ):
        return CommandResult(255, "", "Permission denied")

    with pytest.raises(MonitoringError, match="monitoring command failed"):
        collect_resources(machine, runner=bad_runner)


def test_ssh_command_strict_host_keys_and_key_env(monkeypatch):
    machine = MachineDefinition(
        machine_id="remote",
        name="remote",
        address="remote.example.invalid",
        transport="ssh",
        ssh_user="ops",
        ssh_port=2222,
        ssh_key_env="AIOPS_TEST_KEY",
    )
    env = {
        "AIOPS_TEST_KEY": "/tmp/test-key",
        "AIOPS_SSH_KNOWN_HOSTS": "/tmp/known_hosts",
        "PATH": "/usr/bin",
    }
    argv, process_env = build_ssh_command(machine, RESOURCE_SCRIPT, environ=env)
    assert argv[0] == "ssh"
    assert "BatchMode=yes" in argv
    assert "StrictHostKeyChecking=yes" in argv
    assert "UserKnownHostsFile=/tmp/known_hosts" in argv
    assert "ops@remote.example.invalid" in argv
    assert argv[-1] == "sh -s"
    assert process_env["PATH"] == "/usr/bin"
    with pytest.raises(MonitoringError, match="AIOPS_TEST_KEY"):
        build_ssh_command(machine, RESOURCE_SCRIPT, environ={"PATH": "/usr/bin"})


def test_monitoring_collector_once_uploads_and_does_not_leak_token(
    tmp_path, monkeypatch, capsys
):
    registry = tmp_path / "machines.yaml"
    registry.write_text(
        "schema_version: 1\n"
        "machines:\n"
        "  - machine_id: host-a\n"
        "    name: host-a\n"
        "    address: 127.0.0.1\n"
        "    transport: local\n"
        "    environment: test\n"
        "    enabled: true\n",
        encoding="utf-8",
    )
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/resources"):
            return httpx.Response(
                201,
                json={
                    "snapshot_id": 1,
                    "idempotent": False,
                    "gpu": {"avg_utilization_percent": 25.0},
                },
            )
        if request.url.path.endswith("/network-attacks"):
            return httpx.Response(
                201,
                json={
                    "daily_created": 7,
                    "daily_updated": 0,
                    "events_created": 2,
                    "events_updated": 0,
                },
            )
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    expected = httpx.MockTransport(handler)
    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)

    def runner(_machine, script, _timeout, _environ):
        if script == RESOURCE_SCRIPT:
            return CommandResult(0, RESOURCE_OUTPUT, "")
        return CommandResult(0, ATTACK_OUTPUT, "")

    def fixed_transport():
        return expected

    monkeypatch.setattr(
        monitoring_collector,
        "utcnow",
        lambda: now,
    )
    env = {
        "AIOPS_API_TOKEN": "super-secret-monitor-token",
        "PATH": "/usr/bin",
    }
    code = monitoring_collector.main(
        [
            "--once",
            "--machine-registry",
            str(registry),
            "--api-url",
            "https://api.example.invalid",
        ],
        runner=runner,
        transport=expected,
        environ=env,
    )
    assert code == 0
    assert len(requests) == 2
    assert requests[0].url.path == "/api/v1/machines/host-a/resources"
    assert requests[1].url.path == "/api/v1/machines/host-a/network-attacks"
    assert requests[0].headers["authorization"] == "Bearer super-secret-monitor-token"
    assert "super-secret-monitor-token" not in capsys.readouterr().out


def test_monitoring_collector_usage_errors_and_select_machine(tmp_path):
    code = monitoring_collector.main(["--once"], environ={"PATH": "/usr/bin"})
    assert code == 2
    registry = tmp_path / "machines.yaml"
    registry.write_text(
        "schema_version: 1\n"
        "machines:\n"
        "  - machine_id: host-a\n"
        "    name: host-a\n"
        "    address: 127.0.0.1\n"
        "    transport: local\n"
        "    enabled: true\n",
        encoding="utf-8",
    )
    selected = monitoring_collector.select_machines(str(registry), ["host-a"])
    assert [item.machine_id for item in selected] == ["host-a"]
    with pytest.raises(monitoring_collector.MonitorConfigError):
        monitoring_collector.select_machines(str(registry), ["missing"])
