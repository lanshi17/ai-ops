"""Read-only local/SSH hardware resource and attack log collection.

Every remote command is a fixed, reviewed shell script. Machine addresses and
SSH usernames come from the trusted machine registry; no command text is built
from user input. Logs and command output are parsed into the bounded API
payload schemas and never logged with credentials.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping

from aiops.infrastructure.machine_config import MachineConfigError, MachineDefinition, MachineRegistry, load_machine_registry
from aiops.infrastructure.security import isoformat_z, utcnow

RESOURCE_SCRIPT = r"""
printf '===HOST===\n'
hostname 2>/dev/null || true
printf '===KERNEL===\n'
uname -sr 2>/dev/null || true
printf '===NPROC===\n'
nproc 2>/dev/null || true
printf '===LOAD===\n'
cat /proc/loadavg 2>/dev/null || true
printf '===UPTIME===\n'
cat /proc/uptime 2>/dev/null || true
printf '===MEM===\n'
cat /proc/meminfo 2>/dev/null || true
printf '===CPU1===\n'
cat /proc/stat 2>/dev/null || true
sleep 0.2 2>/dev/null || true
printf '===CPU2===\n'
cat /proc/stat 2>/dev/null || true
printf '===DISK===\n'
df -B1 / 2>/dev/null | tail -n 1 || true
printf '===NET===\n'
cat /proc/net/dev 2>/dev/null || true
printf '===GPU===\n'
nvidia-smi --query-gpu=index,name,memory.total,memory.used,utilization.gpu,temperature.gpu --format=csv,noheader,nounits 2>/dev/null || true
"""

ATTACK_LOG_SCRIPT = r"""
printf '===UFW===\n'
if [ -r /var/log/ufw.log ]; then
    tail -n 30000 /var/log/ufw.log 2>/dev/null || true
else
    sudo -n tail -n 30000 /var/log/ufw.log 2>/dev/null || true
fi
printf '===AUTH===\n'
if [ -r /var/log/auth.log ]; then
    tail -n 20000 /var/log/auth.log 2>/dev/null || true
else
    sudo -n tail -n 20000 /var/log/auth.log 2>/dev/null || true
fi
"""


class MonitoringError(RuntimeError):
    """Raised when a collection command or payload cannot be processed."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


ScriptRunner = Callable[[MachineDefinition, str, float, Mapping[str, str] | None], CommandResult]


def _env(environ: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if environ is None else environ


def _run_local(script: str, timeout: float, environ: Mapping[str, str] | None) -> CommandResult:
    try:
        completed = subprocess.run(
            ["sh", "-s"],
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=dict(_env(environ)),
        )
    except subprocess.TimeoutExpired as exc:
        raise MonitoringError("local monitoring command timed out") from exc
    except OSError as exc:
        raise MonitoringError("local monitoring command could not start") from exc
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)


def build_ssh_command(
    machine: MachineDefinition,
    script: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    env = _env(environ)
    remote = f"{machine.ssh_user}@{machine.address}" if machine.ssh_user else machine.address
    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=8",
        "-p",
        str(machine.ssh_port or 22),
    ]
    known_hosts = (
        env.get("AIOPS_MONITOR_KNOWN_HOSTS")
        or env.get("AIOPS_SSH_KNOWN_HOSTS")
        or env.get("AIOPS_SSH_KNOWN_HOSTS_PATH")
    )
    if known_hosts:
        argv.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    key_path: str | None = None
    if machine.ssh_key_env:
        key_path = env.get(machine.ssh_key_env)
        if not key_path:
            raise MonitoringError(
                f"SSH key environment variable is not set: {machine.ssh_key_env}"
            )
    else:
        key_path = env.get("AIOPS_SSH_KEY_PATH")
    if key_path:
        argv.extend(["-i", key_path])
    argv.append(remote)
    argv.append("sh -s")
    process_env = {
        key: env[key]
        for key in ("HOME", "PATH", "SSH_AUTH_SOCK", "USER", "LOGNAME")
        if key in env
    }
    return argv, process_env


def _run_ssh(
    machine: MachineDefinition,
    script: str,
    timeout: float,
    environ: Mapping[str, str] | None,
) -> CommandResult:
    argv, process_env = build_ssh_command(machine, script, environ=environ)
    try:
        completed = subprocess.run(
            argv,
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=process_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise MonitoringError("SSH monitoring command timed out") from exc
    except OSError as exc:
        raise MonitoringError("SSH client could not be started") from exc
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)


def run_monitor_script(
    machine: MachineDefinition,
    script: str,
    *,
    timeout: float = 15.0,
    environ: Mapping[str, str] | None = None,
    runner: ScriptRunner | None = None,
) -> CommandResult:
    if timeout <= 0:
        raise MonitoringError("monitoring timeout must be positive")
    if runner is not None:
        result = runner(machine, script, timeout, environ)
    elif machine.transport == "local":
        result = _run_local(script, timeout, environ)
    else:
        result = _run_ssh(machine, script, timeout, environ)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        reason = detail[-1][:200] if detail else "command failed"
        raise MonitoringError(f"monitoring command failed ({result.returncode}): {reason}")
    return result


def split_sections(raw: str, names: Iterable[str]) -> dict[str, list[str]]:
    wanted = set(names)
    sections: dict[str, list[str]] = {name: [] for name in names}
    current: str | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("===") and stripped.endswith("==="):
            marker = stripped[3:-3].strip().upper()
            current = marker if marker in wanted else None
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _float(text: str | None) -> float | None:
    if text is None:
        return None
    cleaned = text.strip()
    if not cleaned or cleaned.upper() in {"[N/A]", "N/A", "NA", "NONE", "-"}:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _cpu_usage(previous_line: str, current_line: str) -> float | None:
    def fields(line: str) -> list[int] | None:
        parts = line.split()
        if not parts or parts[0] != "cpu":
            return None
        try:
            return [int(value) for value in parts[1:9]]
        except ValueError:
            return None

    before = fields(previous_line)
    after = fields(current_line)
    if before is None or after is None:
        return None
    delta = [max(0, right - left) for left, right in zip(before, after)]
    total = sum(delta)
    if total <= 0:
        return None
    idle = delta[3] + (delta[4] if len(delta) > 4 else 0)
    usage = max(0.0, min(100.0, (total - idle) / total * 100.0))
    return round(usage, 2)


def _memory_metrics(lines: list[str]) -> dict[str, Any]:
    values: dict[str, int] = {}
    for line in lines:
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        parts = rest.split()
        if not parts:
            continue
        try:
            value = int(parts[0])
        except ValueError:
            continue
        values[key.strip()] = value * 1024 if key.strip() != "MemAvailable" else value * 1024
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable")
    if available is None:
        available = values.get("MemFree", 0) + values.get("Buffers", 0) + values.get("Cached", 0)
    used = max(0, total - available)
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    return {
        "total_bytes": total,
        "used_bytes": used,
        "available_bytes": available,
        "usage_percent": round(used / total * 100.0, 2) if total else None,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": swap_used,
        "swap_usage_percent": round(swap_used / swap_total * 100.0, 2) if swap_total else None,
    }


def _disk_metrics(lines: list[str]) -> dict[str, Any]:
    for line in reversed(lines):
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            total = int(parts[1])
            used = int(parts[2])
            available = int(parts[3])
        except ValueError:
            continue
        percent = None
        if parts[4].endswith("%"):
            percent = _float(parts[4].rstrip("%"))
        if percent is None and total:
            percent = round(used / total * 100.0, 2)
        return {
            "mount_point": parts[5] if len(parts) > 5 else "/",
            "total_bytes": total,
            "used_bytes": used,
            "available_bytes": available,
            "usage_percent": percent,
        }
    return {"mount_point": "/", "total_bytes": 0, "used_bytes": 0, "usage_percent": None}


def _network_metrics(lines: list[str]) -> dict[str, Any]:
    interfaces: list[dict[str, Any]] = []
    total_rx = 0
    total_tx = 0
    for line in lines:
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        name = name.strip()
        if not name or name == "lo":
            continue
        parts = rest.split()
        if len(parts) < 12:
            continue
        try:
            rx_bytes = int(parts[0])
            rx_packets = int(parts[1])
            rx_errors = int(parts[2])
            tx_bytes = int(parts[8])
            tx_packets = int(parts[9])
            tx_errors = int(parts[10])
        except ValueError:
            continue
        total_rx += rx_bytes
        total_tx += tx_bytes
        interfaces.append(
            {
                "name": name,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "rx_packets": rx_packets,
                "tx_packets": tx_packets,
                "rx_errors": rx_errors,
                "tx_errors": tx_errors,
            }
        )
    return {
        "interfaces": interfaces,
        "rx_bytes_total": total_rx,
        "tx_bytes_total": total_tx,
    }


def _gpu_metrics(lines: list[str]) -> dict[str, Any]:
    devices: list[dict[str, Any]] = []
    for line in lines:
        if not line.strip():
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2:
            continue
        try:
            index = int(parts[0])
        except ValueError:
            continue
        name = parts[1][:128]
        if not name:
            continue
        devices.append(
            {
                "index": index,
                "name": name,
                "memory_total_mb": _float(parts[2] if len(parts) > 2 else None),
                "memory_used_mb": _float(parts[3] if len(parts) > 3 else None),
                "utilization_percent": _float(parts[4] if len(parts) > 4 else None),
                "temperature_c": _float(parts[5] if len(parts) > 5 else None),
            }
        )
    return {
        "available": bool(devices),
        "count": len(devices),
        "devices": devices,
    }


def parse_resource_output(
    raw: str,
    *,
    collected_at: datetime,
    source: str = "ssh",
) -> dict[str, Any]:
    sections = split_sections(
        raw, ("HOST", "KERNEL", "NPROC", "LOAD", "UPTIME", "MEM", "CPU1", "CPU2", "DISK", "NET", "GPU")
    )

    def first(lines: list[str]) -> str:
        return lines[0].strip() if lines else ""

    hostname = first(sections["HOST"])[:256] or None
    kernel = first(sections["KERNEL"])[:256] or None
    try:
        cores = int(first(sections["NPROC"])) if first(sections["NPROC"]) else None
    except ValueError:
        cores = None
    if cores is not None and not 1 <= cores <= 4096:
        cores = None
    load_parts = first(sections["LOAD"]).split()
    load_values = [_float(part) for part in load_parts[:3]]
    load_1 = load_values[0] if load_values else None
    load_5 = load_values[1] if len(load_values) > 1 else None
    load_15 = load_values[2] if len(load_values) > 2 else None
    uptime_parts = first(sections["UPTIME"]).split()
    uptime = _float(uptime_parts[0]) if uptime_parts else None
    cpu_lines = [line for line in sections.get("CPU1", []) if line.startswith("cpu ")]
    cpu2_lines = [line for line in sections.get("CPU2", []) if line.startswith("cpu ")]
    usage = _cpu_usage(cpu_lines[0], cpu2_lines[0]) if cpu_lines and cpu2_lines else None
    memory = _memory_metrics(sections["MEM"])
    disk = _disk_metrics(sections["DISK"])
    network = _network_metrics(sections["NET"])
    gpu = _gpu_metrics(sections["GPU"])
    return {
        "schema_version": 1,
        "collected_at": isoformat_z(collected_at),
        "source": source,
        "hostname": hostname,
        "os": None,
        "kernel": kernel,
        "cpu": {
            "usage_percent": usage,
            "load_1": load_1,
            "load_5": load_5,
            "load_15": load_15,
            "cores": cores,
        },
        "memory": memory,
        "disk": disk,
        "gpu": gpu,
        "network": network,
        "uptime_seconds": uptime,
    }


SYSLOG_TS_RE = re.compile(r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")
ISO_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)")
UFW_RE = re.compile(r"\[UFW (?P<action>BLOCK|DROP|REJECT|ALLOW)\]")
UFW_FIELD_RE = {
    "src": re.compile(r"(?:^|\s)SRC=(\S+)"),
    "dst": re.compile(r"(?:^|\s)DST=(\S+)"),
    "proto": re.compile(r"(?:^|\s)PROTO=(\S+)"),
    "dport": re.compile(r"(?:^|\s)DPT=(\S+)"),
}
SSH_RE = re.compile(
    r"sshd(?:-session)?(?:\[\d+\])?:\s*("
    r"Failed password|Invalid user|Connection closed by invalid user|"
    r"not allowed because|Connection reset by authenticating user|"
    r"Connection closed by authenticating user|Did not receive identification string"
    r")",
    re.I,
)


def parse_log_timestamp(line: str, now: datetime) -> datetime | None:
    iso_match = ISO_TS_RE.match(line)
    if iso_match:
        text = iso_match.group("ts")
        try:
            if text.endswith("Z"):
                parsed = datetime.fromisoformat(text[:-1] + "+00:00")
            else:
                parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return None
    syslog_match = SYSLOG_TS_RE.match(line)
    if syslog_match:
        try:
            parsed_naive = datetime.strptime(
                f"{now.year} {syslog_match.group('month')} {syslog_match.group('day')} {syslog_match.group('time')}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            return None
        parsed = parsed_naive.replace(tzinfo=timezone.utc)
        if parsed > now + timedelta(days=1):
            try:
                parsed = parsed.replace(year=now.year - 1)
            except ValueError:
                return None
        return parsed
    return None


def _is_public_source(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _parse_attack_lines(
    lines: list[str],
    *,
    now: datetime,
    start_day: date,
    sensor: str,
    counter: dict[date, dict[str, Any]],
) -> bool:
    sensor_seen = False
    for line in lines:
        if not line.strip():
            continue
        sensor_seen = True
        timestamp = parse_log_timestamp(line, now)
        if timestamp is None:
            continue
        day = timestamp.date()
        if day < start_day or day > now.date():
            continue
        bucket = counter.setdefault(
            day,
            {
                "attempts": 0,
                "blocked": 0,
                "sources": Counter(),
                "by_type": Counter(),
                "by_sensor": Counter(),
                "by_action": Counter(),
                "ports": Counter(),
                "first_seen": timestamp,
                "last_seen": timestamp,
                "source_details": defaultdict(Counter),
            },
        )
        if sensor == "ufw":
            action_match = UFW_RE.search(line)
            if not action_match:
                continue
            action = action_match.group("action")
            if action not in {"BLOCK", "DROP", "REJECT"}:
                continue
            fields = {
                key: (pattern.search(line).group(1) if pattern.search(line) else None)
                for key, pattern in UFW_FIELD_RE.items()
            }
            src = fields["src"]
            if not src or not _is_public_source(src):
                continue
            bucket["attempts"] += 1
            bucket["blocked"] += 1
            bucket["sources"][src] += 1
            bucket["by_type"]["ufw_block"] += 1
            bucket["by_sensor"]["ufw"] += 1
            bucket["by_action"][action.lower()] += 1
            if fields["dport"]:
                bucket["ports"][fields["dport"]] += 1
            bucket["source_details"][src]["ufw_block"] += 1
            bucket["first_seen"] = min(bucket["first_seen"], timestamp)
            bucket["last_seen"] = max(bucket["last_seen"], timestamp)
        elif sensor == "sshd":
            if "sshd" not in line:
                continue
            message = SSH_RE.search(line)
            if not message:
                continue
            src_match = re.search(r"from\s+([0-9a-fA-F:.]+)", line)
            src = src_match.group(1) if src_match else ""
            if not src or not _is_public_source(src):
                continue
            bucket["attempts"] += 1
            bucket["blocked"] += 1
            bucket["sources"][src] += 1
            bucket["by_type"]["ssh_auth_failure"] += 1
            bucket["by_sensor"]["sshd"] += 1
            bucket["by_action"]["rejected"] += 1
            bucket["source_details"][src]["ssh_auth_failure"] += 1
            bucket["first_seen"] = min(bucket["first_seen"], timestamp)
            bucket["last_seen"] = max(bucket["last_seen"], timestamp)
    return sensor_seen


def parse_attack_logs(
    raw: str,
    *,
    now: datetime,
    window_days: int = 7,
    machine_id: str | None = None,
    source: str = "ssh",
    max_events: int = 100,
) -> dict[str, Any]:
    window_days = max(1, min(int(window_days), 14))
    today = now.astimezone(timezone.utc).date()
    start_day = today - timedelta(days=window_days - 1)
    sections = split_sections(raw, ("UFW", "AUTH"))
    counter: dict[date, dict[str, Any]] = {}
    ufw_seen = _parse_attack_lines(
        sections["UFW"], now=now, start_day=start_day, sensor="ufw", counter=counter
    )
    auth_seen = _parse_attack_lines(
        sections["AUTH"], now=now, start_day=start_day, sensor="sshd", counter=counter
    )
    daily: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    for offset in range(window_days):
        day = start_day + timedelta(days=offset)
        bucket = counter.get(day)
        if bucket is None:
            daily.append(
                {
                    "day": day.isoformat(),
                    "attempts": 0,
                    "blocked": 0,
                    "unique_sources": 0,
                    "unique_blocked_sources": 0,
                    "top_sources": [],
                    "source_ips": [],
                    "by_type": {},
                    "by_sensor": {},
                    "by_action": {},
                }
            )
            continue
        sources: Counter[str] = bucket["sources"]
        top_sources = [
            {"ip": ip, "count": count}
            for ip, count in sources.most_common(10)
        ]
        daily.append(
            {
                "day": day.isoformat(),
                "attempts": int(bucket["attempts"]),
                "blocked": int(bucket["blocked"]),
                "unique_sources": len(sources),
                "unique_blocked_sources": len(sources),
                "top_sources": top_sources,
                "source_ips": [ip for ip, _ in sources.most_common(500)],
                "by_type": dict(sorted(bucket["by_type"].items())),
                "by_sensor": dict(sorted(bucket["by_sensor"].items())),
                "by_action": dict(sorted(bucket["by_action"].items())),
                "first_seen_at": isoformat_z(bucket["first_seen"]),
                "last_seen_at": isoformat_z(bucket["last_seen"]),
            }
        )
        if machine_id and len(events) < max_events:
            occurred = datetime(day.year, day.month, day.day, 12, tzinfo=timezone.utc)
            by_sensor_sources: dict[str, Counter[str]] = defaultdict(Counter)
            for ip, type_counts in bucket["source_details"].items():
                for event_type, count in type_counts.items():
                    by_sensor_sources[event_type][ip] += count
            for event_type, source_counts in sorted(by_sensor_sources.items()):
                if len(events) >= max_events:
                    break
                top_ip, top_count = source_counts.most_common(1)[0]
                sensor_name = "ufw" if event_type == "ufw_block" else "sshd"
                severity = "medium" if event_type == "ssh_auth_failure" else "high"
                events.append(
                    {
                        "external_id": f"collector:{machine_id}:{day.isoformat()}:{sensor_name}:{top_ip}"[:128],
                        "sensor": sensor_name,
                        "event_type": event_type,
                        "severity": severity,
                        "action": "blocked",
                        "src_ip": top_ip,
                        "occurred_at": isoformat_z(occurred),
                        "occurrences": int(top_count),
                        "details": {
                            "day": day.isoformat(),
                            "aggregated": True,
                            "source_count": len(source_counts),
                            "day_attempts": int(bucket["attempts"]),
                            "day_blocked": int(bucket["blocked"]),
                            "sensor_seen": {
                                "ufw": ufw_seen,
                                "sshd": auth_seen,
                            },
                        },
                    }
                )
    return {
        "schema_version": 1,
        "collected_at": isoformat_z(now),
        "source": source,
        "window_days": window_days,
        "daily": daily,
        "events": events[:max_events],
    }


def collect_resources(
    machine: MachineDefinition,
    *,
    timeout: float = 15.0,
    environ: Mapping[str, str] | None = None,
    runner: ScriptRunner | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    result = run_monitor_script(
        machine,
        RESOURCE_SCRIPT,
        timeout=timeout,
        environ=environ,
        runner=runner,
    )
    return parse_resource_output(
        result.stdout,
        collected_at=now or utcnow(),
        source=machine.transport,
    )


def collect_network_attacks(
    machine: MachineDefinition,
    *,
    timeout: float = 20.0,
    window_days: int = 7,
    environ: Mapping[str, str] | None = None,
    runner: ScriptRunner | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utcnow()
    result = run_monitor_script(
        machine,
        ATTACK_LOG_SCRIPT,
        timeout=timeout,
        environ=environ,
        runner=runner,
    )
    return parse_attack_logs(
        result.stdout,
        now=current,
        window_days=window_days,
        machine_id=machine.machine_id,
        source=machine.transport,
    )
