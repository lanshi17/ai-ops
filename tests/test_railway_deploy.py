from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import yaml

from aiops.config import (
    Settings,
    normalize_database_url,
    resolve_bind_host,
    resolve_bind_port,
)
from aiops.machine_config import load_machine_registry

REPO = Path(__file__).resolve().parents[1]


def test_railway_manifest_dockerfile_entrypoint_and_machine_examples():
    config = json.loads((REPO / "railway.json").read_text(encoding="utf-8"))
    assert config["build"]["builder"] == "DOCKERFILE"
    assert config["build"]["dockerfilePath"] == "deploy/Dockerfile"
    assert config["deploy"]["healthcheckPath"] == "/health"
    assert config["deploy"]["restartPolicyType"] == "ON_FAILURE"

    dockerfile = (REPO / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY deploy/entrypoint.sh /app/deploy/entrypoint.sh" in dockerfile
    assert "chmod +x /app/deploy/entrypoint.sh" in dockerfile
    assert 'CMD ["/app/deploy/entrypoint.sh"]' in dockerfile
    assert "os.environ.get('PORT','8080')" in dockerfile
    assert "USER aiops" in dockerfile
    entrypoint = REPO / "deploy" / "entrypoint.sh"
    assert os.access(entrypoint, os.X_OK)
    syntax = subprocess.run(
        ["sh", "-n", str(entrypoint)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert syntax.returncode == 0, syntax.stderr
    dockerignore = (REPO / ".dockerignore").read_text(encoding="utf-8")
    for forbidden in (
        ".env",
        "*.env",
        "linxi-chat-secrets.env",
        "notification-callback-secret.txt",
        ".agent",
        "java/target",
        "engineering",
    ):
        assert forbidden in dockerignore.splitlines()

    registry = load_machine_registry(REPO / "deploy" / "machines.example.yaml")
    home = registry.get("home")
    assert home is not None
    assert home.transport == "local"
    assert home.address == "localhost"
    assert "lanshi-ms-7d99" in home.aliases
    assert registry.resolve("local") == home
    assert registry.get("lanshi-dev") is not None
    lanshi_dev = registry.get("lanshi-dev")
    assert lanshi_dev.transport == "ssh"
    assert lanshi_dev.address == "lanshi-dev.example.invalid"
    assert lanshi_dev.ssh_user == "ops"
    assert lanshi_dev.ssh_port == 22
    assert lanshi_dev.ssh_key_env == "AIOPS_SSH_KEY_LANSHI_DEV"
    assert "local" not in lanshi_dev.aliases
    assert registry.get("lab") is not None
    assert registry.get("lab").transport == "ssh"
    assert registry.get("lab").ssh_key_env == "AIOPS_SSH_KEY_LAB"
    assert registry.get("missing") is None


def test_container_deployment_hardening_and_env_passthrough():
    parent = yaml.safe_load(
        (REPO / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    api = parent["services"]["incident-api"]
    assert "command" not in api
    assert api["read_only"] is True
    assert api["tmpfs"] == ["/tmp:rw,noexec,nosuid,size=64m"]
    assert api["mem_limit"] == "512m"
    assert api["cpus"] == 1.0
    assert api["pids_limit"] == 256
    assert api["stop_grace_period"] == "30s"
    assert api["init"] is True
    assert api["logging"]["driver"] == "json-file"
    assert api["logging"]["options"]["max-size"] == "10m"
    assert api["logging"]["options"]["max-file"] == "3"
    assert api["healthcheck"]["start_period"] == "20s"
    environment = api["environment"]
    for key in (
        "AIOPS_CALLBACK_TOLERANCE_SECONDS",
        "AIOPS_AI_PROVIDER",
        "AIOPS_NOTIFICATION_ACTIONS_ENABLED",
        "AIOPS_FEISHU_EVENT_VERIFICATION_TOKEN",
        "AIOPS_FEISHU_EVENT_ENCRYPT_KEY",
        "AIOPS_FEISHU_APP_ID",
        "AIOPS_FEISHU_APP_SECRET",
        "AIOPS_FEISHU_ALLOWED_CHAT_IDS",
        "AIOPS_FEISHU_ALLOWED_OPEN_IDS",
        "AIOPS_FEISHU_APPROVAL_CHAT_ID",
        "AIOPS_OPENCLAW_TIMEOUT_SECONDS",
        "AIOPS_OUTBOX_DISPATCH_ENABLED",
        "AIOPS_ACTION_STATE_RETENTION_DAYS",
    ):
        assert key in environment, key
    postgres = parent["services"]["postgres"]
    assert postgres["mem_limit"] == "512m"
    assert postgres["cpus"] == 1.0
    assert postgres["pids_limit"] == 256
    assert postgres["logging"]["driver"] == "json-file"
    assert postgres["stop_grace_period"] == "30s"

    agent = yaml.safe_load(
        (REPO / "deploy" / "agent" / "docker-compose.example.yml").read_text(
            encoding="utf-8"
        )
    )["services"]["aiops-agent"]
    assert agent["mem_limit"] == "512m"
    assert agent["cpus"] == 0.5
    assert agent["pids_limit"] == 128
    assert agent["stop_grace_period"] == "30s"
    assert agent["init"] is True

    triage_dockerfile = (REPO / "deploy" / "triage-worker.Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "groupadd --gid 1000 aiops" in triage_dockerfile
    assert "useradd --uid 1000 --gid 1000" in triage_dockerfile
    assert "USER aiops" in triage_dockerfile
    assert "PIP_NO_CACHE_DIR=1" in triage_dockerfile

    env_example = (REPO / "deploy" / ".env.example").read_text(encoding="utf-8")
    for key in (
        "AIOPS_CALLBACK_TOLERANCE_SECONDS=",
        "AIOPS_FEISHU_APPROVAL_CHAT_ID=",
        "AIOPS_OPENCLAW_TIMEOUT_SECONDS=",
        "AIOPS_OUTBOX_DISPATCH_ENABLED=",
    ):
        assert key in env_example, key

    worker_env_example = (
        REPO / "deploy" / "triage-worker.env.example"
    ).read_text(encoding="utf-8")
    assert "service token" in worker_env_example
    assert "AIOPS_FEISHU_APPROVAL_CHAT_ID" in worker_env_example


def test_database_url_normalization_and_railway_bind_env(monkeypatch):
    assert (
        normalize_database_url(
            "postgres://aiops:test@db.example.invalid:5432/aiops?sslmode=require"
        )
        == "postgresql+psycopg://aiops:test@db.example.invalid:5432/aiops?sslmode=require"
    )
    assert (
        normalize_database_url("postgresql://user:pass@host:5432/db")
        == "postgresql+psycopg://user:pass@host:5432/db"
    )
    assert (
        normalize_database_url("postgresql+psycopg://user:pass@host:5432/db")
        == "postgresql+psycopg://user:pass@host:5432/db"
    )
    assert normalize_database_url("sqlite:///./data/x.db") == "sqlite:///./data/x.db"

    monkeypatch.delenv("AIOPS_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgres://u:p@railway.example/db")
    settings = Settings.from_env()
    assert settings.database_url == "postgresql+psycopg://u:p@railway.example/db"
    monkeypatch.setenv("AIOPS_DATABASE_URL", "sqlite:///./data/preferred.db")
    assert Settings.from_env().database_url == "sqlite:///./data/preferred.db"

    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("AIOPS_PORT", raising=False)
    monkeypatch.delenv("AIOPS_HOST", raising=False)
    assert resolve_bind_host() == "127.0.0.1"
    assert resolve_bind_port() == 8080
    monkeypatch.setenv("AIOPS_HOST", "0.0.0.0")
    monkeypatch.setenv("PORT", "9321")
    assert resolve_bind_host() == "0.0.0.0"
    assert resolve_bind_port() == 9321
    monkeypatch.setenv("PORT", "invalid")
    assert resolve_bind_port() == 8080
    monkeypatch.setenv("PORT", "0")
    assert resolve_bind_port() == 8080
    monkeypatch.delenv("PORT")
    monkeypatch.setenv("AIOPS_PORT", "8123")
    assert resolve_bind_port() == 8123


def _write_shims(directory: Path) -> None:
    directory.mkdir()
    for name in ("python", "uvicorn"):
        shim = directory / name
        shim.write_text(
            "#!/bin/sh\n"
            "printf '%s|skip=%s|db=%s\\n' \"" + name + " $*\" "
            "\"${AIOPS_SKIP_CREATE_ALL:-}\" \"${AIOPS_DATABASE_URL:-}\" "
            ">> \"$SHIM_LOG\"\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)


def test_entrypoint_postgres_migrate_and_port_shims(tmp_path):
    shim_dir = tmp_path / "bin"
    _write_shims(shim_dir)
    log = tmp_path / "shim.log"
    entrypoint = REPO / "deploy" / "entrypoint.sh"
    env = {
        "PATH": f"{shim_dir}:/usr/bin:/bin",
        "SHIM_LOG": str(log),
        "AIOPS_DATABASE_URL": "postgres://aiops:synthetic@db.example.invalid:5432/aiops?sslmode=require",
        "PORT": "9123",
    }
    completed = subprocess.run(
        ["/bin/sh", str(entrypoint)],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert lines[0].startswith(
        "python -m aiops.infrastructure.persistence.migrate --database-url postgres://aiops:synthetic@db.example.invalid:5432/aiops?sslmode=require|skip=|"
    )
    assert lines[1].startswith(
        "uvicorn aiops.interfaces.http.main:app --host 0.0.0.0 --port 9123|skip=1|db=postgres://aiops:synthetic@db.example.invalid:5432/aiops?sslmode=require"
    )

    log2 = tmp_path / "shim-database-url.log"
    env2 = {
        "PATH": f"{shim_dir}:/usr/bin:/bin",
        "SHIM_LOG": str(log2),
        "DATABASE_URL": "postgresql://user:pass@db.example.invalid:5432/aiops",
        "PORT": "9222",
    }
    completed2 = subprocess.run(
        ["/bin/sh", str(entrypoint)],
        env=env2,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed2.returncode == 0, completed2.stderr
    lines2 = log2.read_text(encoding="utf-8").splitlines()
    assert len(lines2) == 2
    assert "--database-url postgresql://user:pass@db.example.invalid:5432/aiops|skip=|" in lines2[0]
    assert "--port 9222|skip=1|db=postgresql://user:pass@db.example.invalid:5432/aiops" in lines2[1]

    log3 = tmp_path / "shim-sqlite.log"
    env3 = {
        "PATH": f"{shim_dir}:/usr/bin:/bin",
        "SHIM_LOG": str(log3),
    }
    completed3 = subprocess.run(
        ["/bin/sh", str(entrypoint)],
        env=env3,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed3.returncode == 0, completed3.stderr
    lines3 = log3.read_text(encoding="utf-8").splitlines()
    assert len(lines3) == 1
    assert lines3[0] == (
        "uvicorn aiops.interfaces.http.main:app --host 0.0.0.0 --port 8080|skip=|db=sqlite:////app/data/aiops.db"
    )


def test_unified_entrypoint_agent_role_and_compose_images(tmp_path):
    shim_dir = tmp_path / "bin"
    _write_shims(shim_dir)
    entrypoint = REPO / "deploy" / "entrypoint.sh"

    log = tmp_path / "agent-arg.log"
    env = {
        "PATH": f"{shim_dir}:/usr/bin:/bin",
        "SHIM_LOG": str(log),
    }
    completed = subprocess.run(
        ["/bin/sh", str(entrypoint), "agent", "--once"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert log.read_text(encoding="utf-8").startswith(
        "python -m aiops.workers.machine_agent --once|"
    )

    log2 = tmp_path / "agent-env.log"
    env2 = {
        "PATH": f"{shim_dir}:/usr/bin:/bin",
        "SHIM_LOG": str(log2),
        "AIOPS_ROLE": "agent",
    }
    completed2 = subprocess.run(
        ["/bin/sh", str(entrypoint), "--once"],
        env=env2,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed2.returncode == 0, completed2.stderr
    assert log2.read_text(encoding="utf-8").startswith(
        "python -m aiops.workers.machine_agent --once|"
    )

    invalid = subprocess.run(
        ["/bin/sh", str(entrypoint)],
        env={**env, "AIOPS_ROLE": "invalid"},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert invalid.returncode == 2
    assert "AIOPS_ROLE must be 'api', 'agent', 'triage' or 'monitor'" in invalid.stderr

    triage_log = tmp_path / "triage-env.log"
    triage = subprocess.run(
        ["/bin/sh", str(entrypoint), "triage", "--help"],
        env={**env, "SHIM_LOG": str(triage_log)},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert triage.returncode == 0, triage.stderr
    assert triage_log.read_text(encoding="utf-8").startswith(
        "python -m aiops.workers.triage_worker --help|"
    )

    parent = yaml.safe_load(
        (REPO / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    assert parent["services"]["incident-api"]["image"] == (
        "${AIOPS_IMAGE:-lanshi47/unified-aiops:latest}"
    )
    agent = yaml.safe_load(
        (REPO / "deploy" / "agent" / "docker-compose.example.yml").read_text(
            encoding="utf-8"
        )
    )
    assert agent["services"]["aiops-agent"]["image"] == (
        "${AIOPS_AGENT_IMAGE:-lanshi47/unified-aiops:latest}"
    )


def test_entrypoint_triage_adds_bun_bin_directory_to_path(tmp_path):
    shim_dir = tmp_path / "bin"
    shim_dir.mkdir()
    path_log = tmp_path / "triage-path.log"
    shim = shim_dir / "python"
    shim.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$PATH\" > \"$PATH_LOG\"\n",
        encoding="utf-8",
    )
    shim.chmod(0o755)
    home = tmp_path / "home"
    bun_bin = home / ".bun" / "bin"
    bun_bin.mkdir(parents=True)
    entrypoint = REPO / "deploy" / "entrypoint.sh"
    completed = subprocess.run(
        ["/bin/sh", str(entrypoint), "triage", "--help"],
        env={
            "PATH": f"{shim_dir}:/usr/bin:/bin",
            "HOME": str(home),
            "PATH_LOG": str(path_log),
        },
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert str(bun_bin) in path_log.read_text(encoding="utf-8").split(":")
