from __future__ import annotations

import subprocess
import time
from types import SimpleNamespace

import pytest

from aiops.runners import DockerRunner, KubernetesRunner, LinuxRunner, RunnerError


# --------------------------------------------------------------------------- Linux


class FakeCompleted:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_linux_runner_local_success_failure_timeout_and_policy():
    calls = []

    def command_runner(argv, timeout):
        calls.append((argv, timeout))
        if argv[:2] == ["systemctl", "restart"]:
            return FakeCompleted(0, "restarted", "")
        return FakeCompleted(0, "active\n", "")

    runner = LinuxRunner(
        allowed_hosts=("localhost",),
        command_runner=command_runner,
    )
    result = runner.restart_service("localhost", "nginx", timeout=12)
    assert result["exit_code"] == 0
    assert result["service"] == "nginx"
    assert calls[0] == (["systemctl", "restart", "nginx"], 12)

    status = runner.service_status("localhost", "nginx")
    assert status["healthy"] is True
    assert status["state"] == "active"

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_service("other-host", "nginx")
    assert exc_info.value.code == "RUNNER_FORBIDDEN_TARGET"

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_service("localhost", "nginx; rm -rf /")
    assert exc_info.value.code == "RUNNER_INVALID_TARGET"

    def failing(argv, timeout):
        return FakeCompleted(3, "", "unit not found")

    failing_runner = LinuxRunner(allowed_hosts=("localhost",), command_runner=failing)
    with pytest.raises(RunnerError) as exc_info:
        failing_runner.restart_service("localhost", "missing")
    assert exc_info.value.code == "RUNNER_COMMAND_FAILED"
    assert exc_info.value.exit_code == 3
    assert exc_info.value.details["stderr"] == "unit not found"

    inactive = LinuxRunner(
        allowed_hosts=("localhost",),
        command_runner=lambda argv, timeout: FakeCompleted(3, "inactive\n", ""),
    )
    status = inactive.service_status("localhost", "nginx")
    assert status["healthy"] is False
    assert status["state"] == "inactive"

    def timeout_runner(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    timed_out = LinuxRunner(allowed_hosts=("localhost",), command_runner=timeout_runner)
    with pytest.raises(RunnerError) as exc_info:
        timed_out.restart_service("localhost", "nginx", timeout=0.1)
    assert exc_info.value.code == "RUNNER_TIMEOUT"


class FakeSSHStream:
    def __init__(self, data: bytes, exit_status: int):
        self._data = data
        self.channel = SimpleNamespace(recv_exit_status=lambda: exit_status)

    def read(self):
        return self._data


class FakeSSHClient:
    def __init__(self):
        self.commands = []
        self.closed = False

    def exec_command(self, command, timeout=None):
        self.commands.append((command, timeout))
        return None, FakeSSHStream(b"ok", 0), FakeSSHStream(b"", 0)

    def close(self):
        self.closed = True


def test_linux_runner_ssh_path_uses_quoted_fixed_command():
    created = []

    def factory(host, *, username, key_path):
        client = FakeSSHClient()
        created.append((host, username, key_path, client))
        return client

    runner = LinuxRunner(
        allowed_hosts=("bastion-host",),
        ssh_factory=factory,
        ssh_user="aiops",
        ssh_key_path="/run/secrets/ssh-key-ref",
    )
    result = runner.restart_service("bastion-host", "nginx.service", timeout=8)
    assert result["exit_code"] == 0
    host, user, key, ssh_client = created[0]
    assert (host, user, key) == ("bastion-host", "aiops", "/run/secrets/ssh-key-ref")
    assert ssh_client.commands == [("sudo systemctl restart nginx.service", 8)]
    assert ssh_client.closed is True


# --------------------------------------------------------------------------- Docker


class FakeContainer:
    def __init__(self, name="web-1", status="running"):
        self.name = name
        self.status = status
        self.id = "container-id-" + name
        self.attrs = {"State": {"Status": status}}
        self.restarted = []
        self.log_calls = []
        self.raise_on_restart = None

    def restart(self, timeout=10):
        if self.raise_on_restart is not None:
            raise self.raise_on_restart
        self.restarted.append(timeout)
        self.status = "running"
        return self.id

    def logs(self, tail=100, timestamps=False):
        self.log_calls.append((tail, timestamps))
        return b"line1 token=topsecretvalue line2\\n"


class FakeContainers:
    def __init__(self, containers):
        self.containers = containers

    def get(self, name):
        if name not in self.containers:
            raise DockerNotFoundError("no such container")
        return self.containers[name]


class DockerNotFoundError(Exception):
    pass


class FakeDockerClient:
    def __init__(self, containers):
        self.containers = FakeContainers(containers)


def test_docker_runner_success_policy_not_found_and_redaction():
    container = FakeContainer("web-1")
    client = FakeDockerClient({"web-1": container})
    runner = DockerRunner(allowed_containers=("web-*",), client=client)

    result = runner.restart_container("web-1", timeout=5)
    assert result["operation"] == "restart"
    assert result["status"] == "running"
    assert container.restarted == [5]

    status = runner.container_status("web-1")
    assert status["running"] is True

    logs = runner.container_logs("web-1", tail=20)
    assert logs["tail"] == 20
    assert "topsecretvalue" not in logs["logs"]
    assert "REDACTED" in logs["logs"]
    assert container.log_calls == [(20, False)]

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_container("db-1")
    assert exc_info.value.code == "RUNNER_FORBIDDEN_TARGET"

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_container("web-1;rm")
    assert exc_info.value.code == "RUNNER_INVALID_TARGET"

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_container("web-missing")
    assert exc_info.value.code == "RUNNER_NOT_FOUND"

    denied = DockerRunner(allowed_containers=(), client=client)
    with pytest.raises(RunnerError) as exc_info:
        denied.restart_container("web-1")
    assert exc_info.value.code == "RUNNER_FORBIDDEN_TARGET"


def test_docker_runner_timeout():
    class SlowContainer(FakeContainer):
        def restart(self, timeout=10):
            time.sleep(0.5)
            return "done"

    client = FakeDockerClient({"web-1": SlowContainer()})
    runner = DockerRunner(allowed_containers=("web-1",), client=client)
    with pytest.raises(RunnerError) as exc_info:
        runner.restart_container("web-1", timeout=0.05)
    assert exc_info.value.code == "RUNNER_TIMEOUT"


# --------------------------------------------------------------------------- Kubernetes


class FakeAppsApi:
    def __init__(self, deployment):
        self.deployment = deployment
        self.read_calls = []
        self.patch_calls = []
        self.raise_on_patch = None
        self.raise_on_read = None

    def read_namespaced_deployment(self, name, namespace):
        self.read_calls.append((namespace, name))
        if self.raise_on_read is not None:
            raise self.raise_on_read
        return self.deployment

    def patch_namespaced_deployment(self, name, namespace, body):
        if self.raise_on_patch is not None:
            raise self.raise_on_patch
        self.patch_calls.append((namespace, name, body))
        return self.deployment


class FakeCoreApi:
    def __init__(self):
        self.log_calls = []

    def read_namespaced_pod_log(self, name, namespace, tail_lines=100):
        self.log_calls.append((namespace, name, tail_lines))
        return "pod log password=supersesecret\n"


class FakeApiException(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status = status


def sample_deployment(ready=2, desired=2):
    return SimpleNamespace(
        metadata=SimpleNamespace(name="web"),
        spec=SimpleNamespace(replicas=desired),
        status=SimpleNamespace(
            ready_replicas=ready,
            available_replicas=ready,
            updated_replicas=ready,
        ),
    )


def test_kubernetes_runner_restart_status_logs_and_policy():
    apps = FakeAppsApi(sample_deployment())
    core = FakeCoreApi()
    runner = KubernetesRunner(
        allowed_namespaces=("payments",),
        apps_api=apps,
        core_api=core,
    )
    result = runner.restart_deployment("payments", "web", timeout=5)
    assert result["namespace"] == "payments"
    assert result["deployment"] == "web"
    assert result["operation"] == "restart"
    assert len(apps.patch_calls) == 1
    namespace, name, patch = apps.patch_calls[0]
    assert (namespace, name) == ("payments", "web")
    annotations = patch["spec"]["template"]["metadata"]["annotations"]
    assert "kubectl.kubernetes.io/restartedAt" in annotations

    status = runner.deployment_status("payments", "web")
    assert status["healthy"] is True
    assert status["desired"] == 2
    assert status["ready"] == 2

    degraded_apps = FakeAppsApi(sample_deployment(ready=1, desired=2))
    degraded = KubernetesRunner(
        allowed_namespaces=("payments",), apps_api=degraded_apps, core_api=core
    )
    assert degraded.deployment_status("payments", "web")["healthy"] is False

    logs = runner.pod_logs("payments", "web-abc", tail=25)
    assert logs["tail"] == 25
    assert "supersesecret" not in logs["logs"]
    assert "REDACTED" in logs["logs"]
    assert core.log_calls == [("payments", "web-abc", 25)]

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_deployment("default", "web")
    assert exc_info.value.code == "RUNNER_FORBIDDEN_TARGET"

    with pytest.raises(RunnerError) as exc_info:
        runner.restart_deployment("payments", "WEB_BAD")
    assert exc_info.value.code == "RUNNER_INVALID_TARGET"

    apps.raise_on_read = FakeApiException(404)
    with pytest.raises(RunnerError) as exc_info:
        runner.deployment_status("payments", "missing")
    assert exc_info.value.code == "RUNNER_NOT_FOUND"

    apps.raise_on_read = FakeApiException(403)
    with pytest.raises(RunnerError) as exc_info:
        runner.deployment_status("payments", "web")
    assert exc_info.value.code == "RUNNER_FORBIDDEN"

    apps.raise_on_read = FakeApiException(504)
    with pytest.raises(RunnerError) as exc_info:
        runner.deployment_status("payments", "web")
    assert exc_info.value.code == "RUNNER_TIMEOUT"


def test_kubernetes_runner_timeout_and_unavailable_client():
    class SlowAppsApi(FakeAppsApi):
        def patch_namespaced_deployment(self, name, namespace, body):
            time.sleep(0.5)
            return self.deployment

    apps = SlowAppsApi(sample_deployment())
    runner = KubernetesRunner(
        allowed_namespaces=("payments",), apps_api=apps, core_api=FakeCoreApi()
    )
    with pytest.raises(RunnerError) as exc_info:
        runner.restart_deployment("payments", "web", timeout=0.05)
    assert exc_info.value.code == "RUNNER_TIMEOUT"

    def broken_factory():
        raise RuntimeError("no kubeconfig")

    unavailable = KubernetesRunner(
        allowed_namespaces=("payments",), client_factory=broken_factory
    )
    with pytest.raises(RunnerError) as exc_info:
        unavailable.deployment_status("payments", "web")
    assert exc_info.value.code == "RUNNER_UNAVAILABLE"

