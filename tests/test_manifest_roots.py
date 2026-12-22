from __future__ import annotations

import hashlib
import json

import pytest

from aiops import machine_report, script_inventory
from aiops.action_wrapper.script_manifest import (
    ScriptManifestError,
    load_script_manifest,
    load_script_manifest_roots,
)
from aiops.machine_report import MachineReportError, build_machine_report


def _write_yaml(path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _minimal_manifest(tmp_path, roots_yaml: str, scripts_yaml: str = "scripts: []\n"):
    return _write_yaml(
        tmp_path / "manifest.yaml",
        f"schema_version: 1\n{roots_yaml}{scripts_yaml}",
    )


def _script_manifest_with_root(tmp_path, root):
    root.mkdir(parents=True, exist_ok=True)
    script = root / "sample.sh"
    script.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    manifest = _write_yaml(
        tmp_path / "manifest.yaml",
        "schema_version: 1\n"
        "roots:\n"
        f"  - {root}\n"
        "scripts:\n"
        "  - action: test.root\n"
        f"    script: {script}\n"
        f"    sha256: {digest}\n"
        "    reference: scripts/sample.sh\n"
        "    schema:\n"
        "      type: object\n"
        "      properties: {}\n"
        "      required: []\n"
        "      additionalProperties: false\n"
        "    argv: []\n",
    )
    return manifest, root, script


def test_load_script_manifest_roots_expands_validates_and_deduplicates(
    tmp_path, monkeypatch
):
    extra = tmp_path / "extra"
    extra.mkdir()
    first = tmp_path / "first"
    first.mkdir()
    monkeypatch.setenv("TEST_MANIFEST_ROOT", str(extra))
    manifest = _minimal_manifest(
        tmp_path,
        "roots:\n"
        f"  - {first}\n"
        f"  - {first}\n"
        "  - relative-scripts\n"
        "  - ${TEST_MANIFEST_ROOT}\n",
    )
    assert load_script_manifest_roots(manifest) == [
        str(first.resolve()),
        str((tmp_path / "relative-scripts").resolve()),
        str(extra.resolve()),
    ]
    assert load_script_manifest_roots(_minimal_manifest(tmp_path, "")) == []

    with pytest.raises(ScriptManifestError, match="roots must be a list"):
        load_script_manifest_roots(_minimal_manifest(tmp_path, "roots: not-a-list\n"))
    with pytest.raises(ScriptManifestError, match="roots entries must be non-empty"):
        load_script_manifest_roots(_minimal_manifest(tmp_path, "roots:\n  - ''\n"))
    with pytest.raises(ScriptManifestError, match="roots entries must be non-empty"):
        load_script_manifest_roots(
            _minimal_manifest(tmp_path, "roots:\n  - 42\n")
        )
    too_many = _minimal_manifest(
        tmp_path,
        "roots:\n" + "".join(f"  - /tmp/root-{idx}\n" for idx in range(257)),
    )
    with pytest.raises(ScriptManifestError, match="at most 256"):
        load_script_manifest_roots(too_many)
    invalid_env = _minimal_manifest(
        tmp_path, "roots:\n  - ${MISSING_MANIFEST_ROOT_ENV}\n"
    )
    with pytest.raises(ScriptManifestError, match="unresolved environment"):
        load_script_manifest_roots(invalid_env)

    manifest_with_action, _root, _script = _script_manifest_with_root(
        tmp_path / "with-action", tmp_path / "with-action" / "root"
    )
    loaded = load_script_manifest(manifest_with_action)
    assert list(loaded) == ["test.root"]


def test_script_inventory_cli_uses_manifest_roots_with_precedence(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.delenv("AIOPS_SCRIPT_ROOTS", raising=False)
    root_a = tmp_path / "root-a"
    root_b = tmp_path / "root-b"
    root_c = tmp_path / "root-c"
    for root in (root_a, root_b, root_c):
        root.mkdir()
        (root / "tool.sh").write_text(
            "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8"
        )
    manifest = _minimal_manifest(tmp_path, f"roots:\n  - {root_a}\n")

    code = script_inventory.main(["--manifest", str(manifest)])
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["roots"] == [str(root_a.resolve())]
    assert report["counts"]["scanned"] == 1

    code = script_inventory.main(
        ["--manifest", str(manifest), "--root", str(root_b)]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["roots"] == [str(root_b.resolve())]

    monkeypatch.setenv("AIOPS_SCRIPT_ROOTS", str(root_c))
    code = script_inventory.main(["--manifest", str(manifest)])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["roots"] == [str(root_c.resolve())]
    monkeypatch.delenv("AIOPS_SCRIPT_ROOTS", raising=False)

    bad_roots = _minimal_manifest(tmp_path / "bad", "roots: nope\n")
    assert script_inventory.main(["--manifest", str(bad_roots)]) == 2
    bad_output = json.loads(capsys.readouterr().out)
    assert bad_output["ok"] is False
    assert "roots" in bad_output["error"]

    no_roots = _minimal_manifest(tmp_path / "none", "")
    assert script_inventory.main(["--manifest", str(no_roots)]) == 2
    assert "at least one --root" in capsys.readouterr().err


def test_machine_report_cli_uses_manifest_and_registry_roots(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.delenv("AIOPS_SCRIPT_ROOTS", raising=False)
    override_root = tmp_path / "override"
    override_root.mkdir()
    (override_root / "other.sh").write_text(
        "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8"
    )
    manifest, root, _script = _script_manifest_with_root(
        tmp_path / "direct", tmp_path / "direct" / "scripts"
    )

    code = machine_report.main(
        [
            "--machine-id",
            "host-roots",
            "--manifest",
            str(manifest),
            "--no-runtime-audit",
        ]
    )
    assert code == machine_report.EXIT_OK, capsys.readouterr().out
    report = json.loads(capsys.readouterr().out)
    assert report["roots"] == [str(root.resolve())]
    assert report["counts"]["managed"] == 1
    assert report["counts"]["scanned"] == 1
    assert len(report["action_catalog"]) == 1

    code = machine_report.main(
        [
            "--machine-id",
            "host-roots",
            "--manifest",
            str(manifest),
            "--root",
            str(override_root),
            "--no-runtime-audit",
        ]
    )
    assert code == machine_report.EXIT_OK
    assert json.loads(capsys.readouterr().out)["roots"] == [
        str(override_root.resolve())
    ]

    monkeypatch.setenv("AIOPS_SCRIPT_ROOTS", str(override_root))
    code = machine_report.main(
        [
            "--machine-id",
            "host-roots",
            "--manifest",
            str(manifest),
            "--no-runtime-audit",
        ]
    )
    assert code == machine_report.EXIT_OK
    assert json.loads(capsys.readouterr().out)["roots"] == [
        str(override_root.resolve())
    ]
    monkeypatch.delenv("AIOPS_SCRIPT_ROOTS", raising=False)

    registry = _write_yaml(
        tmp_path / "machines.yaml",
        "schema_version: 1\n"
        "machines:\n"
        "  - machine_id: host-registry-roots\n"
        "    name: host-registry-roots\n"
        "    address: localhost\n"
        "    transport: local\n"
        f"    manifest: {manifest}\n",
    )
    code = machine_report.main(
        [
            "--machine-id",
            "host-registry-roots",
            "--machine-registry",
            str(registry),
            "--no-runtime-audit",
        ]
    )
    assert code == machine_report.EXIT_OK
    registry_report = json.loads(capsys.readouterr().out)
    assert registry_report["roots"] == [str(root.resolve())]
    assert registry_report["counts"]["managed"] == 1

    built = build_machine_report(
        machine_id="host-roots",
        roots=[],
        manifest_path=manifest,
        runtime_audit=False,
    )
    assert built["roots"] == [str(root.resolve())]

    no_roots = _minimal_manifest(tmp_path / "no-roots", "")
    assert (
        machine_report.main(
            [
                "--machine-id",
                "host-no-roots",
                "--manifest",
                str(no_roots),
                "--no-runtime-audit",
            ]
        )
        == machine_report.EXIT_USAGE
    )
    error = json.loads(capsys.readouterr().out)
    assert error["ok"] is False and "root" in error["error"]
    with pytest.raises(MachineReportError, match="at least one root"):
        build_machine_report(
            machine_id="host-no-roots",
            roots=[],
            manifest_path=no_roots,
            runtime_audit=False,
        )
