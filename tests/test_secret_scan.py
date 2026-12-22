from __future__ import annotations

import json
from pathlib import Path

from aiops.secret_scan import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    main,
    scan_paths,
    scan_script_text,
)


def synthetic_leaky_script() -> str:
    known_token = "sk-" + "x" * 24
    return "\n".join(
        [
            'export API_TOKEN="' + "synthetic-value-" + "1234567890" + '"',
            "PASSWORD=" + "supersecretvalue123",
            'const client_secret = "' + "abcdefgh12345678" + '";',
            'KNOWN = "' + known_token + '"',
            '# SECRET="comment-value-123456"',
            "TOKEN=\"$TOKEN\"",
            'SECRET="${SECRET:-}"',
            'API_KEY="REPLACE_WITH_TOKEN"',
            'PASSWORD="example-not-real-value"',
            'normal = "not-a-secret"',
            "TOKEN = os.environ.get('TOKEN')",
        ]
    )


def test_secret_scan_text_masks_values_and_skips_safe_patterns():
    text = synthetic_leaky_script()
    findings = scan_script_text(text, "/tmp/leaky.sh")
    assert [(item["line"], item["kind"], item["key"]) for item in findings] == [
        (1, "sensitive_assignment", "api_token"),
        (2, "sensitive_assignment", "password"),
        (3, "sensitive_assignment", "client_secret"),
        (4, "known_token_prefix", "token_prefix"),
    ]
    assert all(item["path"] == "/tmp/leaky.sh" for item in findings)
    assert all(item["severity"] == "high" for item in findings)
    assert all(item["fingerprint"].startswith("secret-scan-") for item in findings)
    assert len({item["fingerprint"] for item in findings}) == 4
    rendered = json.dumps(findings, ensure_ascii=False)
    for secret_value in (
        "synthetic-value-1234567890",
        "supersecretvalue123",
        "abcdefgh12345678",
        "sk-" + "x" * 24,
        "comment-value-123456",
        "example-not-real-value",
    ):
        assert secret_value not in rendered
    assert all(set(item) == {"path", "line", "kind", "key", "severity", "fingerprint"} for item in findings)


def test_secret_scan_paths_cli_output_and_negative_controls(tmp_path, capsys):
    leaky = tmp_path / "leaky.sh"
    leaky.write_text(synthetic_leaky_script(), encoding="utf-8")
    clean = tmp_path / "clean.sh"
    clean.write_text(
        "#!/usr/bin/env bash\n"
        'export API_TOKEN="$API_TOKEN"\n'
        'SECRET="${SECRET:-}"\n'
        "# PASSWORD=comment-value-123456\n"
        'PLACEHOLDER="REPLACE_WITH_TOKEN"\n'
        "payload = b'src=\"config.js?token=' + SECRET.encode() + b'\"'\n",
        encoding="utf-8",
    )
    report = scan_paths([leaky, clean, leaky, tmp_path / "missing.sh"])
    assert report["ok"] is False
    assert report["scanned_files"] == 2
    assert report["findings_count"] == 4
    assert report["counts_by_severity"] == {"high": 4}
    assert report["counts_by_kind"] == {
        "known_token_prefix": 1,
        "sensitive_assignment": 3,
    }
    assert report["unreadable"] == [
        {"path": str(tmp_path / "missing.sh"), "error_type": "FileNotFoundError"}
    ]
    rendered = json.dumps(report, ensure_ascii=False)
    assert "synthetic-value-1234567890" not in rendered
    assert "supersecretvalue123" not in rendered

    output = tmp_path / "scan.json"
    code = main(["--root", str(tmp_path), "--output", str(output)])
    assert code == EXIT_FINDINGS
    stdout = json.loads(capsys.readouterr().out)
    assert stdout["findings"] == report["findings"]
    assert stdout["counts_by_kind"] == report["counts_by_kind"]
    assert stdout["unreadable"] == []
    assert json.loads(output.read_text(encoding="utf-8")) == stdout

    clean_root = tmp_path / "clean-root"
    clean_root.mkdir()
    (clean_root / "ok.sh").write_text(clean.read_text(encoding="utf-8"), encoding="utf-8")
    code = main(["--root", str(clean_root)])
    assert code == EXIT_OK
    clean_report = json.loads(capsys.readouterr().out)
    assert clean_report["findings_count"] == 0
    assert clean_report["ok"] is True

    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps({"schema_version": 1, "scripts": [{"path": str(leaky), "status": "managed"}]}),
        encoding="utf-8",
    )
    code = main(["--inventory", str(inventory)])
    assert code == EXIT_FINDINGS
    assert json.loads(capsys.readouterr().out)["findings_count"] == 4

    bad_inventory = tmp_path / "bad-inventory.json"
    bad_inventory.write_text("{not-json", encoding="utf-8")
    assert main(["--inventory", str(bad_inventory)]) == EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert main([]) == EXIT_USAGE
    assert "--inventory or --root" in json.loads(capsys.readouterr().out)["error"]
    assert main(["--root", str(tmp_path / "does-not-exist")]) == EXIT_USAGE
