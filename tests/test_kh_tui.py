import curses
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import pytest


def load_tui_module():
    script_path = Path(__file__).resolve().parent.parent / "kh_tui.py"
    spec = importlib.util.spec_from_file_location("kh_tui", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fmv_and_variance_tiers():
    tui = load_tui_module()
    fmv = tui.compute_fmv(100.0, 1.25)
    assert fmv == 125.0

    assert tui.classify_variance(135.0, fmv)["tier"] == "PASS"
    assert tui.classify_variance(150.0, fmv)["tier"] == "POTENTIAL_AUDIT"
    assert tui.classify_variance(200.0, fmv)["tier"] == "CRITICAL_OVERCHARGE"


def test_variance_color_attr_tiers():
    tui = load_tui_module()
    crit_attr = tui.variance_color_attr("CRITICAL_OVERCHARGE", colors_enabled=False)
    pass_attr = tui.variance_color_attr("PASS", colors_enabled=False)
    assert crit_attr & curses.A_BOLD
    assert pass_attr == curses.A_NORMAL


def test_salt_manager_fail_closed_and_workspace_vault(tmp_path: Path, monkeypatch):
    tui = load_tui_module()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "fake_home")
    monkeypatch.delenv("KEYSTONE_PII_SALT", raising=False)
    with pytest.raises(SystemExit) as exc_info:
        tui.SaltManager.get_salt(workspace_dir=tmp_path, require_vault=True)
    assert exc_info.value.code == 1

    vault_file = tmp_path / ".keystone.salt"
    vault_file.write_text("deadbeef" * 8 + "\n", encoding="utf-8")
    loaded = tui.SaltManager.get_salt(workspace_dir=tmp_path, require_vault=True)
    assert loaded == "deadbeef" * 8


def test_pii_scrubber_deterministic_and_reversible_token_format():
    tui = load_tui_module()
    raw = "SSN 123-45-6789 NPI 1234567893 Email user@example.org"
    out1 = tui.scrub_pii(raw, "salt-alpha")
    out2 = tui.scrub_pii(raw, "salt-alpha")
    out_other = tui.scrub_pii(raw, "salt-beta")

    assert out1 == out2
    assert out1 != out_other
    assert "123-45-6789" not in out1
    assert "1234567893" not in out1
    assert "user@example.org" not in out1
    assert "[SSN:" in out1
    assert "[NPI:" in out1
    assert "[EMAIL:" in out1


def test_lmp_version_conflict_rule():
    tui = load_tui_module()
    state = {"version": 2, "prev_hash": "GENESIS", "chain_hash": "abc", "payload": {}}

    ok_stale, msg_stale, _ = tui.apply_lmp_update(state, 2, {"note": "dup"})
    assert not ok_stale
    assert "REJECTED" in msg_stale

    ok_new, msg_new, next_state = tui.apply_lmp_update(state, 3, {"note": "valid"})
    assert ok_new
    assert "ACCEPTED" in msg_new
    assert next_state["version"] == 3
    assert next_state["prev_hash"] == "abc"


def test_check_citations_synergy_missing_script(tmp_path: Path):
    tui = load_tui_module()
    msg, code = tui.check_citations_synergy(tmp_path)
    assert code == 2
    assert "not found" in msg.lower()


def test_summary_report_and_atomic_write(tmp_path: Path):
    tui = load_tui_module()
    target = tmp_path / "state.json"
    tui.atomic_write_text(target, '{"ok": true}\n', mode=0o600)
    assert target.exists()
    assert (target.stat().st_mode & 0o777) == 0o600

    summary = tui.render_summary_report(tmp_path)
    assert "15.97%" in summary
    assert "10.28%" in summary
    assert "94,700,000" in summary


def test_lmp_save_and_load_roundtrip(tmp_path: Path, monkeypatch):
    tui = load_tui_module()
    monkeypatch.setattr(curses, "has_colors", lambda: False)

    class DummyScreen:
        def getmaxyx(self):
            return (24, 80)

    app = tui.ForensicTUI(DummyScreen(), tmp_path, "test-salt")
    ok, _, updated = tui.apply_lmp_update(app.lmp_state, 1, {"note": "persisted"})
    assert ok
    app.lmp_state = updated
    app._save_lmp_state()

    reloaded = tui.ForensicTUI(DummyScreen(), tmp_path, "test-salt")
    assert reloaded.lmp_state["version"] == 1
    assert reloaded.lmp_state["payload"] == {"note": "persisted"}
    assert (reloaded.state_file.stat().st_mode & 0o777) == 0o600
    assert (tmp_path / ".keystone_lmp.lock").exists()


def test_check_citations_synergy_subprocess_paths(tmp_path: Path, monkeypatch):
    tui = load_tui_module()
    auditor = tmp_path / "keystone-cit.py"
    auditor.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

    class DummyCompleted:
        def __init__(self, returncode: int, stdout: str = "", stderr: str = ""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: DummyCompleted(0, stdout="clean\n"),
    )
    msg_ok, code_ok = tui.check_citations_synergy(tmp_path, auditor_script=auditor)
    assert code_ok == 0
    assert "synchronized" in msg_ok.lower()

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: DummyCompleted(1, stdout="orphan citation detected\n"),
    )
    msg_drift, code_drift = tui.check_citations_synergy(tmp_path, auditor_script=auditor)
    assert code_drift == 1
    assert "drift" in msg_drift.lower()

    def raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=10)

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    msg_err, code_err = tui.check_citations_synergy(tmp_path, auditor_script=auditor)
    assert code_err == 2
    assert "failed" in msg_err.lower()


def test_inspect_workspace_live_manifest_and_git(tmp_path: Path, monkeypatch):
    tui = load_tui_module()
    repo_dir = tmp_path / "sample_repo"
    (repo_dir / "data").mkdir(parents=True)
    payload_bytes = b"rate_cap=15.97\n"
    expected_hash = hashlib.sha256(payload_bytes).hexdigest()
    (repo_dir / "data" / "rates.txt").write_bytes(payload_bytes)
    (repo_dir / "MANIFEST.sha256").write_text(
        f"{expected_hash}  data/rates.txt\n"
        f"{'0' * 64}  data/missing.txt\n",
        encoding="utf-8",
    )
    (repo_dir / ".git").mkdir()

    class DummyProc:
        def __init__(self, returncode: int, stdout: str):
            self.returncode = returncode
            self.stdout = stdout

    def fake_run(cmd, *args, **kwargs):
        if "rev-parse" in cmd:
            return DummyProc(0, "main\n")
        if "status" in cmd:
            return DummyProc(0, " M data/rates.txt\n")
        return DummyProc(0, "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    ws = tui.inspect_workspace(tmp_path)
    assert ws["repo_count"] == 1
    info = ws["repos"][0]
    assert info["name"] == "sample_repo"
    assert info["has_git"] is True
    assert info["git_branch"] == "main"
    assert info["git_dirty"] is True
    assert info["manifest_lines"] == 2
    assert info["manifest_verified"] == 1
    assert info["manifest_issues"] == 1

    summary = tui.render_summary_report(tmp_path)
    assert "main*" in summary
    assert "verified=1 issues=1" in summary


def test_scan_workspace_rates_and_variance(tmp_path: Path):
    tui = load_tui_module()
    json_file = tmp_path / "claim_audit.json"
    json_file.write_text(
        json.dumps(
            {
                "claims": [
                    {"code": "99213", "base_rate": 100.0, "modifier": 1.2, "billed_amount": 210.0},
                    {"code": "99214", "fmv": 150.0, "billed": 155.0},
                ]
            }
        ),
        encoding="utf-8",
    )
    md_file = tmp_path / "rate_note.md"
    md_file.write_text(
        "- fmv: $100.00\n- billed_amount: $130.00\n",
        encoding="utf-8",
    )

    findings = tui.scan_workspace_rates(tmp_path)
    assert len(findings) == 3
    assert findings[0]["record_id"] == "99213"
    assert findings[0]["tier"] == "CRITICAL_OVERCHARGE"
    assert findings[1]["tier"] == "POTENTIAL_AUDIT"
    assert findings[2]["tier"] == "PASS"


def test_extract_finding_context_scrubs_pii(tmp_path: Path):
    tui = load_tui_module()
    claim_file = tmp_path / "claim_99213.md"
    claim_file.write_text(
        "# Claim Audit\n"
        "- code: 99213\n"
        "- fmv: $100.00\n"
        "- billed_amount: $250.00 SSN 123-45-6789 Email patient@example.org\n",
        encoding="utf-8",
    )

    ctx = tui.extract_finding_context(claim_file, "99213", "salt-unit-test")
    assert "L4:" in ctx
    assert "123-45-6789" not in ctx
    assert "patient@example.org" not in ctx
    assert "[SSN:" in ctx
    assert "[EMAIL:" in ctx


def test_extract_finding_context_scrubs_pii(tmp_path: Path):
    tui = load_tui_module()
    claim_file = tmp_path / "claim_99213.md"
    claim_file.write_text(
        "# Claim Audit\n"
        "- code: 99213\n"
        "- fmv: $100.00\n"
        "- billed_amount: $250.00 SSN 123-45-6789 Email patient@example.org\n",
        encoding="utf-8",
    )

    ctx = tui.extract_finding_context(claim_file, "99213", "salt-unit-test")
    assert "L4:" in ctx
    assert "123-45-6789" not in ctx
    assert "patient@example.org" not in ctx
    assert "[SSN:" in ctx
    assert "[EMAIL:" in ctx
