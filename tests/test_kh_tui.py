import importlib.util
from pathlib import Path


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
