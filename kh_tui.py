#!/usr/bin/env python3
"""Zero-dependency Termux TUI for Keystone Health Forensic Navigator."""

import argparse
import curses
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any

# Statutory thresholds and PY2027 PA marketplace reference metrics
FMV_PASS_MAX_PCT = 15.0
FMV_CRITICAL_MIN_PCT = 40.0
DEFAULT_STALE_DAYS = 180

PY2027_METRICS = {
    "individual_approved_pct": 15.97,
    "individual_requested_pct": 17.14,
    "small_group_approved_pct": 10.28,
    "small_group_requested_pct": 11.49,
    "denied_increases_usd": 94_700_000,
    "pennie_peak_2025": 497_000,
    "pennie_sep_2026": 417_000,
    "oop_max_self_only_2027": 12_000,
    "oop_max_family_2027": 24_000,
    "carriers": {
        "Ambetter": {"requested_pct": 40.9, "approved_pct": 35.1},
        "Oscar Health": {"requested_pct": 15.4, "approved_pct": 1.4},
        "Health Partners Plans": {"approved_pct": 18.3},
    },
}

SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
NPI_PATTERN = re.compile(r"\b[12]\d{9}\b")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def atomic_write_text(path: Path, content: str, mode: int = 0o600) -> None:
    """Write text atomically via temp file + fsync + replace with restrictive permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def acquire_lock(lock_path: Path) -> int:
    """Acquire exclusive advisory file lock on lock_path."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def release_lock(fd: int) -> None:
    """Release advisory file lock and close descriptor."""
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def hmac_token(value: str, salt: str, label: str) -> str:
    """Derive deterministic short HMAC-SHA256 pseudonym token."""
    digest = hmac.new(
        salt.encode("utf-8"),
        f"{label}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"[{label}:{digest[:12]}]"


def scrub_pii(text: str, salt: str) -> str:
    """Sanitize SSNs, NPIs, and emails using deterministic HMAC-SHA256 tokens."""
    out = SSN_PATTERN.sub(lambda m: hmac_token(m.group(0), salt, "SSN"), text)
    out = EMAIL_PATTERN.sub(lambda m: hmac_token(m.group(0), salt, "EMAIL"), out)
    out = NPI_PATTERN.sub(lambda m: hmac_token(m.group(0), salt, "NPI"), out)
    return out


def compute_fmv(base_rate: float, modifier: float) -> float:
    """Calculate FMV = Base * Modifier."""
    return round(base_rate * modifier, 2)


def classify_variance(billed_amount: float, fmv_amount: float) -> dict[str, Any]:
    """Compute variance percentage against FMV and classify statutory risk tier."""
    if fmv_amount <= 0:
        return {
            "fmv": round(fmv_amount, 2),
            "billed": round(billed_amount, 2),
            "variance_pct": 0.0,
            "tier": "INVALID_FMV",
        }
    variance_pct = round(((billed_amount - fmv_amount) / fmv_amount) * 100.0, 2)
    if variance_pct < FMV_PASS_MAX_PCT:
        tier = "PASS"
    elif variance_pct <= FMV_CRITICAL_MIN_PCT:
        tier = "POTENTIAL_AUDIT"
    else:
        tier = "CRITICAL_OVERCHARGE"
    return {
        "fmv": round(fmv_amount, 2),
        "billed": round(billed_amount, 2),
        "variance_pct": variance_pct,
        "tier": tier,
    }


def apply_lmp_update(
    state: dict[str, Any],
    incoming_version: int,
    payload: dict[str, Any],
) -> tuple[bool, str, dict[str, Any]]:
    """Enforce LMP temporal version conflict rule: v_in > v_t."""
    current_version = int(state.get("version", 0))
    if incoming_version <= current_version:
        return (
            False,
            f"REJECTED conflict: incoming v={incoming_version} <= current v={current_version}",
            state,
        )

    prev_hash = str(state.get("chain_hash", "GENESIS"))
    record_body = json.dumps(
        {"version": incoming_version, "prev_hash": prev_hash, "payload": payload},
        sort_keys=True,
    )
    next_hash = hashlib.sha256(record_body.encode("utf-8")).hexdigest()

    updated = {
        "version": incoming_version,
        "prev_hash": prev_hash,
        "chain_hash": next_hash,
        "payload": payload,
        "updated_at": int(time.time()),
    }
    return True, f"ACCEPTED v={incoming_version} (hash={next_hash[:12]})", updated


def inspect_workspace(workspace_dir: Path) -> dict[str, Any]:
    """Inspect repo health, manifest line count, and workerd Android arm64 status."""
    repos: list[dict[str, Any]] = []
    if workspace_dir.exists() and workspace_dir.is_dir():
        for entry in sorted(workspace_dir.iterdir()):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            manifest = entry / "MANIFEST.sha256"
            manifest_lines = 0
            if manifest.exists():
                manifest_lines = len(manifest.read_text(encoding="utf-8", errors="replace").splitlines())
            repos.append(
                {
                    "name": entry.name,
                    "has_git": (entry / ".git").exists(),
                    "manifest_lines": manifest_lines,
                }
            )

    machine = os.uname().machine.lower()
    sysname = os.uname().sysname.lower()
    is_android_arm64 = "android" in sysname or ("aarch64" in machine and Path("/data/data/com.termux").exists())
    workerd_note = (
        "Android arm64 detected: offload bun/vite build to Linux CI (ubuntu-latest)"
        if is_android_arm64
        else "Non-Android target: local bun/vite build supported"
    )
    return {
        "workspace": str(workspace_dir),
        "repo_count": len(repos),
        "repos": repos,
        "workerd_status": workerd_note,
    }


def render_summary_report(workspace_dir: Path) -> str:
    """Return a plain-text forensic summary suitable for CLI or TUI export."""
    ws = inspect_workspace(workspace_dir)
    lines = [
        "KEYSTONE HEALTH FORENSIC NAVIGATOR — TERMUX SUMMARY",
        f"Workspace: {ws['workspace']} ({ws['repo_count']} directories)",
        f"Build Gate: {ws['workerd_status']}",
        (
            f"PY2027 Individual Rate: {PY2027_METRICS['individual_approved_pct']}% approved "
            f"(req {PY2027_METRICS['individual_requested_pct']}%) | "
            f"Small Group: {PY2027_METRICS['small_group_approved_pct']}% approved "
            f"(req {PY2027_METRICS['small_group_requested_pct']}%)"
        ),
        (
            f"Denied Increases: ${PY2027_METRICS['denied_increases_usd']:,} | "
            f"Pennie: {PY2027_METRICS['pennie_sep_2026']:,} (from {PY2027_METRICS['pennie_peak_2025']:,}) | "
            f"OOP Max 2027: ${PY2027_METRICS['oop_max_self_only_2027']:,} / "
            f"${PY2027_METRICS['oop_max_family_2027']:,}"
        ),
    ]
    for repo in ws["repos"]:
        lines.append(
            f"  - {repo['name']}: git={repo['has_git']} manifest_lines={repo['manifest_lines']}"
        )
    return "\n".join(lines)


class ForensicTUI:
    """Interactive curses TUI for Keystone Health Forensic Navigator."""

    TABS = [
        "1:FMV Audit",
        "2:PII Scrubber",
        "3:LMP State",
        "4:PY2027 Rates",
        "5:Repos & CI",
    ]

    def __init__(self, stdscr: Any, workspace_dir: Path, salt: str) -> None:
        self.stdscr = stdscr
        self.workspace_dir = workspace_dir
        self.salt = salt
        self.tab_idx = 0
        self.status_msg = "Keys: [1-5/Tab] Switch view | [e] Edit inputs | [a] Run action | [s] Save state | [q] Quit"

        # Tab 1: FMV Auditor state
        self.base_rate = 120.0
        self.modifier = 1.25
        self.billed_amount = 240.0
        self.fmv_result = classify_variance(
            self.billed_amount, compute_fmv(self.base_rate, self.modifier)
        )

        # Tab 2: PII Scrubber state
        self.pii_input = "Patient SSN 123-45-6789 NPI 1234567893 contact test@example.org"
        self.pii_output = scrub_pii(self.pii_input, self.salt)

        # Tab 3: LMP State Ledger state
        self.state_file = self.workspace_dir / ".keystone_lmp_state.json"
        self.lmp_state = self._load_lmp_state()
        self.next_version = int(self.lmp_state.get("version", 0)) + 1
        self.lmp_payload_note = "PY2027 rate audit snapshot"
        self.lmp_last_msg = "Initialized LMP ledger"

    def _load_lmp_state(self) -> dict[str, Any]:
        if self.state_file.exists():
            try:
                loaded = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and "version" in loaded:
                    return loaded
            except json.JSONDecodeError:
                pass
        return {"version": 0, "prev_hash": "GENESIS", "chain_hash": "GENESIS", "payload": {}}

    def _save_lmp_state(self) -> None:
        lock_path = self.workspace_dir / ".keystone_lmp.lock"
        fd = acquire_lock(lock_path)
        try:
            atomic_write_text(
                self.state_file,
                json.dumps(self.lmp_state, indent=2, sort_keys=True) + "\n",
                mode=0o600,
            )
            self.status_msg = f"Saved LMP state to {self.state_file}"
        finally:
            release_lock(fd)

    def _prompt(self, label: str, initial: str) -> str:
        height, width = self.stdscr.getmaxyx()
        curses.echo()
        try:
            prompt_y = max(1, height - 2)
            self.stdscr.move(prompt_y, 0)
            self.stdscr.clrtoeol()
            prefix = f"{label} [{initial}]: "[: max(10, width - 20)]
            self.stdscr.addstr(prompt_y, 1, prefix)
            self.stdscr.refresh()
            raw = self.stdscr.getstr(prompt_y, len(prefix) + 1, max(10, width - len(prefix) - 4))
            val = raw.decode("utf-8", errors="replace").strip()
            return val if val else initial
        finally:
            curses.noecho()

    def _edit_active_tab(self) -> None:
        if self.tab_idx == 0:
            try:
                self.base_rate = float(self._prompt("MPFS Base Rate ($)", str(self.base_rate)))
                self.modifier = float(self._prompt("NPI Modifier", str(self.modifier)))
                self.billed_amount = float(self._prompt("Billed Amount ($)", str(self.billed_amount)))
                self.fmv_result = classify_variance(
                    self.billed_amount, compute_fmv(self.base_rate, self.modifier)
                )
                self.status_msg = f"FMV tier: {self.fmv_result['tier']} ({self.fmv_result['variance_pct']}%)"
            except ValueError:
                self.status_msg = "Invalid numeric input for FMV calculation."
        elif self.tab_idx == 1:
            self.pii_input = self._prompt("Raw text to scrub", self.pii_input)
            self.pii_output = scrub_pii(self.pii_input, self.salt)
            self.status_msg = "PII scrubbed with deterministic HMAC-SHA256."
        elif self.tab_idx == 2:
            try:
                self.next_version = int(self._prompt("Incoming version v_in", str(self.next_version)))
                self.lmp_payload_note = self._prompt("Payload note", self.lmp_payload_note)
                self.status_msg = f"Staged LMP v_in={self.next_version}; press [a] to apply."
            except ValueError:
                self.status_msg = "Version v_in must be an integer."

    def _run_active_action(self) -> None:
        if self.tab_idx == 0:
            fmv = compute_fmv(self.base_rate, self.modifier)
            self.fmv_result = classify_variance(self.billed_amount, fmv)
            self.status_msg = (
                f"FMV=${self.fmv_result['fmv']:.2f} vs Billed=${self.fmv_result['billed']:.2f} "
                f"-> {self.fmv_result['tier']}"
            )
        elif self.tab_idx == 1:
            self.pii_output = scrub_pii(self.pii_input, self.salt)
            self.status_msg = "Re-ran HMAC-SHA256 PII scrubber."
        elif self.tab_idx == 2:
            ok, msg, updated = apply_lmp_update(
                self.lmp_state,
                self.next_version,
                {"note": self.lmp_payload_note},
            )
            self.lmp_last_msg = msg
            if ok:
                self.lmp_state = updated
                self.next_version = int(self.lmp_state["version"]) + 1
            self.status_msg = msg
        elif self.tab_idx == 4:
            self.status_msg = "Refreshed workspace & Android arm64 build status."

    def _draw_line(self, y: int, text: str) -> None:
        height, width = self.stdscr.getmaxyx()
        if 0 <= y < height - 1 and width > 1:
            self.stdscr.addnstr(y, 1, text, width - 2)

    def draw(self) -> None:
        self.stdscr.erase()
        header = " | ".join(
            f"[{t}]" if idx == self.tab_idx else f" {t} "
            for idx, t in enumerate(self.TABS)
        )
        self._draw_line(0, header)
        self._draw_line(1, "-" * 78)

        if self.tab_idx == 0:
            r = self.fmv_result
            self._draw_line(3, "Forensic Pricing Auditor — FMV = Base * Modifier (45 CFR § 149 / NSA)")
            self._draw_line(4, f"MPFS Base Rate: ${self.base_rate:.2f} | NPI Modifier: {self.modifier:.4f}")
            self._draw_line(5, f"Computed FMV:   ${r['fmv']:.2f} | Billed Amount: ${r['billed']:.2f}")
            self._draw_line(6, f"Variance:       {r['variance_pct']}% | Risk Tier: {r['tier']}")
            self._draw_line(8, "Thresholds: Pass (<15%) | Potential Audit (15%-40%) | Critical Overcharge (>40%)")
        elif self.tab_idx == 1:
            self._draw_line(3, "Local-First PII Scrubber (HMAC-SHA256 Pseudonymization)")
            self._draw_line(4, f"Input:   {self.pii_input}")
            self._draw_line(6, f"Scrubbed:{self.pii_output}")
        elif self.tab_idx == 2:
            self._draw_line(3, "Layered Memory Protocol (LMP) — Strict Ordering Rule: v_in > v_t")
            self._draw_line(4, f"Current Version (v_t): {self.lmp_state.get('version', 0)}")
            self._draw_line(5, f"Chain Hash:            {str(self.lmp_state.get('chain_hash', 'GENESIS'))[:24]}...")
            self._draw_line(6, f"Staged v_in:           {self.next_version} | Note: {self.lmp_payload_note}")
            self._draw_line(8, f"Last Transition:       {self.lmp_last_msg}")
        elif self.tab_idx == 3:
            m = PY2027_METRICS
            self._draw_line(3, "Pennsylvania PY2027 Market Rate & Pennie Audit Snapshot")
            self._draw_line(
                4,
                f"Individual: {m['individual_approved_pct']}% approved (req {m['individual_requested_pct']}%)",
            )
            self._draw_line(
                5,
                f"Small Group: {m['small_group_approved_pct']}% approved (req {m['small_group_requested_pct']}%)",
            )
            self._draw_line(
                6,
                f"Denied Increases: ${m['denied_increases_usd']:,} | Pennie: {m['pennie_sep_2026']:,} (peak {m['pennie_peak_2025']:,})",
            )
            self._draw_line(
                7,
                f"2027 OOP Max: ${m['oop_max_self_only_2027']:,} self-only / ${m['oop_max_family_2027']:,} family",
            )
            y = 9
            for carrier, rates in m["carriers"].items():
                req_str = f"req {rates['requested_pct']}%" if "requested_pct" in rates else "approved only"
                self._draw_line(y, f"  - {carrier}: {rates['approved_pct']}% approved ({req_str})")
                y += 1
        elif self.tab_idx == 4:
            ws = inspect_workspace(self.workspace_dir)
            self._draw_line(3, f"Workspace: {ws['workspace']}")
            self._draw_line(4, f"Build Gate: {ws['workerd_status']}")
            y = 6
            for repo in ws["repos"][:10]:
                self._draw_line(
                    y,
                    f"  - {repo['name']}: git={repo['has_git']} | MANIFEST.sha256 lines={repo['manifest_lines']}",
                )
                y += 1

        height, _ = self.stdscr.getmaxyx()
        self._draw_line(height - 1, self.status_msg)
        self.stdscr.refresh()

    def run(self) -> None:
        curses.curs_set(0)
        self.stdscr.keypad(True)
        while True:
            self.draw()
            key = self.stdscr.getch()
            if key in (ord("q"), ord("Q")):
                break
            if key == ord("\t"):
                self.tab_idx = (self.tab_idx + 1) % len(self.TABS)
            elif ord("1") <= key <= ord("5"):
                self.tab_idx = key - ord("1")
            elif key in (ord("e"), ord("E")):
                self._edit_active_tab()
            elif key in (ord("a"), ord("A"), 10, 13):
                self._run_active_action()
            elif key in (ord("s"), ord("S")):
                self._save_lmp_state()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Keystone Health Forensic Navigator Termux TUI"
    )
    parser.add_argument(
        "--workspace",
        default=str(Path.home() / "pa_health_repos"),
        help="Path to PA health repositories workspace (default: ~/pa_health_repos)",
    )
    parser.add_argument(
        "--salt",
        default=os.environ.get("KEYSTONE_PII_SALT", "keystone-local-salt"),
        help="HMAC-SHA256 salt for PII pseudonymization",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print non-interactive summary report and exit",
    )
    args = parser.parse_args()

    workspace_dir = Path(args.workspace)
    if args.summary:
        print(render_summary_report(workspace_dir))
        return

    curses.wrapper(lambda stdscr: ForensicTUI(stdscr, workspace_dir, args.salt).run())


if __name__ == "__main__":
    main()
