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
import subprocess
import sys
import tempfile
import time
from typing import Any

# Statutory thresholds and PY2027 PA marketplace reference metrics
FMV_PASS_MAX_PCT = 15.0
FMV_CRITICAL_MIN_PCT = 40.0
DEFAULT_STALE_DAYS = 180
SALT_FILENAME = ".keystone.salt"

COLOR_PAIR_PASS = 1
COLOR_PAIR_AUDIT = 2
COLOR_PAIR_CRITICAL = 3
COLOR_PAIR_HEADER = 4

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
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MD_KV_RE = re.compile(r"^\s*[-*#|\s]*([A-Za-z0-9_ -]{2,40})\s*[:|]\s*\$?([0-9]+(?:\.[0-9]+)?)\s*\|?\s*$")

FMV_KEYS = ("fmv", "fmv_amount", "fair_market_value", "allowed_amount")
BASE_RATE_KEYS = ("base_rate", "mpfs_base_rate")
MODIFIER_KEYS = ("modifier", "npi_modifier")
BILLED_KEYS = ("billed_amount", "billed", "actual_rate", "actual_amount", "charged_amount")
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}
TIER_PRIORITY = {
    "CRITICAL_OVERCHARGE": 0,
    "POTENTIAL_AUDIT": 1,
    "PASS": 2,
    "INVALID_FMV": 3,
}


class SaltManager:
    """Resolves PII HMAC salt from a 0600 vault file, environment variable, or fail-closed exit."""

    ENV_VAR = "KEYSTONE_PII_SALT"

    @classmethod
    def salt_path_for(cls, workspace_dir: Path) -> Path:
        workspace_salt = workspace_dir / SALT_FILENAME
        if workspace_salt.exists():
            return workspace_salt
        return Path.home() / SALT_FILENAME

    @classmethod
    def get_salt(
        cls,
        workspace_dir: Path | None = None,
        explicit_salt: str | None = None,
        require_vault: bool = False,
    ) -> str:
        candidates: list[Path] = []
        if workspace_dir is not None:
            candidates.append(workspace_dir / SALT_FILENAME)
        home_salt = Path.home() / SALT_FILENAME
        if home_salt not in candidates:
            candidates.append(home_salt)
        for path in candidates:
            if path.exists():
                value = path.read_text(encoding="utf-8").strip()
                if value:
                    return value

        if require_vault:
            print("CRITICAL ERROR: No secure salt found!", file=sys.stderr)
            print(
                f"Run 'python3 setup_salt.py' or set {cls.ENV_VAR}.",
                file=sys.stderr,
            )
            sys.exit(1)

        if explicit_salt:
            return explicit_salt
        env_salt = os.environ.get(cls.ENV_VAR, "").strip()
        if env_salt:
            return env_salt

        return "keystone-local-salt"


def resolve_salt(
    workspace_dir: Path,
    explicit_salt: str | None = None,
    require_vault: bool = False,
) -> str:
    """Compatibility wrapper around SaltManager.get_salt."""
    return SaltManager.get_salt(
        workspace_dir=workspace_dir,
        explicit_salt=explicit_salt,
        require_vault=require_vault,
    )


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
            "diff": round(billed_amount - fmv_amount, 2),
            "variance_pct": 0.0,
            "tier": "INVALID_FMV",
        }
    diff = billed_amount - fmv_amount
    variance_pct = round((diff / fmv_amount) * 100.0, 2)
    if variance_pct < FMV_PASS_MAX_PCT:
        tier = "PASS"
    elif variance_pct <= FMV_CRITICAL_MIN_PCT:
        tier = "POTENTIAL_AUDIT"
    else:
        tier = "CRITICAL_OVERCHARGE"
    return {
        "fmv": round(fmv_amount, 2),
        "billed": round(billed_amount, 2),
        "diff": round(diff, 2),
        "variance_pct": variance_pct,
        "tier": tier,
    }


def _to_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        cleaned = val.strip().lstrip("$").replace(",", "")
        if not cleaned:
            return None
        try:
            return float(cleaned)
        except ValueError:
            return None
    return None


def _extract_from_mapping(mapping: dict[str, Any], source_label: str) -> list[dict[str, Any]]:
    lowered = {str(k).strip().lower().replace(" ", "_"): v for k, v in mapping.items()}
    fmv_val: float | None = None
    for key in FMV_KEYS:
        parsed = _to_float(lowered.get(key))
        if parsed is not None and parsed > 0:
            fmv_val = parsed
            break

    if fmv_val is None:
        base_val: float | None = None
        for key in BASE_RATE_KEYS:
            parsed = _to_float(lowered.get(key))
            if parsed is not None and parsed > 0:
                base_val = parsed
                break
        if base_val is not None:
            mod_val = 1.0
            for key in MODIFIER_KEYS:
                parsed_mod = _to_float(lowered.get(key))
                if parsed_mod is not None and parsed_mod > 0:
                    mod_val = parsed_mod
                    break
            fmv_val = compute_fmv(base_val, mod_val)

    billed_val: float | None = None
    for key in BILLED_KEYS:
        parsed = _to_float(lowered.get(key))
        if parsed is not None and parsed >= 0:
            billed_val = parsed
            break

    findings: list[dict[str, Any]] = []
    if fmv_val is not None and fmv_val > 0 and billed_val is not None:
        v = classify_variance(billed_val, fmv_val)
        record_id = str(mapping.get("code") or mapping.get("cpt") or mapping.get("id") or source_label)
        findings.append(
            {
                "source": source_label,
                "record_id": record_id,
                "fmv": v["fmv"],
                "billed": v["billed"],
                "variance_pct": v["variance_pct"],
                "tier": v["tier"],
            }
        )

    for nested_val in mapping.values():
        if isinstance(nested_val, dict):
            findings.extend(_extract_from_mapping(nested_val, source_label))
        elif isinstance(nested_val, list):
            for item in nested_val:
                if isinstance(item, dict):
                    findings.extend(_extract_from_mapping(item, source_label))

    return findings


def extract_rate_findings(file_path: Path, workspace_dir: Path) -> list[dict[str, Any]]:
    """Extract FMV and billed/actual rate pairs from a .json or .md file and classify variance."""
    try:
        if file_path.stat().st_size > 2_000_000:
            return []
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    rel_label = str(file_path.relative_to(workspace_dir)) if file_path.is_relative_to(workspace_dir) else file_path.name
    suffix = file_path.suffix.lower()

    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return _extract_from_mapping(data, rel_label)
        if isinstance(data, list):
            out: list[dict[str, Any]] = []
            for item in data:
                if isinstance(item, dict):
                    out.extend(_extract_from_mapping(item, rel_label))
            return out
        return []

    if suffix == ".md":
        kv: dict[str, Any] = {}
        for line in text.splitlines():
            match = MD_KV_RE.match(line)
            if match:
                norm_key = match.group(1).strip().lower().replace(" ", "_")
                parsed_num = _to_float(match.group(2))
                if parsed_num is not None and norm_key not in kv:
                    kv[norm_key] = parsed_num
        return _extract_from_mapping(kv, rel_label) if kv else []

    return []


def scan_workspace_rates(workspace_dir: Path, max_files: int = 200) -> list[dict[str, Any]]:
    """Crawl workspace .json and .md files for rate pairs and return variance findings sorted by risk."""
    if not workspace_dir.exists() or not workspace_dir.is_dir():
        return []

    findings: list[dict[str, Any]] = []
    scanned = 0

    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for fname in sorted(files):
            if fname.startswith("."):
                continue
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in {".json", ".md"}:
                continue
            findings.extend(extract_rate_findings(fpath, workspace_dir))
            scanned += 1
            if scanned >= max_files:
                break
        if scanned >= max_files:
            break

    findings.sort(
        key=lambda item: (
            TIER_PRIORITY.get(str(item.get("tier", "")), 99),
            -abs(float(item.get("variance_pct", 0.0))),
            str(item.get("source", "")),
        )
    )
    return findings


def variance_color_attr(tier: str, colors_enabled: bool = True) -> int:
    """Map FMV risk tier to curses color/style attributes."""
    if not colors_enabled:
        return curses.A_BOLD if tier == "CRITICAL_OVERCHARGE" else curses.A_NORMAL
    if tier == "CRITICAL_OVERCHARGE":
        return curses.color_pair(COLOR_PAIR_CRITICAL) | curses.A_BOLD
    if tier == "POTENTIAL_AUDIT":
        return curses.color_pair(COLOR_PAIR_AUDIT) | curses.A_BOLD
    if tier == "PASS":
        return curses.color_pair(COLOR_PAIR_PASS)
    return curses.A_NORMAL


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


def _file_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def audit_manifest(repo_dir: Path) -> dict[str, int]:
    """Audit MANIFEST.sha256 entries inside repo_dir against files on disk."""
    manifest = repo_dir / "MANIFEST.sha256"
    if not manifest.exists() or not manifest.is_file():
        return {"lines": 0, "verified": 0, "issues": 0}

    raw_lines = manifest.read_text(encoding="utf-8", errors="replace").splitlines()
    verified = 0
    issues = 0
    for line in raw_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "  " in stripped:
            expected_hash, rel_path = stripped.split("  ", 1)
        else:
            parts = stripped.split(None, 1)
            if len(parts) != 2:
                issues += 1
                continue
            expected_hash, rel_path = parts[0], parts[1]

        expected_hash = expected_hash.strip().lower()
        rel_path = rel_path.strip()
        if not SHA256_HEX_RE.match(expected_hash) or not rel_path:
            issues += 1
            continue

        target = repo_dir / rel_path
        if not target.exists() or not target.is_file():
            issues += 1
            continue

        try:
            actual_hash = _file_sha256(target)
        except OSError:
            issues += 1
            continue

        if actual_hash != expected_hash:
            issues += 1
        else:
            verified += 1

    return {"lines": len(raw_lines), "verified": verified, "issues": issues}


def _inspect_git_repo(repo_dir: Path) -> tuple[bool, str, bool]:
    has_git = (repo_dir / ".git").exists()
    if not has_git:
        return False, "none", False

    branch = "detached"
    dirty = False
    try:
        branch_res = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if branch_res.returncode == 0 and branch_res.stdout.strip():
            branch = branch_res.stdout.strip()

        status_res = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if status_res.returncode == 0:
            dirty = bool(status_res.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass

    return True, branch, dirty


def extract_finding_context(file_path: Path, record_id: str, salt: str, max_chars: int = 120) -> str:
    """Return a PII-scrubbed single-line context snippet for record_id in file_path."""
    try:
        if not file_path.exists() or not file_path.is_file() or file_path.stat().st_size > 2_000_000:
            return "context unavailable"
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "context unavailable"

    strong_keys = ("billed_amount", "actual_rate", "billed", "ssn", "email", "@")
    fallback_keys = ("fmv", "base_rate")

    anchor_idx = next(
        (i for i, line in enumerate(lines) if record_id and record_id in line),
        None,
    )

    if anchor_idx is not None:
        window = lines[anchor_idx + 1 : anchor_idx + 8]
        start_line_no = anchor_idx + 2
    else:
        window = lines
        start_line_no = 1

    selected = next(
        ((i, line) for i, line in enumerate(window) if any(k in line.lower() for k in strong_keys)),
        None,
    )
    if selected is None:
        selected = next(
            ((i, line) for i, line in enumerate(window) if any(k in line.lower() for k in fallback_keys)),
            None,
        )

    if selected is not None:
        offset, line = selected
        context = f"L{start_line_no + offset}: {line.strip()}"
    elif anchor_idx is not None:
        context = f"L{anchor_idx + 1}: {lines[anchor_idx].strip()}"
    else:
        return "no matching line"

    scrubbed = scrub_pii(context, salt)
    return " ".join(scrubbed.split())[:max_chars]



def inspect_workspace(workspace_dir: Path) -> dict[str, Any]:
    """Inspect repo health, live manifest integrity, git status, and Android arm64 build gate."""
    repos: list[dict[str, Any]] = []
    if workspace_dir.exists() and workspace_dir.is_dir():
        for entry in sorted(workspace_dir.iterdir()):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            manifest_stats = audit_manifest(entry)
            has_git, git_branch, git_dirty = _inspect_git_repo(entry)
            repos.append(
                {
                    "name": entry.name,
                    "has_git": has_git,
                    "git_branch": git_branch,
                    "git_dirty": git_dirty,
                    "manifest_lines": manifest_stats["lines"],
                    "manifest_verified": manifest_stats["verified"],
                    "manifest_issues": manifest_stats["issues"],
                }
            )

    machine = os.uname().machine.lower()
    sysname = os.uname().sysname.lower()
    is_android_arm64 = "android" in sysname or (
        "aarch64" in machine and Path("/data/data/com.termux").exists()
    )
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
    rate_findings = scan_workspace_rates(workspace_dir)
    flagged = [f for f in rate_findings if f["tier"] in {"CRITICAL_OVERCHARGE", "POTENTIAL_AUDIT"}]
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
        f"Rate Findings: {len(rate_findings)} scanned ({len(flagged)} flagged)",
    ]
    for repo in ws["repos"]:
        dirty_tag = "*" if repo.get("git_dirty") else ""
        branch_info = f"{repo.get('git_branch', 'none')}{dirty_tag}" if repo["has_git"] else "no-git"
        lines.append(
            f"  - {repo['name']}: git={branch_info} "
            f"manifest_lines={repo['manifest_lines']} "
            f"verified={repo['manifest_verified']} issues={repo['manifest_issues']}"
        )
    for item in flagged[:5]:
        lines.append(
            f"  [FLAG] {item['source']} ({item['record_id']}): "
            f"FMV=${item['fmv']:.2f} Billed=${item['billed']:.2f} "
            f"var={item['variance_pct']}% tier={item['tier']}"
        )
    return "\n".join(lines)


def check_citations_synergy(workspace_dir: Path, auditor_script: Path | None = None) -> tuple[str, int]:
    """Run keystone-cit.py audit against workspace_dir; returns (message, status_code)."""
    script = auditor_script
    if script is None:
        local_candidate = workspace_dir / "keystone-citation-auditor" / "keystone-cit.py"
        sibling_candidate = workspace_dir.parent / "keystone-citation-auditor" / "keystone-cit.py"
        if local_candidate.exists():
            script = local_candidate
        elif sibling_candidate.exists():
            script = sibling_candidate
        else:
            return ("Citations: keystone-cit.py not found in workspace.", 2)

    if not script.exists():
        return ("Citations: keystone-cit.py not found.", 2)

    try:
        result = subprocess.run(
            [sys.executable, str(script), "audit", str(workspace_dir), "--style", "all"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (f"Citations: audit execution failed ({exc}).", 2)

    combined = f"{result.stdout}\n{result.stderr}".lower()
    if result.returncode == 0:
        return ("Citations: synchronized with ledger.", 0)
    if "orphan" in combined or "deadwood" in combined:
        return ("Citations: drift detected (orphans or deadwood).", 1)
    return (f"Citations: audit exit {result.returncode}.", 1)


class ForensicTUI:
    """Interactive curses TUI for Keystone Health Forensic Navigator."""

    TABS = [
        "1:FMV Audit",
        "2:PII Scrubber",
        "3:LMP State",
        "4:PY2027 Rates",
        "5:Repos & Audit",
    ]

    def __init__(self, stdscr: Any, workspace_dir: Path, salt: str) -> None:
        self.stdscr = stdscr
        self.workspace_dir = workspace_dir
        self.salt = salt
        self.tab_idx = 0
        self.colors_enabled = False
        self.citation_status: tuple[str, int] | None = None
        self.finding_idx = 0
        self.status_msg = "Keys: [1-5/Tab] Switch view | [e] Edit inputs | [a] Run action | [s] Save state | [q] Quit"
        self._init_colors()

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

    def _init_colors(self) -> None:
        if curses.has_colors():
            try:
                curses.start_color()
                curses.use_default_colors()
                curses.init_pair(COLOR_PAIR_PASS, curses.COLOR_GREEN, -1)
                curses.init_pair(COLOR_PAIR_AUDIT, curses.COLOR_YELLOW, -1)
                curses.init_pair(COLOR_PAIR_CRITICAL, curses.COLOR_RED, -1)
                curses.init_pair(COLOR_PAIR_HEADER, curses.COLOR_CYAN, -1)
                self.colors_enabled = True
            except curses.error:
                self.colors_enabled = False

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
            findings = scan_workspace_rates(self.workspace_dir)
            if findings:
                idx = self.finding_idx % len(findings)
                selected = findings[idx]
                fmv_val = float(selected["fmv"])
                billed_val = float(selected["billed"])
                self.base_rate = fmv_val
                self.modifier = 1.0
                self.billed_amount = billed_val
                self.fmv_result = classify_variance(self.billed_amount, compute_fmv(self.base_rate, self.modifier))
                self.tab_idx = 0
                self.status_msg = (
                    f"Loaded {selected['record_id']} ({selected['source']}) into FMV Audit -> {self.fmv_result['tier']}"
                )
            else:
                self.citation_status = check_citations_synergy(self.workspace_dir)
                self.status_msg = self.citation_status[0]

    def _draw_line(self, y: int, text: str, attr: int = curses.A_NORMAL) -> None:
        height, width = self.stdscr.getmaxyx()
        if 0 <= y < height - 1 and width > 1:
            self.stdscr.addnstr(y, 1, text, width - 2, attr)

    def draw(self) -> None:
        self.stdscr.erase()
        header_attr = curses.color_pair(COLOR_PAIR_HEADER) | curses.A_BOLD if self.colors_enabled else curses.A_BOLD
        header = " | ".join(
            f"[{t}]" if idx == self.tab_idx else f" {t} "
            for idx, t in enumerate(self.TABS)
        )
        self._draw_line(0, header, header_attr)
        self._draw_line(1, "-" * 78)

        if self.tab_idx == 0:
            r = self.fmv_result
            tier_attr = variance_color_attr(r["tier"], self.colors_enabled)
            self._draw_line(3, "Forensic Pricing Auditor — FMV = Base * Modifier (45 CFR § 149 / NSA)")
            self._draw_line(4, f"MPFS Base Rate: ${self.base_rate:.2f} | NPI Modifier: {self.modifier:.4f}")
            self._draw_line(5, f"Computed FMV:   ${r['fmv']:.2f} | Billed Amount: ${r['billed']:.2f}")
            self._draw_line(6, f"Variance:       {r['variance_pct']}% | Risk Tier: {r['tier']}", tier_attr)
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
            rate_findings = scan_workspace_rates(self.workspace_dir)
            flagged = [f for f in rate_findings if f["tier"] in {"CRITICAL_OVERCHARGE", "POTENTIAL_AUDIT"}]
            self._draw_line(3, f"Workspace: {ws['workspace']}")
            self._draw_line(4, f"Build Gate: {ws['workerd_status']} | Rate Pairs: {len(rate_findings)} ({len(flagged)} flagged)")
            cit_msg, cit_code = self.citation_status or ("Citations: press [a] to run audit.", -1)
            cit_attr = curses.A_NORMAL
            if self.colors_enabled:
                if cit_code == 0:
                    cit_attr = curses.color_pair(COLOR_PAIR_PASS)
                elif cit_code == 1:
                    cit_attr = curses.color_pair(COLOR_PAIR_AUDIT) | curses.A_BOLD
                elif cit_code == 2:
                    cit_attr = curses.color_pair(COLOR_PAIR_CRITICAL) | curses.A_BOLD
            self._draw_line(5, cit_msg, cit_attr)
            y = 7
            for repo in ws["repos"][:6]:
                branch_txt = repo.get("git_branch", "none") if repo["has_git"] else "no-git"
                self._draw_line(
                    y,
                    f"  - {repo['name']}: git={branch_txt} | ok={repo['manifest_verified']} err={repo['manifest_issues']}",
                )
                y += 1
            display_items = flagged if flagged else rate_findings
            if display_items:
                active_i = self.finding_idx % len(display_items)
                active_item = display_items[active_i]
                ctx_text = extract_finding_context(
                    self.workspace_dir / str(active_item["source"]),
                    str(active_item["record_id"]),
                    self.salt,
                )
                self._draw_line(
                    y,
                    f"  [n] Finding {active_i + 1}/{len(display_items)} [a->FMV]: {ctx_text}",
                )
                y += 1
            for item in display_items[:3]:
                item_attr = variance_color_attr(str(item["tier"]), self.colors_enabled)
                self._draw_line(
                    y,
                    f"  [!] {item['record_id']} ({item['source']}): FMV=${item['fmv']:.2f} vs ${item['billed']:.2f} ({item['variance_pct']}%)",
                    item_attr,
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
            elif key in (ord("n"), ord("N")) and self.tab_idx == 4:
                self.finding_idx += 1
                self.status_msg = f"Selected finding index {self.finding_idx} ([a] loads into FMV Audit)."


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
        default="",
        help="Optional HMAC-SHA256 salt override when not using .keystone.salt",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print non-interactive summary report and exit",
    )
    parser.add_argument(
        "--require-salt-vault",
        action="store_true",
        help="Fail closed if .keystone.salt is missing in --workspace",
    )
    args = parser.parse_args()

    workspace_dir = Path(args.workspace)
    salt = SaltManager.get_salt(
        workspace_dir=workspace_dir,
        explicit_salt=args.salt or None,
        require_vault=args.require_salt_vault,
    )
    if args.summary:
        print(render_summary_report(workspace_dir))
        return

    curses.wrapper(lambda stdscr: ForensicTUI(stdscr, workspace_dir, salt).run())


if __name__ == "__main__":
    main()
