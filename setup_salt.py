#!/usr/bin/env python3
"""Provision a 0600 .keystone.salt file in the target workspace."""

import argparse
import os
from pathlib import Path
import secrets
import sys
import tempfile


def provision_salt(workspace_dir: Path, force: bool = False) -> Path:
    workspace_dir.mkdir(parents=True, exist_ok=True)
    salt_path = workspace_dir / ".keystone.salt"
    if salt_path.exists() and not force:
        print(f"Salt already exists at {salt_path} (use --force to rotate).")
        return salt_path

    token = secrets.token_hex(32)
    fd, tmp_name = tempfile.mkstemp(prefix=".keystone.salt.", dir=str(workspace_dir))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, salt_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    print(f"Provisioned {salt_path} with mode 0600.")
    return salt_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision .keystone.salt file")
    parser.add_argument(
        "--workspace",
        default=str(Path.home() / "pa_health_repos"),
        help="Workspace directory for .keystone.salt",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing .keystone.salt",
    )
    args = parser.parse_args()
    provision_salt(Path(args.workspace), force=args.force)


if __name__ == "__main__":
    try:
        main()
    except OSError as exc:
        print(f"CRITICAL: Failed to write salt file: {exc}", file=sys.stderr)
        sys.exit(1)
