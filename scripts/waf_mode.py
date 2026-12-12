"""Đổi chế độ WAF và kiểm tra Docker Compose trên Windows, Linux hoặc macOS."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[1]
MAC_DOCKER = Path("/Applications/Docker.app/Contents/Resources/bin/docker")
MODES = {"detect": "DetectionOnly", "block": "On"}


def update_mode(path: Path, mode: str) -> None:
    original = path.read_bytes() if path.exists() else b""
    replacement = f"WAF_MODE={mode}".encode()
    updated, changed = re.subn(rb"(?m)^WAF_MODE=[^\r\n]*", replacement, original)
    if not changed:
        newline = b"\r\n" if b"\r\n" in original else b"\n"
        separator = newline if original and not original.endswith(b"\n") else b""
        updated = original + separator + replacement + newline
    if updated == original:
        return
    with NamedTemporaryFile(dir=path.parent, delete=False) as file:
        file.write(updated)
        temporary = Path(file.name)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="status", choices=[*MODES, "status", "clear-logs"])
    args = parser.parse_args()
    if args.action == "clear-logs":
        for name in ("modsec_audit.json", "access.log", "error.log"):
            (ROOT / "logs" / "waf" / name).write_bytes(b"")
        print("Đã xóa nội dung log WAF.")
        return 0
    docker = shutil.which("docker") or (str(MAC_DOCKER) if MAC_DOCKER.is_file() else None)
    if not docker:
        parser.exit(1, "Không tìm thấy Docker CLI.\n")
    compose = [docker, "compose"]
    try:
        if args.action in MODES:
            update_mode(ROOT / ".env", MODES[args.action])
            subprocess.run([*compose, "up", "-d", "--wait", "--wait-timeout", "45", "waf"], cwd=ROOT, check=True)
        result = subprocess.run([*compose, "exec", "-T", "waf", "printenv", "MODSEC_RULE_ENGINE",
                                 "BLOCKING_PARANOIA", "ANOMALY_INBOUND"], cwd=ROOT, check=True,
                                text=True, stdout=subprocess.PIPE)
    except subprocess.CalledProcessError as exc:
        return exc.returncode
    mode, level, threshold = result.stdout.splitlines()
    print(f"Chế độ WAF: {mode} | Paranoia Level: {level} | Ngưỡng inbound: {threshold}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
