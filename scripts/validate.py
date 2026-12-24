"""Run local checks and retain an honest command/result/source record."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default=shutil.which("go"))
    parser.add_argument("--ruff", default=shutil.which("ruff"))
    args = parser.parse_args()
    if not args.go or not args.ruff:
        raise SystemExit("Go and Ruff must be on PATH or supplied with --go/--ruff.")
    npm = shutil.which("npm.cmd") or shutil.which("npm")
    logs = ROOT / ".runtime/validation"
    logs.mkdir(parents=True, exist_ok=True)
    checks = [
        (
            "python-tests",
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
            ROOT,
        ),
        ("go-tests", [args.go, "test", "-count=1", "./..."], ROOT),
        ("sources", [sys.executable, "scripts/verify_sources.py"], ROOT),
        ("independent-rules", [sys.executable, "scripts/verify_rules.py"], ROOT),
        (
            "python-style",
            [
                args.ruff,
                "check",
                "weave",
                "scripts",
                "tests/test_plan_review.py",
                "tests/test_review_service.py",
                "tests/test_build_contract.py",
            ],
            ROOT,
        ),
        ("legacy-syntax", [npm, "run", "check"], ROOT),
        ("typescript-svelte", [npm, "run", "check"], ROOT / "web"),
        ("production-bundle", [npm, "run", "build"], ROOT / "web"),
    ]
    results = []
    for name, command, directory in checks:
        start = time.monotonic()
        result = subprocess.run(
            command,
            cwd=directory,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=180,
            check=False,
        )
        (logs / (name + ".log")).write_bytes(result.stdout)
        results.append(
            {
                "name": name,
                "command": [Path(command[0]).name, *command[1:]],
                "cwd": directory.relative_to(ROOT).as_posix(),
                "returncode": result.returncode,
                "seconds": round(time.monotonic() - start, 3),
                "output_sha256": hashlib.sha256(result.stdout).hexdigest(),
                "output_tail": result.stdout.decode("utf-8", errors="replace")[-1600:],
            }
        )
        print(f"{name}: {'passed' if result.returncode == 0 else 'FAILED'}", flush=True)
        if result.returncode:
            print(result.stdout.decode("utf-8", errors="replace"))
            break
    paths = ["weave", "internal", "cmd", "tests", "scripts", "web/src"]
    hashes = {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(
            path.read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for directory in paths
        for path in sorted((ROOT / directory).rglob("*"))
        if path.is_file()
        and path.suffix in {".py", ".go", ".rego", ".ts", ".svelte", ".css"}
        and "__pycache__" not in path.parts
    }
    report = {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "status": "passed"
        if len(results) == len(checks)
        and all(item["returncode"] == 0 for item in results)
        else "failed",
        "browser_scope": "Actual browser evidence is separately recorded in a local browser and hosted CI; this command does not run a browser.",
        "checks": results,
        "source_sha256": hashes,
    }
    (ROOT / "evidence").mkdir(exist_ok=True)
    (ROOT / "evidence/local-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    if report["status"] != "passed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
