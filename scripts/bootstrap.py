"""Build the pinned local OPA evaluator; no cloud configuration is read."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from weave.build import source_identity  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default=shutil.which("go"))
    args = parser.parse_args()
    if not args.go:
        raise SystemExit("Install Go 1.27.4 or pass --go with its executable path.")
    version = subprocess.check_output([args.go, "version"], text=True).strip()
    if "go1.27.4 " not in version:
        raise SystemExit("This reproducibility profile pins Go 1.27.4.")
    runtime = ROOT / ".runtime"
    runtime.mkdir(exist_ok=True)
    subprocess.run([args.go, "mod", "verify"], cwd=ROOT, check=True)
    identity = source_identity()
    name = "policy-eval.exe" if os.name == "nt" else "policy-eval"
    staging = runtime / ("next-" + name)
    target = runtime / name
    flags = (
        "-X github.com/Michaelhoang8/policy-weave/internal/engine.BuildFingerprint="
        + identity["sha256"]
    )
    subprocess.run(
        [
            args.go,
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags=" + flags,
            "-o",
            str(staging),
            "./cmd/policy-eval",
        ],
        cwd=ROOT,
        check=True,
        timeout=240,
    )
    if source_identity() != identity:
        raise SystemExit(
            "Build inputs changed while compiling. Retry after source edits stop."
        )
    manifest = {
        "go_version": version,
        "source": identity,
        "binary_sha256": hashlib.sha256(staging.read_bytes()).hexdigest(),
        "binary": name,
    }
    os.replace(staging, target)
    pending = runtime / "build.next.json"
    pending.write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    os.replace(pending, runtime / "build.json")
    print(json.dumps({"built": name, "source_sha256": identity["sha256"]}))


if __name__ == "__main__":
    main()
