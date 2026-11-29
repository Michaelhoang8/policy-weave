"""Exact local helper identity, independent of the machine-specific executable."""

import hashlib
from pathlib import Path

from .contract import digest, parse

ROOT = Path(__file__).resolve().parents[1]


def source_identity():
    files = [ROOT / "go.mod", ROOT / "go.sum"]
    files += [
        path
        for directory in ["internal", "cmd"]
        for path in (ROOT / directory).rglob("*")
        if path.suffix in {".go", ".rego"} and not path.name.endswith("_test.go")
    ]
    hashes = {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(
            path.read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for path in sorted(files)
    }
    return {"files": hashes, "sha256": digest(hashes)}


def verify_binary(binary):
    manifest = parse((ROOT / ".runtime/build.json").read_bytes())
    source = source_identity()
    if manifest.get("source") != source:
        raise ValueError("Go/module source changed since the helper was built.")
    if hashlib.sha256(binary.read_bytes()).hexdigest() != manifest.get("binary_sha256"):
        raise ValueError("Local evaluator binary hash differs from its build record.")
    return source["sha256"]
