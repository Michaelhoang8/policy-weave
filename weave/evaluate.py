"""Execute the pinned evaluator, bind evidence, and apply scoped review exceptions."""

import hashlib
import os
import subprocess
import threading
from datetime import timedelta
from pathlib import Path

from . import contract, plan
from .build import verify_binary

ROOT = Path(__file__).resolve().parents[1]
SLOTS = threading.BoundedSemaphore(2)
PACK_FILES = [
    "internal/engine/guardrails.rego",
    "internal/engine/contract.go",
    "internal/engine/network.go",
    "internal/engine/engine.go",
    "cmd/policy-eval/main.go",
    "weave/plan.py",
    "weave/contract.py",
    "weave/evaluate.py",
    "weave/build.py",
    "go.mod",
    "go.sum",
]


class Unavailable(RuntimeError):
    pass


def pack_identity():
    files = {
        name: hashlib.sha256(
            (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for name in PACK_FILES
    }
    return {
        "version": "guardrails/v1",
        "opa": "v1.23.0",
        "files": files,
        "sha256": contract.digest(files),
    }


# A running interpreter must not label already-imported code with newer disk
# bytes. Source edits require a process restart before another evaluation.
LOADED_PACK = pack_identity()


def binary_path():
    return ROOT / ".runtime" / ("policy-eval.exe" if os.name == "nt" else "policy-eval")


def execute(facts):
    binary = binary_path()
    if not binary.is_file():
        raise Unavailable("Build the local OPA helper with scripts/bootstrap.py first.")
    try:
        fingerprint = verify_binary(binary)
    except (OSError, ValueError) as error:
        raise Unavailable(
            "Evaluator build/source integrity failed; rebuild with scripts/bootstrap.py."
        ) from error
    if not SLOTS.acquire(blocking=False):
        raise Unavailable("Both local evaluator slots are busy; retry shortly.")
    try:
        result = subprocess.run(
            [str(binary)],
            input=contract.canonical(facts),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            cwd=ROOT,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as error:
        raise Unavailable(
            "The local evaluator did not complete within its deadline."
        ) from error
    finally:
        SLOTS.release()
    if result.returncode:
        raise Unavailable(
            "The local evaluator rejected the fact contract; inspect the CLI locally."
        )
    output = contract.parse(result.stdout, 1_500_000)
    contract.exact(
        output,
        ["engine", "opa_version", "source_sha256", "build_fingerprint", "result"],
        "Evaluator output",
    )
    expected = hashlib.sha256(
        (ROOT / "internal/engine/guardrails.rego").read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()
    if (
        output["engine"] != "opa-rego"
        or output["opa_version"] != "v1.23.0"
        or output["source_sha256"] != expected
        or output["build_fingerprint"] != fingerprint
    ):
        raise Unavailable(
            "Evaluator/source identity differs; rebuild the pinned helper."
        )
    try:
        if verify_binary(binary) != fingerprint:
            raise ValueError("Build changed during evaluation.")
    except (OSError, ValueError) as error:
        raise Unavailable(
            "Evaluator inputs changed during execution; retry after rebuilding."
        ) from error
    contract.exact(output["result"], ["findings"], "Evaluator result")
    findings = output["result"]["findings"]
    if not isinstance(findings, list) or len(findings) > 30000:
        raise Unavailable("Evaluator returned an invalid findings collection.")
    addresses = {item["address"] for item in facts["resources"]}
    for finding in findings:
        contract.exact(
            finding,
            ["rule", "resource", "statement", "field", "message", "severity"],
            "Finding",
        )
        if (
            finding["rule"] not in contract.RULES
            or finding["resource"] not in addresses
            or type(finding["statement"]) is not int
        ):
            raise Unavailable("Evaluator returned an unbound finding.")
    return output


def validate_exceptions(exceptions):
    if not isinstance(exceptions, list) or len(exceptions) > 30:
        raise ValueError("Provide at most 30 scoped exceptions.")
    seen = set()
    for item in exceptions:
        contract.exact(
            item,
            [
                "rule",
                "resource",
                "resource_sha256",
                "context_sha256",
                "reason",
                "owner",
                "expires_at",
            ],
            "Exception",
        )
        if not isinstance(item["rule"], str) or item["rule"] not in contract.RULES:
            raise ValueError("Unknown exception rule.")
        contract.text(item["resource"], 300)
        contract.text(item["reason"], 1000)
        contract.text(item["owner"], 100)
        for key in ["resource_sha256", "context_sha256"]:
            value = item[key]
            if (
                not isinstance(value, str)
                or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                raise ValueError("Exception hashes must be lowercase SHA-256 values.")
        contract.instant(item["expires_at"])
        identity = (item["rule"], item["resource"])
        if identity in seen:
            raise ValueError("Duplicate exception rule/resource pair.")
        seen.add(identity)


def review(raw, selected=None, configured=None, exceptions=None, now=None):
    selected = contract.controls(
        dict.fromkeys(contract.RULES, True) if selected is None else selected
    )
    configured = contract.scope(
        contract.DEFAULT_SCOPE if configured is None else configured
    )
    exceptions = [] if exceptions is None else exceptions
    validate_exceptions(exceptions)
    as_of = now or contract.utc_now()
    clock = contract.instant(as_of)
    normalized = plan.normalize(raw)
    pack = pack_identity()
    if pack != LOADED_PACK:
        raise Unavailable(
            "Review source changed after startup; restart the local service."
        )
    context_hash = contract.digest(
        {"pack_sha256": pack["sha256"], "controls": selected, "scope": configured}
    )
    facts = {
        "schema": "policy-weave-facts/v1",
        "resources": [
            {key: value for key, value in item.items() if key != "hash"}
            for item in normalized["resources"]
        ],
        "controls": selected,
        "scope": configured,
    }
    native = execute(facts)
    if pack_identity() != pack:
        raise Unavailable(
            "Review source changed during evaluation; restart the service."
        )
    by_address = {item["address"]: item for item in normalized["resources"]}
    pointers = {
        item["address"]: item["source_pointer"] for item in normalized["projection"]
    }
    object_statement = {
        item["address"]: item.get("statement_is_object", False)
        for item in normalized["projection"]
    }
    exception_states = []
    for item in exceptions:
        resource = by_address.get(item["resource"])
        expiry = contract.instant(item["expires_at"])
        state = "valid"
        if expiry <= clock:
            state = "expired"
        elif expiry > clock + timedelta(days=7):
            state = "beyond-seven-day-window"
        elif resource is None or item["resource_sha256"] != resource["hash"]:
            state = "resource-changed"
        elif item["context_sha256"] != context_hash:
            state = "controls-or-pack-changed"
        exception_states.append({**item, "state": state})
    active = {
        (item["rule"], item["resource"]): item
        for item in exception_states
        if item["state"] == "valid"
    }
    findings = []
    for finding in native["result"]["findings"]:
        finding = dict(finding)
        address = finding["resource"]
        finding["id"] = contract.digest(
            {key: finding[key] for key in ["rule", "resource", "statement", "field"]}
        )[:20]
        finding["resource_sha256"] = by_address[address]["hash"]
        finding["source_pointer"] = pointers[address]
        if finding["statement"] >= 0:
            field = (
                "assume_role_policy"
                if by_address[address]["type"] == "aws_iam_role"
                else "policy"
            )
            finding["source_pointer"] += "/" + field
            finding["policy_pointer"] = (
                "/Statement"
                if object_statement[address]
                else "/Statement/" + str(finding["statement"])
            )
        finding["disposition"] = (
            "exception" if (finding["rule"], address) in active else "blocking"
        )
        findings.append(finding)
    findings.sort(key=lambda item: (item["resource"], item["rule"], item["statement"]))
    gaps = normalized["gaps"] + [
        {
            "resource": "control-pack",
            "field": rule,
            "reason": "Control deliberately disabled; no complete-pack pass is asserted.",
        }
        for rule, enabled in selected.items()
        if not enabled
    ]
    blockers = sum(item["disposition"] == "blocking" for item in findings)
    status = (
        "blocked"
        if blockers
        else "review-required"
        if gaps
        else "accepted-with-exceptions"
        if findings
        else "clear-under-profile"
    )
    return {
        "schema": "policy-weave-review/v1",
        "as_of": as_of,
        "status": status,
        "guardrail_pass": not findings,
        "complete_for_profile": not gaps,
        "raw_sha256": normalized["raw_sha256"],
        "pack": pack,
        "context_sha256": context_hash,
        "controls": selected,
        "scope": configured,
        "findings": findings,
        "gaps": gaps,
        "exceptions": exception_states,
        "ignored": normalized["ignored"],
        "projection": normalized["projection"],
        "resource_hashes": {key: value["hash"] for key, value in by_address.items()},
        "counts": {
            "resources": normalized["resource_count"],
            "evaluated": len(by_address),
            "findings": len(findings),
            "blocking": blockers,
            "gaps": len(gaps),
        },
        "engine": {
            "name": native["engine"],
            "version": native["opa_version"],
            "rego_sha256": native["source_sha256"],
            "build_fingerprint": native["build_fingerprint"],
        },
    }


def compare(left, right):
    """Compare evaluated candidate findings, not claims about deployed state."""
    a = {item["id"]: item for item in left["findings"]}
    b = {item["id"]: item for item in right["findings"]}
    return {
        "removed": [a[key] for key in sorted(a.keys() - b.keys())],
        "added": [b[key] for key in sorted(b.keys() - a.keys())],
        "retained": [b[key] for key in sorted(a.keys() & b.keys())],
        "left_gaps": len(left["gaps"]),
        "right_gaps": len(right["gaps"]),
    }
