"""Independently reconcile an actual downloaded fixture receipt and local SQLite row."""

import argparse
import hashlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path

from verify_rules import expected, reconstruct_fixture

ROOT = Path(__file__).resolve().parents[1]


def canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--db", type=Path, default=ROOT / ".runtime/review.sqlite3")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "evidence/browser-receipt-verification.json",
    )
    args = parser.parse_args()
    raw = args.file.read_bytes()
    receipt = json.loads(raw)
    assert digest(receipt["payload"]) == receipt["sha256"]
    connection = sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        row = connection.execute(
            "SELECT payload,payload_hash,created_at FROM receipts WHERE revision=?",
            (receipt["revision"],),
        ).fetchone()
        assert row is not None
        assert json.loads(row[0]) == receipt["payload"]
        assert row[1] == receipt["sha256"] and row[2] == receipt["created_at"]
    finally:
        connection.close()
    report = receipt["payload"]["review"]
    source_name = next(
        (
            name
            for name in ["baseline", "hardened"]
            if hashlib.sha256(
                (ROOT / f"fixtures/plans/{name}.json").read_bytes()
            ).hexdigest()
            == report["raw_sha256"]
        ),
        None,
    )
    assert source_name is not None, (
        "This independent fixture checker requires an unedited retained source plan."
    )
    facts = reconstruct_fixture(source_name)
    facts["controls"], facts["scope"] = report["controls"], report["scope"]
    expected_findings = expected(facts)
    actual = {
        (item["rule"], item["resource"], item["statement"])
        for item in report["findings"]
    }
    assert actual == expected_findings and len(actual) == len(report["findings"])
    assert digest(report["pack"]["files"]) == report["pack"]["sha256"]
    for name, sha in report["pack"]["files"].items():
        assert (
            hashlib.sha256(
                (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
            ).hexdigest()
            == sha
        )
    context = digest(
        {
            "pack_sha256": report["pack"]["sha256"],
            "controls": report["controls"],
            "scope": report["scope"],
        }
    )
    assert report["context_sha256"] == context
    original = json.loads((ROOT / f"fixtures/plans/{source_name}.json").read_bytes())
    hashes = {}
    for resource in original["resource_changes"]:
        change = resource["change"]
        hashes[resource["address"]] = digest(
            {
                "address": resource["address"],
                "type": resource["type"],
                "actions": change["actions"],
                "after": change["after"],
                "unknown": change.get("after_unknown", False),
                "sensitive": change.get("after_sensitive", False),
            }
        )
    assert hashes == report["resource_hashes"]
    as_of = datetime.fromisoformat(report["as_of"].replace("Z", "+00:00"))
    valid = set()
    for exception in report["exceptions"]:
        difference = (
            datetime.fromisoformat(exception["expires_at"].replace("Z", "+00:00"))
            - as_of
        ).total_seconds()
        state = (
            "expired"
            if difference <= 0
            else "beyond-seven-day-window"
            if difference > 7 * 86400
            else "resource-changed"
            if hashes.get(exception["resource"]) != exception["resource_sha256"]
            else "controls-or-pack-changed"
            if exception["context_sha256"] != context
            else "valid"
        )
        assert state == exception["state"]
        if state == "valid":
            valid.add((exception["rule"], exception["resource"]))
    blockers = 0
    for finding in report["findings"]:
        assert finding["resource_sha256"] == hashes[finding["resource"]]
        disposition = (
            "exception"
            if (finding["rule"], finding["resource"]) in valid
            else "blocking"
        )
        assert finding["disposition"] == disposition
        blockers += disposition == "blocking"
    assert blockers == report["counts"]["blocking"]
    role = next(
        item for item in original["resource_changes"] if item["type"] == "aws_iam_role"
    )
    expected_gaps = {
        (role["address"], key)
        for key in ["inline_policy", "managed_policy_arns"]
        if role["change"]["after_unknown"].get(key) is True
    }
    expected_gaps.update(
        ("control-pack", rule)
        for rule, enabled in report["controls"].items()
        if not enabled
    )
    assert {(gap["resource"], gap["field"]) for gap in report["gaps"]} == expected_gaps
    assert report["counts"]["gaps"] == len(expected_gaps)
    result = {
        "status": "passed",
        "file": args.file.name,
        "download_sha256": hashlib.sha256(raw).hexdigest(),
        "revision": receipt["revision"],
        "source_fixture": source_name,
        "findings_independently_checked": len(actual),
        "blocking": blockers,
        "review_gaps": len(expected_gaps),
        "valid_exceptions": len(valid),
        "sqlite_payload_and_receipt_sha256": "exact",
        "pack_and_resource_hashes": "exact",
        "oracle_scope": "Direct frozen Terraform JSON, independent predicates, UTC expiry arithmetic and read-only SQLite; no application evaluator imported.",
        "script_sha256": hashlib.sha256(
            Path(__file__).read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
