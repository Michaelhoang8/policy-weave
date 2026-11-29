"""Independent Python guardrail oracle versus the actual pinned OPA process.

This script imports no application modules. Random cases are controlled fact
fixtures, not observed cloud policies or measurements of real account security.
"""

import argparse
import copy
import hashlib
import json
import os
import random
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = [
    "PW-IAM-001",
    "PW-OIDC-001",
    "PW-OIDC-002",
    "PW-IAM-002",
    "PW-CRED-001",
    "PW-NET-001",
]


def items(value):
    return [value] if isinstance(value, str) else value


def expected(facts):
    result = set()
    for resource in facts["resources"]:
        address = resource["address"]

        def emit(rule, index=-1):
            if facts["controls"][rule]:
                result.add((rule, address, index))

        for index, statement in enumerate(resource["trust"]):
            if statement["Effect"] != "Allow":
                continue
            principal = statement["Principal"]
            if (
                principal == "*"
                or isinstance(principal, dict)
                and any("*" in items(value) for value in principal.values())
            ):
                emit("PW-IAM-001", index)
            github = isinstance(principal, dict) and any(
                value.endswith(":oidc-provider/token.actions.githubusercontent.com")
                for value in items(principal.get("Federated", []))
            )
            if github and "sts:AssumeRoleWithWebIdentity" in items(statement["Action"]):
                equals = statement.get("Condition", {}).get("StringEquals", {})
                audience = items(
                    equals.get("token.actions.githubusercontent.com:aud", [])
                )
                subject = items(
                    equals.get("token.actions.githubusercontent.com:sub", [])
                )
                if not audience or any(
                    value != facts["scope"]["audience"] for value in audience
                ):
                    emit("PW-OIDC-001", index)
                if not subject or any(
                    value not in facts["scope"]["subjects"] for value in subject
                ):
                    emit("PW-OIDC-002", index)
        for index, statement in enumerate(resource["permissions"]):
            if statement["Effect"] == "Allow" and (
                any(
                    "*" in value or "?" in value for value in items(statement["Action"])
                )
                or "*" in items(statement["Resource"])
            ):
                emit("PW-IAM-002", index)
        if resource["type"] == "aws_iam_access_key":
            emit("PW-CRED-001")
        if resource["type"] == "aws_vpc_security_group_ingress_rule":
            network = resource["network"]
            world = (
                network.get("cidr_ipv4") == "0.0.0.0/0"
                or network.get("cidr_ipv6") == "::/0"
            )
            admin = (
                network["ip_protocol"] == "-1"
                or network["ip_protocol"] in {"tcp", "6"}
                and any(
                    network["from_port"] <= port <= network["to_port"]
                    for port in facts["scope"]["admin_ports"]
                )
            )
            if world and admin:
                emit("PW-NET-001")
    return result


def case(base, rng):
    value = copy.deepcopy(base)
    value["controls"] = {rule: rng.random() > 0.2 for rule in RULES}
    value["scope"]["admin_ports"] = rng.choice([[22], [3389], [22, 3389], [443, 8443]])
    for resource in value["resources"]:
        if resource["trust"]:
            statement = resource["trust"][0]
            statement["Effect"] = rng.choice(["Allow", "Allow", "Deny"])
            statement["Principal"] = rng.choice(
                [
                    "*",
                    {"AWS": ["*", "arn:aws:iam::111122223333:root"]},
                    {
                        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
                    },
                ]
            )
            statement["Action"] = rng.choice(
                [
                    "sts:AssumeRoleWithWebIdentity",
                    ["sts:TagSession", "sts:AssumeRoleWithWebIdentity"],
                    "sts:AssumeRole",
                ]
            )
            audience = rng.choice(
                [
                    "sts.amazonaws.com",
                    "invalid.example",
                    ["sts.amazonaws.com", "invalid.example"],
                ]
            )
            subject = rng.choice(
                [
                    value["scope"]["subjects"][0],
                    "repo:*",
                    [value["scope"]["subjects"][0], "repo:other"],
                ]
            )
            statement["Condition"] = {
                rng.choice(["StringEquals", "StringLike"]): {
                    "token.actions.githubusercontent.com:aud": audience,
                    "token.actions.githubusercontent.com:sub": subject,
                }
            }
        if resource["permissions"]:
            statement = resource["permissions"][0]
            statement["Effect"] = rng.choice(["Allow", "Allow", "Deny"])
            statement["Action"] = rng.choice(
                [
                    "*",
                    "s3:*",
                    ["s3:GetObject", "s3:PutObject"],
                    "s3:GetObjec?",
                    "s3:GetObject",
                ]
            )
            statement["Resource"] = rng.choice(
                ["*", "arn:aws:s3:::fixture/*", ["arn:aws:s3:::fixture/*", "*"]]
            )
        if resource["network"]:
            network = {rng.choice(["cidr_ipv4", "cidr_ipv6"]): ""}
            if "cidr_ipv4" in network:
                network["cidr_ipv4"] = rng.choice(["0.0.0.0/0", "10.0.0.0/8"])
            else:
                network["cidr_ipv6"] = rng.choice(["::/0", "2001:db8::/32"])
            lo, hi = sorted(rng.sample([0, 22, 80, 443, 3389, 8443, 65535], 2))
            network.update(
                ip_protocol=rng.choice(["tcp", "6", "udp", "17", "icmp", "-1"]),
                from_port=lo,
                to_port=hi,
            )
            resource["network"] = network
    rng.shuffle(value["resources"])
    return value


def reconstruct_fixture(name):
    """Rebuild retained normalized facts directly from the frozen plan JSON."""
    plan = json.loads(
        (ROOT / f"fixtures/plans/{name}.json").read_text(encoding="utf-8")
    )
    trust = json.loads(
        (ROOT / "fixtures/terraform/scoped-trust.json").read_text(encoding="utf-8")
    )
    condition = trust["Statement"][0]["Condition"]["StringEquals"]
    resources = []
    for change in plan["resource_changes"]:
        after = change["change"]["after"]
        resource = {
            "address": change["address"],
            "type": change["type"],
            "trust": [],
            "permissions": [],
            "network": {},
        }
        if change["type"] == "aws_iam_role":
            resource["trust"] = json.loads(after["assume_role_policy"])["Statement"]
        elif change["type"] == "aws_iam_policy":
            resource["permissions"] = json.loads(after["policy"])["Statement"]
        elif change["type"] == "aws_vpc_security_group_ingress_rule":
            resource["network"] = {
                key: after[key]
                for key in ["cidr_ipv4", "ip_protocol", "from_port", "to_port"]
            }
        elif change["type"] != "aws_iam_access_key":
            raise AssertionError("Unexpected source fixture type")
        resources.append(resource)
    return {
        "schema": "policy-weave-facts/v1",
        "resources": resources,
        "controls": dict.fromkeys(RULES, True),
        "scope": {
            "audience": condition["token.actions.githubusercontent.com:aud"],
            "subjects": [condition["token.actions.githubusercontent.com:sub"]],
            "admin_ports": [22, 3389],
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=int, default=480)
    parser.add_argument("--output", default="evidence/rule-oracle.json")
    args = parser.parse_args()
    if not 1 <= args.cases <= 2000:
        raise SystemExit("Choose 1 to 2000 fixture cases.")
    binary = (
        ROOT / ".runtime" / ("policy-eval.exe" if os.name == "nt" else "policy-eval")
    )
    build = json.loads((ROOT / ".runtime/build.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == build["binary_sha256"]
    for name, expected_hash in build["source"]["files"].items():
        assert (
            hashlib.sha256(
                (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
            ).hexdigest()
            == expected_hash
        )
    base = json.loads(
        (ROOT / "fixtures/facts/baseline.json").read_text(encoding="utf-8")
    )
    for name in ["baseline", "hardened"]:
        retained = json.loads(
            (ROOT / f"fixtures/facts/{name}.json").read_text(encoding="utf-8")
        )
        assert reconstruct_fixture(name) == retained, (
            "Normalized fixture differs from independent raw-plan reconstruction"
        )
    rng = random.Random(20261129)
    hashes, checked_findings = [], 0
    for number in range(args.cases):
        facts = base if number == 0 else case(base, rng)
        payload = json.dumps(facts, separators=(",", ":"), sort_keys=True).encode()
        response = subprocess.run(
            [str(binary)], input=payload, capture_output=True, timeout=5, check=True
        )
        output = json.loads(response.stdout)
        assert output["build_fingerprint"] == build["source"]["sha256"]
        actual = {
            (row["rule"], row["resource"], row["statement"])
            for row in output["result"]["findings"]
        }
        assert actual == expected(facts), (number, actual, expected(facts))
        assert len(actual) == len(output["result"]["findings"])
        checked_findings += len(actual)
        hashes.append(hashlib.sha256(payload).hexdigest())
    invalid = [b"{}", b'{"schema":"x","schema":"y"}', b"{} {}", b'{"x":NaN}']
    for raw in invalid:
        result = subprocess.run(
            [str(binary)], input=raw, capture_output=True, timeout=5, check=False
        )
        assert result.returncode == 2 and not result.stdout
    output = {
        "status": "passed",
        "scope": "Independent Python rule predicates versus actual OPA; controlled normalized-fact fixtures, not cloud observations or a complete IAM engine.",
        "seed": 20261129,
        "cases": args.cases,
        "individual_findings_compared": checked_findings,
        "invalid_cli_cases": len(invalid),
        "real_plan_fact_projections_independently_reconstructed": 2,
        "case_hashes_sha256": hashlib.sha256("\n".join(hashes).encode()).hexdigest(),
        "build_source_sha256": build["source"]["sha256"],
        "oracle_sha256": hashlib.sha256(
            Path(__file__).read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest(),
        "fixture_sha256": hashlib.sha256(
            (ROOT / "fixtures/facts/baseline.json").read_bytes()
        ).hexdigest(),
    }
    target = ROOT / args.output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(output, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(output))


if __name__ == "__main__":
    main()
