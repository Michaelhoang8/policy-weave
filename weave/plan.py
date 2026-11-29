"""Normalize a bounded plan profile without retaining unmarked unrelated secrets."""

import hashlib
import ipaddress
import json

from .contract import digest, parse, string_list, text

TYPES = {
    "aws_iam_role",
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_access_key",
    "aws_vpc_security_group_ingress_rule",
}
ACTIONS = {
    ("create",),
    ("update",),
    ("no-op",),
    ("delete",),
    ("delete", "create"),
    ("create", "delete"),
}
CONDITIONS = {
    "StringEquals",
    "StringLike",
    "ArnEquals",
    "ArnLike",
    "Bool",
    "IpAddress",
    "NotIpAddress",
}
TRUST_ACTIONS = {
    "sts:AssumeRole",
    "sts:AssumeRoleWithWebIdentity",
    "sts:AssumeRoleWithSAML",
    "sts:TagSession",
    "sts:SetSourceIdentity",
}
REDACTED = "[sensitive value withheld]"
UNKNOWN = "[value unknown at plan time]"


def has_mark(mask):
    if type(mask) is bool:
        return mask
    if isinstance(mask, dict):
        return any(has_mark(child) for child in mask.values())
    if isinstance(mask, list):
        return any(has_mark(child) for child in mask)
    raise ValueError(
        "Unknown/sensitive masks must contain only objects, arrays and booleans."
    )


def redact(value, mask):
    """Conservatively withhold a malformed-shape subtree rather than leaking it."""
    if mask is True:
        return REDACTED
    if mask is False or not has_mark(mask):
        return value
    if isinstance(value, dict) and isinstance(mask, dict):
        return {
            key: redact(child, mask.get(key, False)) for key, child in value.items()
        }
    if isinstance(value, list) and isinstance(mask, list) and len(mask) <= len(value):
        return [
            redact(child, mask[index] if index < len(mask) else False)
            for index, child in enumerate(value)
        ]
    return REDACTED


def mask_field(mask, field):
    return mask is True or (isinstance(mask, dict) and has_mark(mask.get(field, False)))


def policy_document(value, trust):
    if not isinstance(value, str):
        raise ValueError("Policy must be a JSON-encoded document string.")
    document = parse(value, 100_000)
    if (
        not isinstance(document, dict)
        or set(document) - {"Version", "Id", "Statement"}
        or document.get("Version") != "2012-10-17"
    ):
        raise ValueError("Only explicit IAM 2012-10-17 documents are in this profile.")
    statements = document.get("Statement")
    statements = [statements] if isinstance(statements, dict) else statements
    if not isinstance(statements, list) or not 1 <= len(statements) <= 100:
        raise ValueError("Policy requires 1 to 100 statements.")
    for statement in statements:
        allowed = {
            "Sid",
            "Effect",
            "Action",
            "Condition",
            "Principal" if trust else "Resource",
        }
        if not isinstance(statement, dict) or set(statement) - allowed:
            raise ValueError(
                "Statement uses unsupported fields (including NotAction/NotResource/NotPrincipal)."
            )
        if statement.get("Effect") not in ("Allow", "Deny"):
            raise ValueError("Statement requires an explicit Allow or Deny effect.")
        actions = string_list(statement.get("Action"))
        if trust and any(action not in TRUST_ACTIONS for action in actions):
            raise ValueError(
                "Trust action is outside the exact named STS-action profile; wildcards and mixed unsupported arrays require separate review."
            )
        if "Sid" in statement:
            text(statement["Sid"], 128)
        if trust:
            principal = statement.get("Principal")
            if principal != "*":
                if (
                    not isinstance(principal, dict)
                    or not principal
                    or set(principal) - {"AWS", "Service", "Federated"}
                ):
                    raise ValueError("Unsupported or empty trust principal.")
                for item in principal.values():
                    string_list(item)
        else:
            string_list(statement.get("Resource"))
        condition = statement.get("Condition", {})
        if not isinstance(condition, dict) or set(condition) - CONDITIONS:
            raise ValueError("Unsupported condition operator in this bounded profile.")
        for clauses in condition.values():
            if not isinstance(clauses, dict) or not clauses or len(clauses) > 32:
                raise ValueError("Invalid condition clauses.")
            for key, item in clauses.items():
                text(key, 256)
                string_list(item)
    return statements


def normalize(raw):
    raw = raw.encode("utf-8") if isinstance(raw, str) else raw
    plan = parse(raw)
    if not isinstance(plan, dict) or plan.get("format_version") != "1.2":
        raise ValueError("This profile accepts Terraform plan JSON format 1.2 only.")
    if plan.get("errored") is True:
        raise ValueError("An errored Terraform plan cannot be reviewed.")
    if (
        type(plan.get("complete", True)) is not bool
        or type(plan.get("errored", False)) is not bool
    ):
        raise ValueError("Plan completion flags must be booleans.")
    changes = plan.get("resource_changes")
    if not isinstance(changes, list) or not 1 <= len(changes) <= 300:
        raise ValueError(
            "Provide 1 to 300 resource changes, including no-op entries when applicable."
        )
    resources, projection, gaps, ignored = [], [], [], []
    seen = set()
    if plan.get("complete") is False:
        gaps.append(
            {
                "resource": "plan",
                "field": "/complete",
                "reason": "Terraform reports an incomplete/deferred plan.",
            }
        )
    for index, item in enumerate(changes):
        if not isinstance(item, dict):
            raise ValueError("Each resource change must be an object.")
        address = text(item.get("address"), 300, "Resource address")
        kind = text(item.get("type"), 100, "Resource type")
        if address in seen:
            raise ValueError("Duplicate resource address.")
        seen.add(address)
        change = item.get("change")
        if not isinstance(change, dict):
            raise ValueError("Resource change requires a change object.")
        actions = change.get("actions")
        if not isinstance(actions, list) or not all(
            isinstance(action, str) for action in actions
        ):
            raise ValueError("Resource actions must be a string array.")
        unknown, sensitive = (
            change.get("after_unknown", False),
            change.get("after_sensitive", False),
        )
        has_mark(unknown)
        has_mark(sensitive)
        after = change.get("after")
        # Persist only an explicit projection. Variables/configuration/prior state
        # can contain plaintext secrets and are intentionally never copied.
        fields = {
            "aws_iam_role": [
                "assume_role_policy",
                "inline_policy",
                "managed_policy_arns",
                "permissions_boundary",
            ],
            "aws_iam_policy": ["policy"],
            "aws_iam_role_policy": ["policy"],
            "aws_iam_access_key": ["user", "status"],
            "aws_vpc_security_group_ingress_rule": [
                "cidr_ipv4",
                "cidr_ipv6",
                "ip_protocol",
                "from_port",
                "to_port",
                "prefix_list_id",
                "referenced_security_group_id",
            ],
        }.get(kind, [])
        selected = {
            key: after[key]
            for key in fields
            if isinstance(after, dict) and key in after
        }
        shown = redact(selected, sensitive)
        projected = {
            "address": address,
            "type": kind,
            "actions": actions,
            "after": shown,
            "display_json": json.dumps(shown, ensure_ascii=False, indent=2),
            "source_pointer": f"/resource_changes/{index}/change/after",
        }
        if isinstance(shown, dict):
            for policy_field in ["assume_role_policy", "policy"]:
                if (
                    isinstance(shown.get(policy_field), str)
                    and shown[policy_field] != REDACTED
                ):
                    try:
                        decoded_policy = parse(shown[policy_field], 100_000)
                        projected["display_json"] = json.dumps(
                            decoded_policy, ensure_ascii=False, indent=2
                        )
                        projected["statement_is_object"] = isinstance(
                            decoded_policy, dict
                        ) and isinstance(decoded_policy.get("Statement"), dict)
                    except ValueError:
                        pass
        projection.append(projected)

        def gap(field, reason):
            gaps.append({"resource": address, "field": field, "reason": reason})

        if tuple(actions) not in ACTIONS:
            gap("actions", "Action sequence is outside the supported profile.")
            continue
        if actions == ["delete"]:
            ignored.append(
                {
                    "resource": address,
                    "reason": "Deletion has no candidate after-state; before-state is not assessed.",
                }
            )
            continue
        if item.get("mode", "managed") != "managed" or kind not in TYPES:
            gap("type", "Resource type or mode is outside the guardrail profile.")
            continue
        if item.get("provider_name") != "registry.terraform.io/hashicorp/aws":
            gap(
                "provider_name",
                "Only the explicit hashicorp/aws provider profile is supported.",
            )
            continue
        if not isinstance(after, dict):
            gap("after", "Required candidate state is absent or null.")
            continue
        if not isinstance(unknown, (dict, bool)) or not isinstance(
            sensitive, (dict, bool)
        ):
            gap("after", "Resource-level mask shape does not match its object state.")
            continue
        facts = {
            "address": address,
            "type": kind,
            "trust": [],
            "permissions": [],
            "network": {},
        }
        required = (
            ["assume_role_policy"]
            if kind == "aws_iam_role"
            else ["policy"]
            if kind in {"aws_iam_policy", "aws_iam_role_policy"}
            else ["user"]
            if kind == "aws_iam_access_key"
            else ["ip_protocol"]
        )
        blocked = False
        for field in required:
            if mask_field(sensitive, field) or mask_field(unknown, field):
                gap(
                    field,
                    "Required field is sensitive or unknown; no clear result is inferred.",
                )
                blocked = True
            elif field not in after or after[field] is None:
                gap(field, "Required field is absent or null.")
                blocked = True
        if blocked:
            continue
        try:
            if kind == "aws_iam_role":
                facts["trust"] = policy_document(after["assume_role_policy"], True)
                for extra in [
                    "inline_policy",
                    "managed_policy_arns",
                    "permissions_boundary",
                ]:
                    if (
                        mask_field(unknown, extra)
                        or mask_field(sensitive, extra)
                        or after.get(extra)
                    ):
                        gap(
                            extra,
                            "Role attachment/boundary contents are outside this trust-document guardrail; unknown or nonempty values need separate review.",
                        )
            elif kind in {"aws_iam_policy", "aws_iam_role_policy"}:
                facts["permissions"] = policy_document(after["policy"], False)
            elif kind == "aws_iam_access_key":
                text(after["user"], 128)
            else:
                for field in fields:
                    if mask_field(unknown, field) or mask_field(sensitive, field):
                        raise ValueError(
                            "Network-relevant fields are unknown or sensitive."
                        )
                protocol = after["ip_protocol"]
                if not isinstance(protocol, str) or protocol not in {
                    "tcp",
                    "6",
                    "udp",
                    "17",
                    "icmp",
                    "1",
                    "icmpv6",
                    "58",
                    "-1",
                }:
                    raise ValueError("IP protocol is outside the explicit profile.")
                cidrs = {}
                for field, version in [("cidr_ipv4", 4), ("cidr_ipv6", 6)]:
                    value = after.get(field)
                    if value is not None:
                        if (
                            not isinstance(value, str)
                            or not 1 <= len(value) <= 64
                            or "/" not in value
                        ):
                            raise ValueError(
                                "CIDR must be an explicit bounded prefix string."
                            )
                        try:
                            network = ipaddress.ip_network(value, strict=False)
                        except ValueError as error:
                            raise ValueError("Invalid literal CIDR prefix.") from error
                        if network.version != version:
                            raise ValueError("CIDR field and address family disagree.")
                        cidrs[field] = str(network)
                if (
                    len(cidrs) != 1
                    or after.get("prefix_list_id")
                    or after.get("referenced_security_group_id")
                ):
                    raise ValueError(
                        "Exactly one literal IPv4/IPv6 CIDR is required; referenced groups/prefix lists are outside scope."
                    )
                lo, hi = after.get("from_port"), after.get("to_port")
                if protocol in {"tcp", "6", "udp", "17"} and (
                    type(lo) is not int
                    or type(hi) is not int
                    or not 0 <= lo <= hi <= 65535
                ):
                    raise ValueError(
                        "TCP/UDP port interval must be explicit and ordered."
                    )
                facts["network"] = {
                    **cidrs,
                    "ip_protocol": protocol,
                    "from_port": lo if type(lo) is int else 0,
                    "to_port": hi if type(hi) is int else 0,
                }
        except ValueError as error:
            gap("after", str(error))
            continue
        facts["hash"] = digest(
            {
                "address": address,
                "type": kind,
                "actions": actions,
                "after": after,
                "unknown": unknown,
                "sensitive": sensitive,
            }
        )
        # Do not pass the hash or source-only fields into the OPA fact schema.
        resources.append(facts)
    return {
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "terraform_version": plan.get("terraform_version", "unreported"),
        "format_version": "1.2",
        "resources": resources,
        "projection": projection,
        "gaps": gaps,
        "ignored": ignored,
        "resource_count": len(changes),
    }
