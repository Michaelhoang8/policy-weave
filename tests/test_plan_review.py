import copy
import json
import unittest
from pathlib import Path

from weave.contract import DEFAULT_SCOPE, RULES, parse
from weave.evaluate import review
from weave.plan import normalize, redact

ROOT = Path(__file__).resolve().parents[1]


def candidate():
    return json.loads(
        (ROOT / "fixtures/plans/hardened.json").read_text(encoding="utf-8")
    )


def encoded(plan):
    return json.dumps(plan).encode()


class PlanContractTests(unittest.TestCase):
    def test_real_provider_plans(self):
        for name, resources, findings in [("baseline", 4, 5), ("hardened", 3, 0)]:
            report = review(
                (ROOT / f"fixtures/plans/{name}.json").read_bytes(),
                now="2026-11-29T12:00:00Z",
            )
            self.assertEqual(report["counts"]["evaluated"], resources)
            self.assertEqual(report["counts"]["findings"], findings)
            self.assertEqual(report["counts"]["gaps"], 2)
            self.assertFalse(report["complete_for_profile"])
            self.assertEqual(report["engine"]["version"], "v1.23.0")

    def test_unknown_nested_required_field_never_passes(self):
        for mask in [
            True,
            {"policy": True},
            {"policy": {"Statement": [{"Action": True}]}},
        ]:
            plan = candidate()
            plan["resource_changes"][0]["change"]["after_unknown"] = mask
            normalized = normalize(encoded(plan))
            self.assertNotIn(
                "aws_iam_policy.release",
                [item["address"] for item in normalized["resources"]],
            )
            self.assertTrue(
                any(item["field"] == "policy" for item in normalized["gaps"])
            )

    def test_sensitive_nested_and_shape_mismatch_redact(self):
        self.assertEqual(
            redact(
                {"nested": [{"secret": "private"}, {"x": 4}]},
                {"nested": [{"secret": True}]},
            ),
            {"nested": [{"secret": "[sensitive value withheld]"}, {"x": 4}]},
        )
        for mask in [True, {"policy": True}, {"policy": {"Statement": True}}]:
            plan = candidate()
            plan["resource_changes"][0]["change"]["after"]["policy"] = "private-value"
            plan["resource_changes"][0]["change"]["after_sensitive"] = mask
            output = normalize(encoded(plan))
            self.assertNotIn("private-value", json.dumps(output))
        self.assertEqual(redact({"x": "private"}, [True]), "[sensitive value withheld]")

    def test_absent_null_unknown_and_unsupported(self):
        mutations = [
            lambda item: item["change"].pop("after"),
            lambda item: item["change"].update(after=None),
            lambda item: item["change"].update(actions=["read"]),
            lambda item: item.update(type="aws_s3_bucket"),
        ]
        for mutation in mutations:
            plan = candidate()
            mutation(plan["resource_changes"][0])
            output = normalize(encoded(plan))
            self.assertEqual(len(output["resources"]), 2)
            self.assertTrue(output["gaps"])

    def test_unsupported_trust_action_cannot_bypass_oidc(self):
        for action in [
            "*",
            "sts:*",
            ["sts:AssumeRoleWithWebIdentity", "sts:*"],
            "sts:assumerolewithwebidentity",
        ]:
            plan = candidate()
            target = plan["resource_changes"][1]["change"]["after"]
            policy = json.loads(target["assume_role_policy"])
            policy["Statement"][0]["Action"] = action
            target["assume_role_policy"] = json.dumps(policy)
            output = normalize(encoded(plan))
            self.assertNotIn(
                "aws_iam_role.release",
                [item["address"] for item in output["resources"]],
            )
            self.assertTrue(
                any("Trust action" in item["reason"] for item in output["gaps"])
            )

    def test_plan_secrets_outside_projection_are_not_retained(self):
        plan = candidate()
        plan["variables"] = {"password": {"value": "PRIVATE_SECRET"}}
        plan["configuration"] = {"secret": "PRIVATE_SECRET"}
        plan["prior_state"] = {"secret": "PRIVATE_SECRET"}
        self.assertNotIn("PRIVATE_SECRET", json.dumps(normalize(encoded(plan))))

    def test_policy_unsupported_and_network_invalid(self):
        plan = candidate()
        policy = json.loads(plan["resource_changes"][0]["change"]["after"]["policy"])
        policy["Statement"][0]["NotAction"] = "s3:*"
        plan["resource_changes"][0]["change"]["after"]["policy"] = json.dumps(policy)
        plan["resource_changes"][-1]["change"]["after"]["ip_protocol"] = []
        result = normalize(encoded(plan))
        self.assertEqual(len(result["resources"]), 1)
        self.assertEqual(len(result["gaps"]), 4)

    def test_strict_json(self):
        for raw in [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}', b"{} {}", b"\xff"]:
            with self.assertRaises(ValueError):
                parse(raw)
        plan = candidate()
        plan["resource_changes"][0]["change"]["after_unknown"] = None
        with self.assertRaises(ValueError):
            normalize(encoded(plan))

    def test_exception_expiry_resource_scope_and_pack_binding(self):
        raw = (ROOT / "fixtures/plans/baseline.json").read_bytes()
        first = review(raw, now="2026-11-29T12:00:00Z")
        finding = first["findings"][0]
        item = {
            "rule": finding["rule"],
            "resource": finding["resource"],
            "resource_sha256": finding["resource_sha256"],
            "context_sha256": first["context_sha256"],
            "owner": "Local reviewer",
            "reason": "Controlled exception fixture",
            "expires_at": "2026-11-30T12:00:00Z",
        }
        second = review(raw, exceptions=[item], now="2026-11-29T12:00:00Z")
        self.assertEqual(second["counts"]["blocking"], 4)
        self.assertFalse(second["guardrail_pass"])
        self.assertEqual(
            review(raw, exceptions=[item], now=item["expires_at"])["exceptions"][0][
                "state"
            ],
            "expired",
        )
        changed = copy.deepcopy(DEFAULT_SCOPE)
        changed["admin_ports"] = [22]
        self.assertEqual(
            review(
                raw, configured=changed, exceptions=[item], now="2026-11-29T12:00:00Z"
            )["exceptions"][0]["state"],
            "controls-or-pack-changed",
        )
        modified = dict(item, resource_sha256="0" * 64)
        self.assertEqual(
            review(raw, exceptions=[modified], now="2026-11-29T12:00:00Z")[
                "exceptions"
            ][0]["state"],
            "resource-changed",
        )
        modified = dict(item, expires_at="2026-12-20T12:00:00Z")
        self.assertEqual(
            review(raw, exceptions=[modified], now="2026-11-29T12:00:00Z")[
                "exceptions"
            ][0]["state"],
            "beyond-seven-day-window",
        )

    def test_disabled_rule_remains_a_gap(self):
        controls = dict.fromkeys(RULES, True)
        controls["PW-IAM-002"] = False
        result = review(
            (ROOT / "fixtures/plans/baseline.json").read_bytes(), selected=controls
        )
        self.assertEqual(result["counts"]["findings"], 4)
        self.assertTrue(any(item["field"] == "PW-IAM-002" for item in result["gaps"]))

    def test_object_statement_has_correct_original_pointer(self):
        plan = candidate()
        after = plan["resource_changes"][0]["change"]["after"]
        policy = json.loads(after["policy"])
        policy["Statement"] = policy["Statement"][0]
        policy["Statement"]["Resource"] = "*"
        after["policy"] = json.dumps(policy)
        result = review(encoded(plan))
        finding = next(
            item for item in result["findings"] if item["rule"] == "PW-IAM-002"
        )
        self.assertEqual(finding["policy_pointer"], "/Statement")

    def test_unknown_provider_is_a_gap(self):
        plan = candidate()
        plan["resource_changes"][0]["provider_name"] = (
            "registry.terraform.io/example/custom"
        )
        output = normalize(encoded(plan))
        self.assertEqual(len(output["resources"]), 2)
        self.assertTrue(
            any(item["field"] == "provider_name" for item in output["gaps"])
        )

    def test_cidr_requires_prefix_text_not_ipaddress_coercions(self):
        for value in [0, True, 12345, "127.0.0.1", [], {}]:
            plan = candidate()
            plan["resource_changes"][-1]["change"]["after"]["cidr_ipv4"] = value
            result = normalize(encoded(plan))
            self.assertNotIn(
                "aws_vpc_security_group_ingress_rule.admin",
                [item["address"] for item in result["resources"]],
            )
            self.assertTrue(
                any("prefix string" in item["reason"] for item in result["gaps"])
            )
