"""The page's rules and plan reader against the Python versions, plus the terminal checker."""

import copy
import json
import random
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from doors import build
from weave.plan import normalize

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_rules  # noqa: E402

NODE = shutil.which("node")


def node(script, data):
    run = subprocess.run(
        [NODE, "--input-type=module", "-e", script],
        cwd=ROOT / "doors",
        input=json.dumps(data),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return json.loads(run.stdout)


def plan(name):
    return json.loads((ROOT / f"fixtures/plans/{name}.json").read_text(encoding="utf-8"))


def damage(base, rng):
    """Break or bend one part of a real plan."""
    value = copy.deepcopy(base)
    item = rng.choice(value["resource_changes"])
    change, after = item["change"], item["change"]["after"]
    field = rng.choice(list(after))
    policy = next((f for f in ("policy", "assume_role_policy") if f in after), None)
    kind = rng.randrange(10)
    if kind == 0:
        change["after_unknown"] = {**change["after_unknown"], field: True}
    elif kind == 1:
        change["after_sensitive"] = rng.choice([True, {field: True}])
    elif kind == 2:
        after[field] = None
    elif kind == 3:
        change["actions"] = rng.choice([["delete"], ["update"], ["delete", "create"], ["read"], ["no-op"]])
    elif kind == 4:
        item["type"] = rng.choice(["aws_s3_bucket", "aws_iam_role_policy", item["type"]])
    elif kind == 5:
        item["provider_name"] = "registry.terraform.io/example/aws"
    elif kind == 6 and policy:
        after[policy] = rng.choice(["{", "[]", '{"Version":"2008-10-17","Statement":[]}', after[policy].replace("Action", "NotAction")])
    elif kind == 7 and policy:
        after[policy] = after[policy].replace("Allow", rng.choice(["Deny", "Maybe"])).replace("StringLike", rng.choice(["StringEquals", "NumericEquals"]))
    elif "cidr_ipv4" in after:
        after["cidr_ipv4"] = rng.choice(["10.0.0.0/8", "9.9.9.9/0", "300.1.1.1/8", "10.0.0.0/33", "0.0.0.0", None, "::/0"])
        after["cidr_ipv6"] = rng.choice([None, None, "::/0", "2001:db8::1/0", "fe80::/10", "zz::/1", "1::2::3/64"])
        after["ip_protocol"] = rng.choice(["tcp", "6", "-1", "udp", "sctp"])
        after["from_port"], after["to_port"] = rng.choice([(22, 22), (0, 65535), (80, 22), (443, 443), (None, None), (3000, 4000)])
    return value


@unittest.skipUnless(NODE, "needs Node")
class Doors(unittest.TestCase):
    def test_rules_agree_on_generated_cases(self):
        base = json.loads((ROOT / "fixtures/facts/baseline.json").read_text(encoding="utf-8"))
        rng = random.Random(20261129)  # the same 480 cases that OPA is checked on
        cases = [base if n == 0 else verify_rules.case(base, rng) for n in range(480)]
        found = node(
            """
            import { readFileSync } from "node:fs";
            import { check } from "./rules.js";
            console.log(JSON.stringify(JSON.parse(readFileSync(0)).map((f) => check(f).map((o) => [o.rule, o.resource, o.statement]))));
            """,
            cases,
        )
        self.assertEqual(sum(map(len, found)), 944)
        for facts, open_doors in zip(cases, found, strict=True):
            self.assertEqual({tuple(o) for o in open_doors}, verify_rules.expected(facts))

    def test_reader_agrees_on_damaged_plans(self):
        rng = random.Random(7)
        plans = [plan("baseline"), plan("hardened")]
        plans += [damage(rng.choice(plans[:2]), rng) for _ in range(600)]
        found = node(
            """
            import { readFileSync } from "node:fs";
            import { read } from "./rules.js";
            console.log(JSON.stringify(JSON.parse(readFileSync(0)).map((p) => read(p))));
            """,
            plans,
        )
        skipped = 0
        for value, mine in zip(plans, found, strict=True):
            app = normalize(json.dumps(value))
            facts = [{k: v for k, v in r.items() if k != "hash"} for r in app["resources"]]
            for r in mine["resources"] + facts:  # one range can be written in several ways
                for key in ("cidr_ipv4", "cidr_ipv6"):
                    if not r["network"].get(key, "/0").endswith("/0"):
                        r["network"][key] = "a smaller range"
                if r["network"].get("from_port") is None:
                    r["network"].update(from_port=0, to_port=0)
            self.assertEqual(mine["resources"], facts)
            self.assertEqual({s["resource"] for s in mine["skipped"]}, {g["resource"] for g in app["gaps"]})
            skipped += len(app["gaps"])
        self.assertGreater(skipped, 1300)

    def test_terminal_checker(self):
        def run(*args):
            done = subprocess.run([NODE, "doors/check.js", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
            return done.returncode, done.stdout + done.stderr

        code, text = run("fixtures/plans/baseline.json")
        self.assertEqual(code, 1)
        self.assertIn("5 open, 2 not checked, 4 resources read.", text)
        self.assertEqual(run("fixtures/plans/hardened.json")[0], 0)
        self.assertEqual(run("fixtures/plans/hardened.json", "--subject", "repo:someone/else")[0], 1)
        self.assertEqual(run("package.json")[0], 2)
        self.assertEqual(run()[0], 2)

    def test_page_is_current(self):
        saved = (ROOT / "doors/index.html").read_text(encoding="utf-8")
        self.assertEqual(build.page(), saved, "run python -m doors.build")


if __name__ == "__main__":
    unittest.main()
