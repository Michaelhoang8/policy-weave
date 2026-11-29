"""Re-execute the pinned local Terraform plans without apply or cloud credentials."""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def semantic(value):
    value = dict(value)
    value.pop("timestamp", None)
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--terraform", required=True)
    args = parser.parse_args()
    executable = str(Path(args.terraform).resolve())
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("AWS_", "TF_"))
        and key.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
    }
    runtime = ROOT / ".runtime/reproduced"
    runtime.mkdir(parents=True, exist_ok=True)
    empty = runtime / "empty-aws-config"
    empty.write_bytes(b"")
    environment.update(
        AWS_CONFIG_FILE=str(empty),
        AWS_SHARED_CREDENTIALS_FILE=str(empty),
        AWS_EC2_METADATA_DISABLED="true",
        TF_IN_AUTOMATION="1",
        CHECKPOINT_DISABLE="1",
    )
    version = subprocess.check_output([executable, "version", "-json"], env=environment)
    if json.loads(version)["terraform_version"] != "1.17.2":
        raise SystemExit("Use the pinned Terraform 1.17.2 executable.")
    prefix = [executable, "-chdir=" + str(ROOT / "fixtures/terraform")]
    subprocess.run(
        prefix
        + ["init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"],
        env=environment,
        check=True,
        timeout=300,
    )
    environment.update(
        HTTP_PROXY="http://127.0.0.1:9",
        HTTPS_PROXY="http://127.0.0.1:9",
        ALL_PROXY="http://127.0.0.1:9",
        NO_PROXY="127.0.0.1,localhost",
    )
    results = []
    for name in ["baseline", "hardened"]:
        binary = runtime / (name + ".tfplan")
        result = subprocess.run(
            prefix
            + [
                "plan",
                "-input=false",
                "-refresh=false",
                "-lock=false",
                "-no-color",
                "-var-file=" + name + ".tfvars",
                "-out=" + str(binary),
            ],
            env=environment,
            capture_output=True,
            timeout=180,
            check=True,
        )
        (runtime / (name + "-plan.log")).write_bytes(result.stdout + result.stderr)
        output = subprocess.check_output(
            prefix + ["show", "-json", str(binary)], env=environment, timeout=60
        )
        (runtime / (name + ".json")).write_bytes(output)
        actual, retained = (
            json.loads(output),
            json.loads((ROOT / "fixtures/plans" / (name + ".json")).read_bytes()),
        )
        if semantic(actual) != semantic(retained):
            raise SystemExit(
                f"{name}: reproduced plan differs beyond its generated timestamp."
            )
        results.append(
            {
                "name": name,
                "semantic_sha256": hashlib.sha256(semantic(actual)).hexdigest(),
                "reproduced_raw_sha256": hashlib.sha256(output).hexdigest(),
                "retained_raw_sha256": hashlib.sha256(
                    (ROOT / "fixtures/plans" / (name + ".json")).read_bytes()
                ).hexdigest(),
                "resource_changes": len(actual["resource_changes"]),
                "status": "exact except generated timestamp",
            }
        )
    report = {
        "status": "passed",
        "terraform": "1.17.2",
        "aws_provider": "6.74.0",
        "scope": "Actual local provider planning, no apply/refresh. Placeholder credentials, IAM/STS/EC2 endpoints and planning-phase proxies forced to loopback. This is configuration evidence, not a measured network-packet counter.",
        "plans": results,
        "script_sha256": hashlib.sha256(
            Path(__file__).read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest(),
    }
    (ROOT / "evidence").mkdir(exist_ok=True)
    (ROOT / "evidence/terraform-reproduction.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(report))


if __name__ == "__main__":
    main()
