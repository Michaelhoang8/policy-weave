"""Offline verification of frozen upstream files, font licenses and plan inputs."""

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    count = 0
    for filename in [
        "sources/aws-actions/manifest.json",
        "sources/terraform-aws-modules/manifest.json",
        "web/public/fonts/manifest.json",
        "fixtures/plans/manifest.json",
    ]:
        manifest = json.loads((ROOT / filename).read_text(encoding="utf-8"))
        for entry in manifest["files"]:
            raw = (ROOT / entry["path"]).read_bytes()
            assert len(raw) == entry["bytes"], entry["path"]
            assert hashlib.sha256(raw).hexdigest() == entry["sha256"], entry["path"]
            count += 1
    extraction = json.loads(
        (ROOT / "sources/extraction.json").read_text(encoding="utf-8")
    )
    original = (ROOT / extraction["source"]).read_bytes()
    assert hashlib.sha256(original).hexdigest() == extraction["source_sha256"]
    block = re.findall(r"```json\s*\n(.*?)```", original.decode("utf-8"), re.S)[0]
    published = json.loads(block)
    assert published == json.loads(
        (ROOT / extraction["original_excerpt"]).read_text(encoding="utf-8")
    )
    derived = block
    for old, new in extraction["changes"].items():
        derived = derived.replace(old, new)
    assert json.loads(derived) == json.loads(
        (ROOT / extraction["derived_excerpt"]).read_text(encoding="utf-8")
    )
    print(
        json.dumps(
            {
                "status": "passed",
                "exact_hashed_files": count,
                "upstream_excerpt_and_substitution": "independently reconstructed",
            }
        )
    )


if __name__ == "__main__":
    main()
