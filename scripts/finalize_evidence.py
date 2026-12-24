"""Hash actual root-captured screenshots and a bounded repository inventory."""

import hashlib
import json
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
CAPTURES = {
    "plan-review": "Actual baseline plan, assessed resources, five findings and two review gaps.",
    "oidc-trace": "Selected IAM role, source projection and OIDC finding trace.",
    "review-gaps": "Explicit unresolved role-attachment gaps alongside evaluated source.",
    "comparison": "Actual paired resource projections from two OPA evaluations.",
    "exception": "Explicitly labeled local workflow exception; no cloud approval.",
    "receipt": "Immutable saved historical review receipt.",
    "conflict": "Actual stale second-tab save rejection with draft retained.",
    "source": "Published upstream example and provenance scope.",
    "mobile": "Actual narrow-screen review interface.",
    "legacy": "Preserved ABAC evaluator in its dark local-font interface.",
}


def main():
    screenshots = []
    for name, description in CAPTURES.items():
        path = ROOT / f"docs/screenshots/{name}.jpg"
        raw = path.read_bytes()
        with Image.open(path) as image:
            width, height = image.size
            image.verify()
        screenshots.append(
            {
                "path": path.relative_to(ROOT).as_posix(),
                "description": description,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "width": width,
                "height": height,
            }
        )
    source = {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in [
            "web/src/App.svelte",
            "web/src/Editor.svelte",
            "web/src/style.css",
            "style.css",
            "app.js",
            "weave/server.py",
            "web/package-lock.json",
        ]
    }
    manifest = {
        "capture_method": "Actual running loopback application captured in a local browser; no mockups or edited screenshots.",
        "source_sha256": source,
        "files": screenshots,
        "scope": "Workflow details and independently checked download are recorded separately in browser evidence. Image dimensions are decoded from the actual stored files, not assumed from requested viewport size.",
    }
    (ROOT / "docs/screenshots/manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    excluded = {
        ".git",
        ".runtime",
        "node_modules",
        "__pycache__",
        ".terraform",
        ".ruff_cache",
    }
    entries = []
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if (
            not path.is_file()
            or any(part in excluded for part in relative.parts)
            or relative.as_posix().startswith(
                ("web/dist/", "data/", "evidence/browser-ci/")
            )
            or relative.as_posix() == "evidence/inventory.json"
        ):
            continue
        raw = path.read_bytes()
        if len(raw) > 50_000_000:
            raise ValueError(f"Unexpected large delivery file: {relative}")
        entries.append(
            {
                "path": relative.as_posix(),
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    (ROOT / "evidence/inventory.json").write_text(
        json.dumps(
            {
                "schema": "policy-weave-files/v1",
                "files": entries,
                "count": len(entries),
                "hash_policy": "Exact local bytes. Upstream/licensed source, fonts, plans and media are byte-preserved; authored text uses LF.",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps({"screenshots": len(screenshots), "inventory_files": len(entries)})
    )


if __name__ == "__main__":
    main()
