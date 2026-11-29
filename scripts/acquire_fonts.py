"""Acquire exact OFL font bytes from a pinned official Google Fonts revision."""

import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def fetch(url):
    with urlopen(
        Request(url, headers={"User-Agent": "PolicyWeave-local-provenance"}), timeout=40
    ) as response:
        return response.read()


def main():
    revision = json.loads(
        fetch("https://api.github.com/repos/google/fonts/commits/main")
    )["sha"]
    output = ROOT / "web/public/fonts"
    output.mkdir(parents=True, exist_ok=True)
    files = []
    for family in ["suse", "azeretmono"]:
        directory = f"ofl/{family}"
        listing = json.loads(
            fetch(
                f"https://api.github.com/repos/google/fonts/contents/{directory}?ref={revision}"
            )
        )
        for item in listing:
            name = item["name"]
            if name == "OFL.txt" or (name.endswith(".ttf") and "Italic" not in name):
                url = f"https://raw.githubusercontent.com/google/fonts/{revision}/{directory}/{name}"
                raw = fetch(url)
                local = f"{family}-OFL.txt" if name == "OFL.txt" else f"{family}.ttf"
                (output / local).write_bytes(raw)
                files.append(
                    {
                        "path": f"web/public/fonts/{local}",
                        "url": url,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "bytes": len(raw),
                    }
                )
    (output / "manifest.json").write_text(
        json.dumps(
            {
                "repository": "https://github.com/google/fonts",
                "revision": revision,
                "license": "SIL Open Font License 1.1",
                "files": files,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"revision": revision, "files": len(files)}))


if __name__ == "__main__":
    main()
