"""Pack the page, its rules, font and example plan into one file: python -m doors.build"""

import base64
import json
from pathlib import Path

HERE = Path(__file__).parent
KEEP = {"address", "mode", "type", "provider_name", "change"}


def page():
    plan = json.loads((HERE.parent / "fixtures/plans/baseline.json").read_text(encoding="utf-8"))
    slim = {
        "format_version": plan["format_version"],
        "resource_changes": [{k: v for k, v in r.items() if k in KEEP} for r in plan["resource_changes"]],
    }
    code = [(HERE / name).read_text(encoding="utf-8").replace("export ", "") for name in ("rules.js", "words.js")]
    script = (HERE / "page" / "page.js").read_text(encoding="utf-8")
    code.append("\n".join(line for line in script.splitlines() if not line.startswith("import ")))
    font = base64.b64encode((HERE / "page" / "text.woff2").read_bytes()).decode()
    html = (HERE / "page" / "source.html").read_text(encoding="utf-8")
    html = html.replace("@@FONT@@", font).replace("@@CODE@@", "\n".join(code))
    return html.replace("@@PLAN@@", json.dumps(slim, separators=(",", ":")).replace("</", "<\\/"))


if __name__ == "__main__":
    (HERE / "index.html").write_text(page(), encoding="utf-8", newline="\n")
