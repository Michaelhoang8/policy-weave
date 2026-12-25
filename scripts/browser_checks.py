"""Actual hosted-CI Chromium workflows. Run only with an available browser runtime."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main():
    evidence = ROOT / "evidence/browser-ci"
    evidence.mkdir(parents=True, exist_ok=True)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    checks = []
    with (
        tempfile.TemporaryDirectory(prefix="policy-weave-browser-") as directory,
        (evidence / "server.log").open("wb") as log,
    ):
        process = subprocess.Popen(
            [
                sys.executable,
                "run.py",
                "--port",
                str(port),
                "--db",
                str(Path(directory) / "reviews.sqlite"),
            ],
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 20
            while True:
                if process.poll() is not None:
                    raise RuntimeError("Owned test server exited during startup.")
                try:
                    with urlopen(origin + "/api/meta", timeout=1) as response:
                        assert response.status == 200
                    break
                except URLError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                context = browser.new_context(
                    viewport={"width": 1440, "height": 1000}, reduced_motion="reduce"
                )
                page = context.new_page()
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                try:
                    page.goto(origin)
                    expect(page.locator(".outcome")).to_contain_text("5 blocking")
                    expect(page.locator(".outcome")).to_contain_text("2 review gaps")
                    expect(page.locator(".notice")).to_contain_text("OPA v1.23.0")
                    assert not errors, errors
                    page.evaluate("document.fonts.ready")
                    assert page.evaluate("document.fonts.check('16px SUSE')")
                    page.locator(".resource").filter(has_text="iam_role").click()
                    page.set_viewport_size({"width": 1360, "height": 850})
                    page.screenshot(
                        path=str(evidence / "plan-review.jpg"), type="jpeg", quality=78
                    )
                    page.set_viewport_size({"width": 1440, "height": 1000})
                    checks.append(
                        "Boot reaches actual five-finding OPA report without proxy-clone error; bundled SUSE loaded."
                    )
                    page.get_by_role("button", name="Compare", exact=True).click()
                    page.get_by_role(
                        "button", name="Compare candidates", exact=True
                    ).click()
                    expect(page.locator(".comparison-summary")).to_contain_text(
                        "5 findings removed"
                    )
                    expect(page.locator(".comparison-summary")).to_contain_text(
                        "2 / 2 review gaps remain"
                    )
                    expect(page.get_by_label("Resource", exact=True)).to_have_value(
                        "aws_iam_role.release"
                    )
                    expect(page.locator(".compare-editors")).to_contain_text(
                        "StringEquals"
                    )
                    page.screenshot(
                        path=str(evidence / "comparison.jpg"), type="jpeg", quality=78
                    )
                    checks.append(
                        "Two actual candidate evaluations expose five removed findings and preserved completeness gaps."
                    )
                    stale = context.new_page()
                    stale.goto(origin)
                    expect(stale.locator(".outcome")).to_contain_text("5 blocking")
                    page.get_by_role("button", name="Plan review", exact=True).click()
                    page.locator(".resource").filter(has_text="iam_role").click()
                    page.get_by_role(
                        "button", name="Review exception", exact=True
                    ).click()
                    page.get_by_label("Reviewer label", exact=True).fill(
                        "CI workflow fixture"
                    )
                    page.get_by_label("Reason", exact=True).fill(
                        "Controlled short-lived exception; no cloud approval"
                    )
                    page.get_by_role(
                        "button", name="Apply scoped exception", exact=True
                    ).click()
                    expect(page.locator(".outcome")).to_contain_text("4 blocking")
                    checks.append(
                        "Scoped exception is re-evaluated by the server and leaves the finding visible."
                    )
                    page.get_by_role("button", name="Save receipt", exact=True).click()
                    page.get_by_label("Review note", exact=True).fill(
                        "CI receipt with a scoped exception"
                    )
                    page.get_by_role(
                        "button", name="Save immutable receipt", exact=True
                    ).click()
                    expect(
                        page.get_by_role("heading", name="Review receipts", exact=True)
                    ).to_be_visible()
                    with page.expect_download() as download:
                        page.get_by_role(
                            "link", name="Download JSON", exact=True
                        ).click()
                    target = evidence / "receipt.json"
                    download.value.save_as(target)
                    receipt = json.loads(target.read_text(encoding="utf-8"))
                    canonical = json.dumps(
                        receipt["payload"],
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                        allow_nan=False,
                    ).encode()
                    assert hashlib.sha256(canonical).hexdigest() == receipt["sha256"]
                    assert receipt["payload"]["review"]["counts"]["blocking"] == 4
                    stale.get_by_role("button", name="Save receipt", exact=True).click()
                    stale.get_by_label("Review note", exact=True).fill(
                        "Stale browser draft must survive"
                    )
                    stale.get_by_role(
                        "button", name="Save immutable receipt", exact=True
                    ).click()
                    expect(stale.get_by_role("alert")).to_contain_text(
                        "Another review was saved"
                    )
                    expect(stale.get_by_label("Review note", exact=True)).to_have_value(
                        "Stale browser draft must survive"
                    )
                    checks.append(
                        "Actual JSON download digest verified; stale second-tab save is rejected with draft retained."
                    )
                    page.reload()
                    expect(page.locator(".outcome")).to_contain_text("5 blocking")
                    page.get_by_role("button", name="Receipts", exact=True).click()
                    expect(page.locator(".receipt-list")).to_contain_text(
                        "CI receipt with a scoped exception"
                    )
                    checks.append(
                        "Immutable history survives a real browser reload; unsaved plan drafts are intentionally not persisted."
                    )
                    page.set_viewport_size({"width": 390, "height": 844})
                    page.get_by_role("button", name="Plan review", exact=True).click()
                    assert page.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth"
                    )
                    page.goto(origin + "/legacy")
                    assert page.url.endswith("/legacy/")
                    expect(page.locator("#evaluate")).to_be_enabled()
                    page.locator("#evaluate").click()
                    expect(page.locator("#decision-word")).to_have_text("ALLOW")
                    page.locator("#example").select_option("3")
                    page.locator("#evaluate").click()
                    expect(page.locator("#decision-word")).to_have_text("DENY")
                    assert "SUSE" in page.evaluate(
                        "getComputedStyle(document.body).fontFamily"
                    )
                    assert not errors, errors
                    checks.append(
                        "390px layout has no document overflow; legacy redirect, native API and bundled dark font work."
                    )
                except BaseException:
                    page.screenshot(path=str(evidence / "failure.png"), timeout=10000)
                    (evidence / "failure.html").write_text(
                        page.content(), encoding="utf-8"
                    )
                    raise
                finally:
                    browser.close()
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        report = {
            "status": "passed",
            "checks": checks,
            "runner": os.environ.get("GITHUB_RUN_ID", "local invocation"),
            "head": os.environ.get("GITHUB_SHA", "unreported"),
            "scope": "Actual Chromium and local HTTP/OPA/SQLite workflow; this is not a comprehensive accessibility or production-security audit.",
            "source_sha256": {
                name: hashlib.sha256(
                    (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
                ).hexdigest()
                for name in [
                    "web/src/App.svelte",
                    "web/src/Editor.svelte",
                    "web/src/style.css",
                    "scripts/browser_checks.py",
                ]
            },
        }
        (evidence / "report.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        print(json.dumps(report))


if __name__ == "__main__":
    main()
