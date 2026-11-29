"""Loopback-only local review service and preserved ABAC laboratory."""

import json
import mimetypes
import re
import sqlite3
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import run as legacy
from store import Store as LegacyStore

from . import contract
from .cache import Tickets
from .evaluate import ROOT, Unavailable, compare, pack_identity, review
from .store import Conflict, Integrity, Store

STATIC = ROOT / "web/dist"


class Handler(legacy.Handler):
    def reply(self, status, value, mime="application/json", attachment=None):
        body = value if isinstance(value, bytes) else contract.canonical(value)
        self.send_response(status)
        self.send_header(
            "Content-Type",
            mime
            + (
                "; charset=utf-8"
                if mime.startswith("text/") or mime == "application/json"
                else ""
            ),
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        if attachment:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{attachment}"'
            )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get("Transfer-Encoding")
            or len(lengths) != 1
            or not lengths[0].isdigit()
            or not 0 < int(lengths[0]) <= 2_000_000
        ):
            raise ValueError("Provide one JSON body of at most 2 MB.")
        if (
            self.headers.get("Content-Type", "").split(";")[0].strip()
            != "application/json"
        ):
            raise ValueError("Use application/json.")
        remaining = int(lengths[0])
        chunks = []
        deadline = time.monotonic() + self.server.body_deadline_seconds
        while remaining:
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise TimeoutError("Request body deadline exceeded.")
            self.connection.settimeout(budget)
            chunk = self.rfile.read1(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        self.connection.settimeout(10)
        raw = b"".join(chunks)
        if len(raw) != int(lengths[0]):
            raise ValueError("Incomplete request body.")
        return contract.parse(raw, 2_000_000)

    def evaluate_request(self, value):
        contract.exact(value, ["plan", "controls", "scope", "exceptions"], "Evaluation")
        if not isinstance(value["plan"], str):
            raise ValueError("Plan must be submitted as its exact JSON text.")
        report = review(
            value["plan"], value["controls"], value["scope"], value["exceptions"]
        )
        return {
            "ticket": self.server.tickets.put(report),
            "sha256": contract.digest(report),
            "report": report,
        }

    def handle_request(self):
        try:
            hosts = self.headers.get_all("Host", [])
            accepted = {
                f"127.0.0.1:{self.server.server_port}",
                f"localhost:{self.server.server_port}",
            }
            if len(hosts) != 1 or hosts[0].lower() not in accepted:
                return self.reply(
                    400, {"error": "Use this service's loopback Host and port."}
                )
            path = urlsplit(self.path).path
            if path == "/legacy" and self.command in ("GET", "HEAD"):
                self.send_response(308)
                self.send_header("Location", "/legacy/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.command not in ("GET", "HEAD"):
                origins = self.headers.get_all("Origin", [])
                if len(origins) > 1 or (
                    origins
                    and origins[0] not in {"http://" + host for host in accepted}
                ):
                    return self.reply(
                        403, {"error": "Cross-origin requests are rejected."}
                    )
                if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
                    return self.reply(
                        403, {"error": "Use the local review page for browser writes."}
                    )
            if path == "/legacy" or path.startswith("/legacy/"):
                self.path = path.removeprefix("/legacy") or "/"
                return super().handle_request()
            if self.command in ("GET", "HEAD"):
                if path == "/api/meta":
                    return self.reply(
                        200,
                        {
                            "rules": contract.RULES,
                            "scope": contract.DEFAULT_SCOPE,
                            "pack": pack_identity(),
                            "examples": ["baseline", "hardened"],
                            "source": json.loads(
                                (ROOT / "sources/extraction.json").read_text(
                                    encoding="utf-8"
                                )
                            ),
                        },
                    )
                if path == "/api/history":
                    return self.reply(200, self.server.reviews.state())
                match = re.fullmatch(
                    r"/api/receipts/([1-9][0-9]{0,6})(/download)?", path
                )
                if match:
                    receipt = self.server.reviews.get(int(match[1]))
                    if not match[2]:
                        receipt["display_json"] = json.dumps(
                            receipt, ensure_ascii=False, indent=2
                        )
                    return self.reply(
                        200,
                        receipt,
                        attachment=f"policy-weave-review-{match[1]}.json"
                        if match[2]
                        else None,
                    )
                match = re.fullmatch(r"/api/examples/(baseline|hardened)", path)
                if match:
                    body = (ROOT / f"fixtures/plans/{match[1]}.json").read_text(
                        encoding="utf-8"
                    )
                    return self.reply(
                        200,
                        {
                            "name": match[1],
                            "plan": body,
                            "label": "Actual Terraform-generated local fixture; not a deployed AWS account.",
                        },
                    )
                match = re.fullmatch(r"/api/source/(trust|manifest)", path)
                if match:
                    relative = (
                        "fixtures/terraform/published-trust.json"
                        if match[1] == "trust"
                        else "sources/aws-actions/manifest.json"
                    )
                    return self.reply(200, (ROOT / relative).read_bytes())
                if path == "/":
                    file = STATIC / "index.html"
                elif (
                    re.fullmatch(r"/(assets|fonts)/[A-Za-z0-9_.\-/]+", path)
                    and ".." not in path
                ):
                    file = STATIC / path.lstrip("/")
                else:
                    return self.reply(404, {"error": "Not found."})
                if not file.is_file() or not file.resolve().is_relative_to(
                    STATIC.resolve()
                ):
                    return self.reply(
                        404, {"error": "Build the local web application first."}
                    )
                return self.reply(
                    200,
                    file.read_bytes(),
                    mimetypes.guess_type(file.name)[0] or "application/octet-stream",
                )
            if self.command != "POST":
                return self.reply(405, {"error": "Method not supported."})
            value = self.read_body()
            if path == "/api/evaluate":
                return self.reply(200, self.evaluate_request(value))
            if path == "/api/compare":
                contract.exact(value, ["left", "right"], "Comparison")
                a = self.evaluate_request(value["left"])
                b = self.evaluate_request(value["right"])
                return self.reply(
                    200,
                    {"left": a, "right": b, "delta": compare(a["report"], b["report"])},
                )
            if path == "/api/receipts":
                contract.exact(
                    value,
                    [
                        "ticket",
                        "expected_version",
                        "request_id",
                        "note",
                        "evaluation_sha256",
                    ],
                    "Receipt request",
                )
                request = {key: item for key, item in value.items() if key != "ticket"}
                prior = self.server.reviews.reconcile(request)
                if prior:
                    return self.reply(200, prior)
                report = self.server.tickets.get(value["ticket"])
                return self.reply(201, self.server.reviews.save(request, report))
            return self.reply(404, {"error": "Not found."})
        except KeyError as error:
            return self.reply(404, {"error": str(error).strip("'")})
        except Conflict as error:
            return self.reply(409, {"error": str(error)})
        except Integrity as error:
            return self.reply(500, {"error": str(error)})
        except (ValueError, UnicodeError, RecursionError) as error:
            return self.reply(400, {"error": str(error)})
        except (Unavailable, sqlite3.OperationalError, TimeoutError) as error:
            return self.reply(
                503,
                {
                    "error": str(error)
                    if isinstance(error, Unavailable)
                    else "Local service busy; retry shortly."
                },
            )

    do_GET = handle_request
    do_HEAD = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_DELETE = handle_request


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16
    body_deadline_seconds = 10

    def __init__(self, address, handler):
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def make_server(path, port=8907):
    server = Server(("127.0.0.1", port), Handler)
    server.reviews = Store(path)
    server.store = LegacyStore(Path(path).with_name("legacy-policies.sqlite3"))
    server.tickets = Tickets()
    return server
