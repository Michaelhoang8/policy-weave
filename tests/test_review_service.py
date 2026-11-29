import concurrent.futures
import copy
import http.client
import json
import sqlite3
import socket
import time
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from weave.cache import Tickets
from weave.contract import DEFAULT_SCOPE, RULES, digest
from weave.evaluate import review
from weave.server import make_server
from weave.store import Conflict, Integrity, Store

ROOT = Path(__file__).resolve().parents[1]


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "receipts.sqlite"
        self.store = Store(self.path)
        self.report = review((ROOT / "fixtures/plans/baseline.json").read_bytes())

    def tearDown(self):
        self.temp.cleanup()

    def request(self):
        return {
            "expected_version": 0,
            "request_id": str(uuid.uuid4()),
            "note": "Controlled local review",
            "evaluation_sha256": digest(self.report),
        }

    def test_atomic_same_revision_race_and_restart_reconciliation(self):
        requests = [self.request(), self.request()]
        gate = threading.Barrier(2)

        def save(request):
            gate.wait()
            try:
                return self.store.save(request, self.report)
            except Conflict:
                return None

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(save, requests))
        self.assertEqual(sum(item is not None for item in results), 1)
        winner = requests[0 if results[0] else 1]
        reopened = Store(self.path)
        self.assertEqual(reopened.reconcile(winner)["revision"], 1)
        self.assertEqual(reopened.save(winner, self.report)["revision"], 1)
        with self.assertRaises(Conflict):
            reopened.reconcile(dict(winner, note="Changed request"))

    def test_receipt_immutability_and_digest_check(self):
        self.store.save(self.request(), self.report)
        with self.store.connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE receipts SET payload='{}'")
        # Explicit corruption fixture: bypass immutable trigger in a private DB.
        with self.store.connect() as connection:
            connection.execute("DROP TRIGGER receipt_no_update")
            connection.execute("UPDATE receipts SET payload='{}'")
        with self.assertRaises(Integrity):
            self.store.get(1)

    def test_tickets_are_owned_bounded_and_expire(self):
        clock = [0.0]
        cache = Tickets(maximum=2, ttl=10, clock=lambda: clock[0])
        report = {"x": [1]}
        token = cache.put(report)
        report["x"].append(2)
        self.assertEqual(cache.get(token), {"x": [1]})
        obtained = cache.get(token)
        obtained["x"].append(3)
        self.assertEqual(cache.get(token), {"x": [1]})
        cache.put({})
        last = cache.put({})
        with self.assertRaises(KeyError):
            cache.get(token)
        clock[0] = 10.0
        with self.assertRaises(KeyError):
            cache.get(last)


class ReviewHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = make_server(Path(self.temp.name) / "review.sqlite", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, method, path, value=None, headers=None, raw=None):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=5
        )
        data = (
            raw
            if raw is not None
            else json.dumps(value).encode()
            if value is not None
            else None
        )
        selected = {"Content-Type": "application/json"} | (headers or {})
        connection.request(method, path, body=data, headers=selected)
        response = connection.getresponse()
        body = response.read()
        status = response.status
        connection.close()
        return status, json.loads(body)

    def payload(self):
        return {
            "plan": (ROOT / "fixtures/plans/baseline.json").read_text(encoding="utf-8"),
            "controls": dict.fromkeys(RULES, True),
            "scope": copy.deepcopy(DEFAULT_SCOPE),
            "exceptions": [],
        }

    def test_actual_evaluate_save_download_reconcile_without_ticket(self):
        status, response = self.request("POST", "/api/evaluate", self.payload())
        self.assertEqual(status, 200)
        request = {
            "ticket": response["ticket"],
            "evaluation_sha256": response["sha256"],
            "expected_version": 0,
            "request_id": str(uuid.uuid4()),
            "note": "Actual loopback request fixture",
        }
        status, receipt = self.request("POST", "/api/receipts", request)
        self.assertEqual(status, 201)
        self.assertEqual(receipt["sha256"], digest(receipt["payload"]))
        self.server.tickets = Tickets()
        self.assertEqual(self.request("POST", "/api/receipts", request)[0], 200)
        self.assertEqual(self.request("GET", "/api/receipts/1/download")[1], receipt)
        self.assertEqual(
            self.request("POST", "/api/receipts", dict(request, note="Changed"))[0], 409
        )

    def test_origin_host_duplicate_nonfinite_and_legacy_routes(self):
        self.assertEqual(
            self.request("GET", "/api/meta", headers={"Host": "attacker.example"})[0],
            400,
        )
        self.assertEqual(
            self.request(
                "POST",
                "/api/evaluate",
                self.payload(),
                headers={"Origin": "https://attacker.example"},
            )[0],
            403,
        )
        for raw in [b'{"plan":0,"plan":1}', b'{"x":NaN}', b"{} {}"]:
            self.assertEqual(self.request("POST", "/api/evaluate", raw=raw)[0], 400)
        self.assertEqual(self.request("GET", "/legacy/api/state")[0], 200)
        self.assertEqual(self.request("GET", "/.runtime/review.sqlite")[0], 404)

    def test_unassessed_resource_is_visible_not_a_global_pass(self):
        payload = self.payload()
        plan = json.loads(payload["plan"])
        for resource in plan["resource_changes"]:
            resource["type"] = "aws_unassessed_fixture"
        payload["plan"] = json.dumps(plan)
        status, response = self.request("POST", "/api/evaluate", payload)
        self.assertEqual(status, 200)
        self.assertEqual(response["report"]["status"], "review-required")
        self.assertEqual(response["report"]["counts"]["evaluated"], 0)
        self.assertFalse(response["report"]["complete_for_profile"])

    def test_dripped_body_cannot_extend_absolute_deadline(self):
        self.server.body_deadline_seconds = 0.2
        connection = socket.create_connection(
            ("127.0.0.1", self.server.server_port), timeout=2
        )
        connection.sendall(
            (
                f"POST /api/evaluate HTTP/1.1\r\nHost: 127.0.0.1:{self.server.server_port}\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n"
            ).encode()
        )
        started = time.monotonic()
        for _ in range(3):
            connection.sendall(b" ")
            time.sleep(0.06)
        response = connection.recv(4096)
        connection.close()
        self.assertIn(b"503", response)
        self.assertLess(time.monotonic() - started, 1)
