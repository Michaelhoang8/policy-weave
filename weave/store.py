"""Immutable, hash-checked review receipts with optimistic revision fencing."""

import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path

from .contract import canonical, digest, exact, text, utc_now


class Conflict(ValueError):
    pass


class Integrity(RuntimeError):
    pass


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS receipts (
                    revision INTEGER PRIMARY KEY,
                    request_id TEXT NOT NULL UNIQUE,
                    request_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    payload_hash TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS receipt_no_update BEFORE UPDATE ON receipts
                BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS receipt_no_delete BEFORE DELETE ON receipts
                BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;
            """)

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=FULL")
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    @staticmethod
    def decode(row):
        payload = json.loads(row["payload"])
        if digest(payload) != row["payload_hash"]:
            raise Integrity("Stored receipt hash mismatch; review is unavailable.")
        return {
            "revision": row["revision"],
            "created_at": row["created_at"],
            "sha256": row["payload_hash"],
            "payload": payload,
        }

    def state(self):
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM receipts ORDER BY revision DESC LIMIT 100"
            ).fetchall()
        history = []
        for row in rows:
            decoded = self.decode(row)
            history.append(
                {key: decoded[key] for key in ["revision", "created_at", "sha256"]}
                | {
                    "status": decoded["payload"]["review"]["status"],
                    "note": decoded["payload"]["note"],
                }
            )
        return {"version": history[0]["revision"] if history else 0, "history": history}

    def get(self, revision):
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM receipts WHERE revision=?", (revision,)
            ).fetchone()
        if row is None:
            raise KeyError("Receipt not found.")
        return self.decode(row)

    @staticmethod
    def request_identity(request):
        exact(
            request,
            ["expected_version", "request_id", "note", "evaluation_sha256"],
            "Save request",
        )
        version = request["expected_version"]
        if type(version) is not int or not 0 <= version <= 1_000_000:
            raise ValueError("Expected version must be a nonnegative integer.")
        try:
            identifier = str(uuid.UUID(request["request_id"]))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("Request ID must be a UUID.") from error
        note = text(request["note"], 1000, "Review note")
        value = request["evaluation_sha256"]
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
        ):
            raise ValueError("Evaluation digest must be a SHA-256 value.")
        return identifier, version, note, digest(request)

    def reconcile(self, request):
        identifier, _, _, request_hash = self.request_identity(request)
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM receipts WHERE request_id=?", (identifier,)
            ).fetchone()
        if row is None:
            return None
        if row["request_hash"] != request_hash:
            raise Conflict("This request ID already identifies a different save.")
        return self.decode(row)

    def save(self, request, review):
        identifier, version, note, request_hash = self.request_identity(request)
        if digest(review) != request["evaluation_sha256"]:
            raise ValueError("Evaluation digest does not match the server ticket.")
        # A persisted request can be reconciled after a lost response/restart,
        # without trusting a client-supplied report or requiring a live ticket.
        payload = {"note": note, "review": review}
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            prior = connection.execute(
                "SELECT * FROM receipts WHERE request_id=?", (identifier,)
            ).fetchone()
            if prior is not None:
                if prior["request_hash"] != request_hash:
                    raise Conflict(
                        "This request ID already identifies a different save."
                    )
                return self.decode(prior)
            current = connection.execute(
                "SELECT COALESCE(MAX(revision),0) FROM receipts"
            ).fetchone()[0]
            if version != current:
                raise Conflict(
                    "Another review was saved. Reload history before saving; your draft is retained."
                )
            created = utc_now()
            connection.execute(
                "INSERT INTO receipts VALUES (?,?,?,?,?,?)",
                (
                    current + 1,
                    identifier,
                    request_hash,
                    created,
                    canonical(payload).decode("utf-8"),
                    digest(payload),
                ),
            )
            row = connection.execute(
                "SELECT * FROM receipts WHERE revision=?", (current + 1,)
            ).fetchone()
            return self.decode(row)
