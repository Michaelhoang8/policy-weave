"""Shared strict input primitives; failures never include submitted values."""

import hashlib
import json
import re
from datetime import datetime, timezone

RULES = {
    "PW-IAM-001": "Wildcard trust principal",
    "PW-OIDC-001": "Exact GitHub audience",
    "PW-OIDC-002": "Approved GitHub subject",
    "PW-IAM-002": "Wildcard permissions",
    "PW-CRED-001": "Long-lived access key",
    "PW-NET-001": "World-open administrative ports",
}
DEFAULT_SCOPE = {
    "audience": "sts.amazonaws.com",
    "subjects": ["repo:example-org@10001/example-repo@20002:ref:refs/heads/main"],
    "admin_ports": [22, 3389],
}


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("JSON numbers must be finite.")


def check_depth(value, depth=0):
    if depth > 32:
        raise ValueError("JSON nesting exceeds the supported depth.")
    if isinstance(value, dict):
        if len(value) > 10000:
            raise ValueError("JSON object exceeds the supported size.")
        for child in value.values():
            check_depth(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 10000:
            raise ValueError("JSON array exceeds the supported size.")
        for child in value:
            check_depth(child, depth + 1)


def parse(raw, maximum=1_500_000):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not isinstance(raw, bytes) or not 0 < len(raw) <= maximum:
        raise ValueError("JSON body is empty or exceeds the supported size.")
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject_constant
        )
        check_depth(value)
        # Also reject an exponent parsed by Python as an infinite float.
        canonical(value)
    except (UnicodeError, RecursionError, OverflowError) as error:
        raise ValueError("Invalid JSON encoding or depth.") from error
    return value


def canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def exact(value, fields, label="Object"):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError(f"{label} has missing or unsupported fields.")


def text(value, maximum=500, label="Text"):
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= maximum
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError(f"{label} must be bounded, nonempty single-line text.")
    return value


def string_list(value, maximum=100):
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not 0 < len(values) <= maximum:
        raise ValueError("A nonempty bounded string list is required.")
    return [text(item, 2048) for item in values]


def controls(value):
    exact(value, RULES, "Control selection")
    if any(type(item) is not bool for item in value.values()):
        raise ValueError("Control selections must be booleans.")
    return dict(value)


def scope(value):
    exact(value, ["audience", "subjects", "admin_ports"], "Scope")
    audience = text(value["audience"], 256, "Audience")
    subjects = string_list(value["subjects"], 32)
    if len(set(subjects)) != len(subjects) or any(
        "*" in item or "?" in item for item in subjects
    ):
        raise ValueError("Approved subjects must be distinct exact strings.")
    ports = value["admin_ports"]
    if (
        not isinstance(ports, list)
        or not 1 <= len(ports) <= 32
        or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
        or len(set(ports)) != len(ports)
    ):
        raise ValueError(
            "Administrative ports must be distinct integers from 1 to 65535."
        )
    return {
        "audience": audience,
        "subjects": sorted(subjects),
        "admin_ports": sorted(ports),
    }


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value
    ):
        raise ValueError("Use an explicit UTC instant with second precision.")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as error:
        raise ValueError("Invalid UTC instant.") from error


def utc_now():
    return (
        datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
