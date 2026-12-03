"""SCIM 2.0 resource versioning with entity tags.

A resource store keeps one body per resource identifier plus a version counter and
a modified instant.  The entity tag of a body is a digest of its canonical JSON,
so two bodies that differ only in key order share a tag.  An update walks parse,
shape, canonical, precondition, apply and settle.  Preconditions follow the usual
HTTP order: the none match header is consulted before the match header, the star
form speaks about existence, and only strong tags can satisfy a match.  A refused
update leaves the stored body, version and tag exactly as they were.
"""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid scim object"

STAGES = ["parse", "shape", "canonical", "precondition", "apply", "settle"]

MODES = {
    "default": {"max_operations": 8, "max_body_bytes": 8192},
    "strict": {"max_operations": 2, "max_body_bytes": 512},
}
DEFAULT_MODE = "default"

FIELDS = ("userName", "displayName", "active", "emails")
MAX_EMAILS = 5
MAX_NAME = 64


def limits(mode=DEFAULT_MODE):
    """Return the caps that an update in this mode must obey."""
    if mode not in MODES:
        raise ValueError(ERROR)
    entry = MODES[mode]
    return {
        "mode": mode,
        "max_operations": entry["max_operations"],
        "max_body_bytes": entry["max_body_bytes"],
        "max_emails": MAX_EMAILS,
    }


def canonical_json(value):
    """Compact JSON whose key order never depends on insertion order."""
    return json.dumps(
        value,
        separators=(",", ":"),
        ensure_ascii=True,
        sort_keys=True,
    )


def resource_etag(body):
    """A quoted entity tag over the canonical form of one body."""
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    return '"' + digest[:32] + '"'


def _opaque(tag):
    text = str(tag).strip()
    if text.startswith("W/"):
        text = text[2:]
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        return text[1:-1]
    return text


def _weak_eq(left, right):
    return _opaque(left) == _opaque(right)


def _strong_eq(left, right):
    if str(left).strip().startswith("W/") or str(right).strip().startswith("W/"):
        return False
    return _opaque(left) == _opaque(right)


def parse_etag_list(header):
    """Split a header into tags, keeping any weakness marker."""
    text = str(header).strip()
    if not text:
        raise ValueError(ERROR)
    tags = []
    index = 0
    while index < len(text):
        while index < len(text) and text[index] in " ,":
            index += 1
        if index >= len(text):
            break
        if text[index] == "*":
            tags.append("*")
            index += 1
            continue
        start = index
        if text.startswith("W/", index):
            index += 2
        if index >= len(text) or text[index] != '"':
            raise ValueError(ERROR)
        close = text.find('"', index + 1)
        if close < 0:
            raise ValueError(ERROR)
        tags.append(text[start : close + 1])
        index = close + 1
    if not tags:
        raise ValueError(ERROR)
    if "*" in tags and len(tags) > 1:
        raise ValueError(ERROR)
    return tags


def _matched(tags, etag, weak):
    if etag is None:
        return False
    if "*" in tags:
        return True
    compare = _weak_eq if weak else _strong_eq
    return any(compare(tag, etag) for tag in tags)


def precondition(etag, if_match=None, if_none_match=None):
    """Decide a conditional request for a resource with this current tag."""
    if if_none_match is not None:
        if _matched(parse_etag_list(if_none_match), etag, True):
            return "not_modified"
    if if_match is not None:
        if not _matched(parse_etag_list(if_match), etag, False):
            return "precondition_failed"
    return "proceed"


def _check_body(body):
    if not isinstance(body, dict):
        raise ValueError(ERROR)
    user_name = body.get("userName")
    if not isinstance(user_name, str) or not 1 <= len(user_name) <= MAX_NAME:
        raise ValueError(ERROR)
    if not user_name.isascii() or not user_name.isprintable() or user_name != user_name.strip():
        raise ValueError(ERROR)
    if any(item.isspace() for item in user_name):
        raise ValueError(ERROR)
    if "displayName" in body:
        display = body["displayName"]
        if not isinstance(display, str) or not 1 <= len(display) <= 128:
            raise ValueError(ERROR)
        if not display.isascii() or not display.isprintable():
            raise ValueError(ERROR)
    if "active" in body and not isinstance(body["active"], bool):
        raise ValueError(ERROR)
    if "emails" in body:
        emails = body["emails"]
        if not isinstance(emails, list) or len(emails) > MAX_EMAILS:
            raise ValueError(ERROR)
        for item in emails:
            if not isinstance(item, str) or not 3 <= len(item) <= 128:
                raise ValueError(ERROR)
            if not item.isascii() or item.count("@") != 1 or " " in item:
                raise ValueError(ERROR)


def apply_patch(body, operations):
    """Apply add, replace and remove operations to a copy of the body."""
    current = json.loads(canonical_json(body))
    if not isinstance(operations, list):
        raise ValueError(ERROR)
    seen = set()
    for operation in operations:
        if not isinstance(operation, dict):
            raise ValueError(ERROR)
        op = str(operation.get("op") or "")
        path = str(operation.get("path") or "")
        if op not in ("add", "replace", "remove"):
            raise ValueError(ERROR)
        if not path.startswith("/") or path.count("/") != 1:
            raise ValueError(ERROR)
        key = path[1:]
        if key not in FIELDS:
            raise ValueError(ERROR)
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
        if op == "remove":
            if key not in current:
                raise ValueError(ERROR)
            del current[key]
        else:
            if "value" not in operation:
                raise ValueError(ERROR)
            if op == "add" and key in current:
                raise ValueError(ERROR)
            if op == "replace" and key not in current:
                raise ValueError(ERROR)
            current[key] = operation["value"]
    _check_body(current)
    return current


def resource_view(store, resource_id):
    """Return one stored resource with its current tag."""
    record = store["resources"].get(resource_id)
    if record is None:
        raise KeyError(resource_id)
    return {
        "id": resource_id,
        "body": record["body"],
        "version": record["version"],
        "modified": record["modified"],
        "etag": resource_etag(record["body"]),
    }


def _refuse(result, attempted, reason):
    result["reason"] = reason
    result["stages"] = list(attempted)
    result["etag"] = None
    return result


def update_resource(store, resource_id, operations, if_match=None, if_none_match=None, now=0, mode=DEFAULT_MODE):
    """Run the six stage update and report the first stage that refuses."""
    caps = limits(mode)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "etag": None,
        "version": None,
        "body": None,
        "mode": mode,
    }
    attempted = ["parse"]
    record = store["resources"].get(resource_id)
    if record is None:
        return _refuse(result, attempted, "unknown_resource")
    result["stage"] = "shape"
    attempted.append("shape")
    if not isinstance(operations, list):
        return _refuse(result, attempted, "malformed_operations")
    if len(operations) > caps["max_operations"]:
        return _refuse(result, attempted, "too_many_operations")
    if len(canonical_json(operations)) > caps["max_body_bytes"]:
        return _refuse(result, attempted, "body_too_large")
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        _check_body(record["body"])
    except ValueError:
        return _refuse(result, attempted, "malformed_resource")
    etag = resource_etag(record["body"])
    result["stage"] = "precondition"
    attempted.append("precondition")
    try:
        decision = precondition(etag, if_match=if_match, if_none_match=if_none_match)
    except ValueError:
        return _refuse(result, attempted, "malformed_precondition")
    if decision != "proceed":
        return _refuse(result, attempted, decision)
    result["stage"] = "apply"
    attempted.append("apply")
    try:
        updated = apply_patch(record["body"], operations)
    except ValueError:
        return _refuse(result, attempted, "patch_failed")
    record["body"] = updated
    record["version"] += 1
    record["modified"] = now
    etag = resource_etag(updated)
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="updated",
        stage="settle",
        reason="",
        stages=list(attempted),
        etag=etag,
        version=record["version"],
        body=updated,
    )
    return result


def store_digest(store):
    """A stable digest over every stored version and tag."""
    lines = []
    for key in sorted(store["resources"]):
        record = store["resources"][key]
        lines.append("%s:%d:%s" % (key, record["version"], resource_etag(record["body"])))
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()