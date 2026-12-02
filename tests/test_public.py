"""Public smoke tests for SCIM resource versioning."""

from __future__ import annotations

import pytest

from scimetag import (
    apply_patch,
    canonical_json,
    limits,
    parse_etag_list,
    precondition,
    resource_etag,
    resource_view,
    update_resource,
)

BODY = {"id": "u-1", "userName": "alice", "active": True}


def seed():
    return {"resources": {"u-1": {"body": dict(BODY), "version": 1, "modified": 0}}}


def test_limits_follow_the_mode() -> None:
    default = limits()
    assert default["mode"] == "default"
    assert (default["max_operations"], default["max_body_bytes"]) == (8, 8192)
    assert default["max_emails"] == 5
    strict = limits("strict")
    assert (strict["max_operations"], strict["max_body_bytes"]) == (2, 512)
    with pytest.raises(ValueError):
        limits("wide")


def test_etag_ignores_key_order() -> None:
    one = {"userName": "alice", "active": True, "id": "u-1"}
    two = {"id": "u-1", "active": True, "userName": "alice"}
    assert canonical_json(one) == '{"active":true,"id":"u-1","userName":"alice"}'
    assert canonical_json({"b": [2, 1], "a": {"z": 1, "y": 2}}) == '{"a":{"y":2,"z":1},"b":[2,1]}'
    assert resource_etag(one) == resource_etag(two)
    assert resource_etag(one) != resource_etag({"userName": "alice", "active": False, "id": "u-1"})
    tag = resource_etag(BODY)
    assert tag.startswith('"') and tag.endswith('"')
    assert len(tag) == 34
    assert resource_etag(one) == resource_etag({"id": "u-1", "active": True, "userName": "alice"})


def test_preconditions_follow_http_order() -> None:
    tag = resource_etag(BODY)
    assert precondition(tag, if_match=tag) == "proceed"
    assert precondition(tag, if_none_match=tag) == "not_modified"
    assert precondition(tag, if_none_match="W/" + tag) == "not_modified"
    assert precondition(tag, if_match="W/" + tag) == "precondition_failed"
    assert precondition(tag, if_match="*") == "proceed"
    assert precondition(None, if_match="*") == "precondition_failed"
    assert precondition(None, if_none_match="*") == "proceed"
    assert precondition(tag, if_none_match="*") == "not_modified"
    assert precondition(tag, if_match='"deadbeef"', if_none_match=tag) == "not_modified"
    assert precondition(tag, if_match=tag, if_none_match='"deadbeef"') == "proceed"
    with pytest.raises(ValueError):
        precondition(tag, if_match="unquoted")
    with pytest.raises(ValueError):
        precondition(tag, if_none_match="")


def test_patch_operations_are_strict() -> None:
    patched = apply_patch(
        BODY,
        [
            {"op": "replace", "path": "/userName", "value": "alice2"},
            {"op": "add", "path": "/displayName", "value": "Alice"},
            {"op": "remove", "path": "/active"},
        ],
    )
    assert patched == {"id": "u-1", "userName": "alice2", "displayName": "Alice"}
    assert "active" not in patched
    for broken in (
        [{"op": "add", "path": "/userName", "value": "x"}],
        [{"op": "replace", "path": "/displayName", "value": "x"}],
        [{"op": "remove", "path": "/displayName"}],
        [{"op": "move", "path": "/userName"}],
        [{"op": "replace", "path": "userName", "value": "x"}],
        [{"op": "replace", "path": "/userName"}],
        [
            {"op": "replace", "path": "/userName", "value": "a"},
            {"op": "remove", "path": "/userName"},
        ],
        [{"op": "replace", "path": "/emails", "value": ["a@b", "c@d", "e@f", "g@h", "i@j", "k@l"]}],
    ):
        with pytest.raises(ValueError):
            apply_patch(BODY, broken)


def test_update_bumps_version_and_returns_the_new_tag() -> None:
    store = seed()
    view = resource_view(store, "u-1")
    assert view["version"] == 1
    assert view["etag"] == resource_etag(BODY)
    first = update_resource(
        store,
        "u-1",
        [{"op": "replace", "path": "/userName", "value": "bob"}],
        if_match=view["etag"],
        now=10,
    )
    assert first["state"] == "updated"
    assert first["stage"] == "settle"
    assert first["stages"] == ["parse", "shape", "canonical", "precondition", "apply", "settle"]
    assert first["version"] == 2
    assert first["etag"] == resource_etag({"id": "u-1", "userName": "bob", "active": True})
    assert first["etag"] != view["etag"]
    current = resource_view(store, "u-1")
    assert current["version"] == 2
    assert current["body"]["userName"] == "bob"
    stale = update_resource(
        store,
        "u-1",
        [{"op": "replace", "path": "/userName", "value": "carol"}],
        if_match=view["etag"],
        now=11,
    )
    assert stale["state"] == "rejected"
    assert stale["stage"] == "precondition"
    assert stale["reason"] == "precondition_failed"
    assert stale["stages"] == ["parse", "shape", "canonical", "precondition"]
    assert stale["etag"] is None
    assert resource_view(store, "u-1")["version"] == 2