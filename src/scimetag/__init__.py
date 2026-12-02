"""Public interface for the sec8-scim-etag exercise."""

from .etag import (
    DEFAULT_MODE,
    ERROR,
    MODES,
    STAGES,
    apply_patch,
    canonical_json,
    limits,
    parse_etag_list,
    precondition,
    resource_etag,
    resource_view,
    store_digest,
    update_resource,
)

__all__ = [
    "STAGES",
    "MODES",
    "DEFAULT_MODE",
    "ERROR",
    "limits",
    "canonical_json",
    "resource_etag",
    "parse_etag_list",
    "precondition",
    "apply_patch",
    "resource_view",
    "update_resource",
    "store_digest",
]