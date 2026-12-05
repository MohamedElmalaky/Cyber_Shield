"""Evidence-complete original-event retrieval for SIEM alert investigations.

The Kibana Discover UI is only a visualization of the underlying indexed
documents.  This module retrieves those actual documents so an investigation
works from the same evidence an analyst would inspect in Discover:

1.  Alert lookup in the detection engine (``kibana.alert.uuid``) returns the
    alert document whose ``kibana.alert.ancestors`` entries carry the exact
    ``(_index, _id)`` of the original source event.
2.  The ancestor documents are fetched verbatim from Elasticsearch over
    verified TLS (``ES_URL`` + cluster CA; verification is never bypassed).
3.  Neighbour events are correlated through bounded, explainable strategies
    and labelled with a correlation ``method``/``strength``:
      * ``exact``       -- listed in the alert ancestors (or resolved by an
                           exact ``_id`` search).
      * ``strong``      -- same ``winlog.record_id`` + channel, the same
                           ``winlog.activity_id`` (one execution activity),
                           or the same process identity on the same host
                           inside the bounded window.
      * ``contextual``  -- same host + same ``winlog.channel`` inside the
                           bounded time window (explicitly lower confidence).
4.  Everything is packaged into a stable, versioned ``evidence_package``
    (schema ``evidence.v1``) that preserves provenance, original timestamps
    and (redacted) original fields, and reports retrieval failures honestly
    per stage.  Unreachable Elasticsearch, missing indices or capped result
    sets are never presented as "no events found" -- the retrieval status and
    per-stage errors say exactly what happened.

Secrets and authentication material are redacted before the package leaves
the collector (reports, prompts, bot context).  Command lines and event
messages are preserved because they are the evidence itself.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from siem_soc_assistant import (  # TLS-verified plumbing; local-only defaults preserved
    DEFAULT_ES_URL,
    DEFAULT_KIBANA_USERNAME,
    DEFAULT_KIBANA_URL,
    KibanaReadClient,
    ServiceError,
    _es_transport,
)

EVIDENCE_PACKAGE_SCHEMA = "evidence_package"
EVIDENCE_PACKAGE_VERSION = "1.0"
EVIDENCE_SCHEMA_VERSION = "evidence.v1"

# --- correlation strength tiers -------------------------------------------------
STRENGTH_EXACT = "exact"
STRENGTH_STRONG = "strong"
STRENGTH_CONTEXTUAL = "contextual"

# Sprint 3 — user-identity correlation fields, in collection order. Only
# human-readable identities are used; opaque IDs/SIDs are filtered at query time.
_USER_CORRELATION_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("user.name", "user_identity_direct"),
    ("winlog.user.name", "user_identity_winlog"),
    ("winlog.event_data.SubjectUserName", "user_identity_subject"),
    ("winlog.event_data.TargetUserName", "user_identity_target"),
)

# --- retrieval status taxonomy ---------------------------------------------------
STATUS_COMPLETE = "complete"
STATUS_PARTIAL = "partial"
STATUS_FAILED = "failed"
STATUS_NO_IDENTIFIERS = "no_identifiers"
STATUS_UNAVAILABLE = "unavailable"


def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 10_000) -> int:
    try:
        raw = str(os.environ.get(name, "")).strip()
        value = int(raw) if raw else default
    except (TypeError, ValueError):
        return default
    return max(minimum, min(int(value), maximum))


@dataclass
class PipelineConfig:
    """Bounded, deterministic retrieval configuration (safe defaults)."""

    max_exact_events: int = field(default_factory=lambda: _env_int("SIEM_EVENT_MAX_EXACT", 8, 1, 64))
    max_strong_events: int = field(default_factory=lambda: _env_int("SIEM_EVENT_MAX_STRONG", 10, 0, 64))
    # Sprint 3: user-identity correlation, gated off by default (0). Enable via
    # SIEM_EVENT_MAX_STRONG_USER. Only real user identity fields are correlated.
    max_strong_user_events: int = field(
        default_factory=lambda: _env_int("SIEM_EVENT_MAX_STRONG_USER", 0, 0, 64)
    )
    max_context_events: int = field(default_factory=lambda: _env_int("SIEM_EVENT_MAX_CONTEXT", 6, 0, 64))
    max_total_events: int = field(default_factory=lambda: _env_int("SIEM_EVENT_MAX_DOCUMENTS", 25, 1, 200))
    window_before_s: int = field(default_factory=lambda: _env_int("SIEM_EVENT_WINDOW_BEFORE_S", 600, 30, 86_400))
    window_after_s: int = field(default_factory=lambda: _env_int("SIEM_EVENT_WINDOW_AFTER_S", 300, 30, 86_400))
    request_timeout_s: int = field(default_factory=lambda: _env_int("SIEM_EVENT_REQUEST_TIMEOUT_S", 15, 1, 120))
    string_cap: int = field(default_factory=lambda: _env_int("SIEM_EVENT_STRING_CAP", 2000, 50, 200_000))
    doc_cap_chars: int = field(default_factory=lambda: _env_int("SIEM_EVENT_DOC_CAP_CHARS", 8000, 200, 200_000))
    es_url: str = field(default_factory=lambda: os.environ.get("ES_URL", DEFAULT_ES_URL))
    es_username: str = field(default_factory=lambda: os.environ.get("ES_USERNAME", DEFAULT_KIBANA_USERNAME))
    kibana_url: str = field(default_factory=lambda: os.environ.get("KIBANA_URL", DEFAULT_KIBANA_URL))
    kibana_username: str = field(default_factory=lambda: os.environ.get("KIBANA_USERNAME", DEFAULT_KIBANA_USERNAME))
    # Query-driven discovery bounds (additive; safe defaults preserve legacy behavior).
    max_discovery_queries: int = field(default_factory=lambda: _env_int("SIEM_QUERY_MAX_QUERIES", 20, 1, 64))
    max_query_results: int = field(default_factory=lambda: _env_int("SIEM_QUERY_MAX_RESULTS", 25, 1, 200))
    max_evidence_bytes: int = field(default_factory=lambda: _env_int("SIEM_QUERY_MAX_EVIDENCE_BYTES", 2_000_000, 10_000, 50_000_000))
    max_query_execution_s: int = field(default_factory=lambda: _env_int("SIEM_QUERY_MAX_EXECUTION_S", 25, 1, 300))
    max_query_pages: int = field(default_factory=lambda: _env_int("SIEM_QUERY_MAX_PAGES", 3, 1, 20))
    mapping_enabled: bool = field(default_factory=lambda: os.environ.get("SIEM_QUERY_MAPPING", "1").strip().lower() not in {"0", "false", "no", "off"})

    @classmethod
    def from_env(cls) -> "PipelineConfig":
        return cls()


# Indirection for testing (defaults to the verified-TLS transport in
# siem_soc_assistant; https URLs without a cluster CA are refused, never
# downgraded).
ES_TRANSPORT: Callable[[str, str, Dict[str, str], Optional[bytes], int], Tuple[int, Any]] = _es_transport
KIBANA_FACTORY: Callable[[str, str, int], Any]  # (url, username, timeout) -> client

REDACTED = "[REDACTED]"


def _default_kibana_factory(url: str, username: str, timeout: int) -> Any:
    return KibanaReadClient(
        base_url=url,
        username=username,
        password=os.environ.get("KIBANA_PASSWORD", ""),
        timeout=timeout,
    )


# --------------------------------------------------------------------------- #
# Secret redaction
# --------------------------------------------------------------------------- #

_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|credential|authorization|bearer)",
    re.IGNORECASE,
)

_SECRET_CONTENT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----"),
        "[PEM BLOCK REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key)\b"
            r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(r"(?i)\b(authorization|bearer)\b(\s*[:=]?\s*)([A-Za-z0-9\-._+/=]{8,})"),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9]{12,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
)


def redact_text(text: Any) -> str:
    """Redact secret material inside a string while preserving context labels."""
    value = str(text)
    for pattern, replacement in _SECRET_CONTENT_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def redact_value(value: Any, key: Optional[str] = None) -> Any:
    """Recursively redact an evidence tree before it leaves the collector."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if _SECRET_KEY_RE.search(str(k)) and not isinstance(v, (dict, list)):
                out[k] = REDACTED if v else v
            else:
                out[k] = redact_value(v, k)
        return out
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


# --------------------------------------------------------------------------- #
# Time helpers
# --------------------------------------------------------------------------- #

_TS_NANO_RE = re.compile(r"\.(\d{7,})")
_TS_OFFSET_RE = re.compile(r"^(.*?)([+-]\d{2})(\d{2})$")


def parse_es_timestamp(raw: Any) -> Optional[datetime]:
    """Parse an ES ISO timestamp (tolerates nanoseconds); naive values -> UTC."""
    if raw is None or isinstance(raw, (dict, list)):
        return None
    text = str(raw).strip().strip('"')
    if not text:
        return None
    match = _TS_NANO_RE.search(text)
    if match:
        start, end = match.span(1)
        text = text[:start] + match.group(1)[:6] + text[end:]
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    offset = _TS_OFFSET_RE.match(text)
    if offset:
        text = f"{offset.group(1)}{offset.group(2)}:{offset.group(3)}"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------- #
# Small structural helpers
# --------------------------------------------------------------------------- #


def _nested(source: Dict[str, Any], *path: str) -> Any:
    current: Any = source
    for part in path:
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _first_not_none(*values: Any) -> Any:
    for value in values:
        if value not in (None, ""):
            return value
    return None


def _cap_string(value: Any, limit: int) -> str:
    text = str(value)
    if len(text) > limit:
        return text[:limit] + "...[truncated]"
    return text


def _compact_error(body: Any, limit: int = 200) -> str:
    if isinstance(body, str):
        return redact_text(_cap_string(body, limit))
    try:
        return redact_text(_cap_string(json.dumps(body, ensure_ascii=False), limit))
    except (TypeError, ValueError):
        return redact_text(_cap_string(str(body), limit))


def _host_fields(source: Dict[str, Any]) -> Tuple[Any, Any]:
    """(host.name-style, agent.name-style) values, None when absent."""
    host = _nested(source, "host", "name") or _nested(source, "host", "hostname")
    agent = _nested(source, "agent", "name") or _nested(source, "agent", "hostname")
    winlog_host = _nested(source, "winlog", "computer_name")
    return host, (agent or winlog_host)


def _cap_event_strings(source: Dict[str, Any], limit: int) -> Dict[str, Any]:
    """Structural copy of an event _source with each string capped."""

    def _cap(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: _cap(v) for k, v in node.items()}
        if isinstance(node, list):
            capped = [_cap(item) for item in node[:50]]
            if len(node) > 50:
                capped.append(f"...[{len(node) - 50} more items omitted]")
            return capped
        if isinstance(node, str):
            return _cap_string(node, limit)
        return node

    return {key: _cap(value) for key, value in (source or {}).items()}


# --------------------------------------------------------------------------- #
# Stage: alert lookup (detection engine)
# --------------------------------------------------------------------------- #


def _lookup_alert_document(
    config: PipelineConfig, kibana: Any, alert_id: str, stages: Dict[str, Any]
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return (alert_source_doc, note). Never raises; failures land in stages."""
    client = kibana
    if client is None:
        try:
            client = _default_kibana_factory(
                config.kibana_url, config.kibana_username, config.request_timeout_s
            )
        except (ValueError, ServiceError, OSError) as exc:
            stages["alert_lookup"] = {"status": "skipped", "reason": _cap_string(str(exc), 200)}
            return None, f"alert document not looked up: {_cap_string(str(exc), 160)}"
    try:
        payload = {"size": 1, "query": {"term": {"kibana.alert.uuid": alert_id}}}
        body = client._request(
            "POST", "/api/detection_engine/signals/search", payload, timeout=config.request_timeout_s
        )
    except ServiceError as exc:
        stages["alert_lookup"] = {
            "status": "error",
            "error": f"kibana detection-engine lookup failed ({exc.kind}): {_cap_string(str(exc), 180)}",
        }
        return None, f"alert document unavailable ({exc.kind})"
    except (OSError, TimeoutError, TypeError, ValueError, AttributeError) as exc:
        stages["alert_lookup"] = {
            "status": "error",
            "error": f"kibana detection-engine lookup failed: {_cap_string(str(exc), 180)}",
        }
        return None, "alert document unavailable"
    hits = body.get("hits", {}).get("hits", []) if isinstance(body, dict) else []
    if not hits:
        stages["alert_lookup"] = {"status": "not_found", "query": "term kibana.alert.uuid=<alert_id>"}
        return None, "alert document not found in the detection engine"
    source = hits[0].get("_source")
    if not isinstance(source, dict):
        stages["alert_lookup"] = {"status": "error", "error": "detection engine hit had no _source object"}
        return None, "alert document malformed"
    returned_alert_id = _first_not_none(
        _nested(source, "kibana", "alert", "uuid"),
        source.get("kibana.alert.uuid"),
        source.get("alert_id"),
        source.get("alert_uuid"),
    )
    if returned_alert_id in (None, ""):
        stages["alert_lookup"] = {
            "status": "identity_unverified",
            "error": "detection engine hit did not contain an alert identity",
        }
        return None, "alert document identity could not be verified"
    if str(returned_alert_id).strip() != str(alert_id).strip():
        stages["alert_lookup"] = {
            "status": "identity_mismatch",
            "requested_alert_id": _cap_string(str(alert_id), 80),
            "returned_alert_id": _cap_string(str(returned_alert_id), 80),
        }
        return None, "detection engine returned a different alert document"
    stages["alert_lookup"] = {
        "status": "ok",
        "indices": [hits[0].get("_index") or ""],
        "document_id": _cap_string(hits[0].get("_id") or "", 80),
    }
    return source, ""


def _parse_ancestors(source: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract exact source-event anchors from ``kibana.alert.ancestors``."""
    anchors: List[Dict[str, Any]] = []
    ancestors = _nested(source, "kibana", "alert", "ancestors")
    if not isinstance(ancestors, list):
        # Flattened detection-engine documents keep dotted field names.
        ancestors = source.get("kibana.alert.ancestors")
    if isinstance(ancestors, list):
        for entry in ancestors[:16]:  # bounded read
            if not isinstance(entry, dict):
                continue
            if str(entry.get("type") or "") != "event":
                continue
            index = entry.get("index")
            doc_id = entry.get("id")
            if index and doc_id:
                anchors.append({"index": str(index), "id": str(doc_id), "depth": entry.get("depth")})
    unique: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for anchor in anchors:
        marker = (anchor["index"], anchor["id"])
        if marker in seen:
            continue
        seen.add(marker)
        unique.append(anchor)
    return unique


def _anchor_information(record: Dict[str, Any]) -> Dict[str, Any]:
    """Anchors persisted by the collector in ``original_event_ref`` (new records)."""
    ref = record.get("original_event_ref") if isinstance(record.get("original_event_ref"), dict) else {}
    return ref if ref else {}


# --------------------------------------------------------------------------- #
# Direct Elasticsearch transport helpers (verified TLS via _es_transport)
# --------------------------------------------------------------------------- #


def _es_headers(config: PipelineConfig, es_password: Optional[str]) -> Dict[str, str]:
    password = es_password if es_password is not None else os.environ.get("KIBANA_PASSWORD", "")
    token = base64.b64encode(f"{config.es_username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}", "Content-Type": "application/json"}


def _es_doc_get(
    config: PipelineConfig, headers: Dict[str, str], index: str, doc_id: str
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    url = f"{config.es_url.rstrip('/')}/{index}/_doc/{doc_id}"
    try:
        status, body = ES_TRANSPORT("GET", url, headers, None, config.request_timeout_s)
    except ServiceError as exc:
        return None, _cap_string(str(exc), 200)
    except (OSError, TimeoutError) as exc:
        return None, f"connection error: {_cap_string(str(exc), 160)}"
    if status in (401, 403):
        return None, f"elasticsearch rejected credentials (HTTP {status})"
    if status == 404:
        return None, "document not found"
    if status != 200:
        return None, f"elasticsearch HTTP {status}: {_compact_error(body)}"
    if isinstance(body, dict):
        if not body.get("found"):
            return None, "document not found"
        source = body.get("_source")
        if isinstance(source, dict):
            return source, None
        return None, "elasticsearch document had no _source object"
    return None, f"unparsable elasticsearch response: {_compact_error(body)}"


def _es_search(
    config: PipelineConfig,
    headers: Dict[str, str],
    indices: List[str],
    query: Dict[str, Any],
    size: int,
) -> Tuple[List[Dict[str, Any]], int, Optional[str]]:
    """Bounded ES search. Returns (hits, total_matches, error)."""
    if not indices:
        return [], 0, "no searchable index available"
    payload = {
        "size": max(1, min(int(size), 100)),
        "query": query,
        # Deterministic ordering with a stable tie-breaker for pagination.
        "sort": [{"@timestamp": {"order": "asc"}}, {"_shard_doc": {"order": "asc"}}],
    }
    url = f"{config.es_url.rstrip('/')}/{'/'.join(indices)}/_search"
    try:
        status, body = ES_TRANSPORT(
            "POST", url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            config.request_timeout_s,
        )
    except ServiceError as exc:
        return [], 0, _cap_string(str(exc), 200)
    except (OSError, TimeoutError) as exc:
        return [], 0, f"connection error: {_cap_string(str(exc), 160)}"
    if status in (401, 403):
        return [], 0, f"elasticsearch rejected credentials (HTTP {status})"
    if status == 404:
        return [], 0, "index not found"
    if status != 200:
        return [], 0, f"elasticsearch HTTP {status}: {_compact_error(body)}"
    if not isinstance(body, dict):
        return [], 0, f"unparsable elasticsearch response: {_compact_error(body)}"
    hits_block = body.get("hits") or {}
    raw_hits = hits_block.get("hits") or []
    total_field = hits_block.get("total")
    try:
        if isinstance(total_field, dict):
            total = int(total_field.get("value") or 0)
        elif isinstance(total_field, (int, float)):
            total = int(total_field)
        else:
            total = len(raw_hits)
    except (TypeError, ValueError):
        total = len(raw_hits)
    parsed = [hit for hit in raw_hits if isinstance(hit, dict) and isinstance(hit.get("_source"), dict)]
    return parsed, total, None


def _es_search_page(
    config: PipelineConfig,
    headers: Dict[str, str],
    indices: List[str],
    query: Dict[str, Any],
    size: int,
    search_after: Optional[List[Any]] = None,
) -> Tuple[List[Dict[str, Any]], int, Optional[List[Any]], Optional[str]]:
    """Bounded search_after page. Returns (hits, total, next_sort, error).

    Uses the SAME verified transport and deterministic sort as ``_es_search``.
    ``search_after`` is applied only when ES returned a sort value on the prior
    page; missing sort values stop pagination with an explicit truncated flag
    rather than looping or restarting from page one.
    """
    if not isinstance(search_after, list) or not search_after:
        # First page uses the established ``_es_search`` seam so existing
        # mocked-ES tests and the real transport behave identically.
        hits, total, error = _es_search(config, headers, indices, query, size)
        next_sort = hits[-1].get("sort") if hits else None
        if not isinstance(next_sort, list) or not next_sort:
            next_sort = None
        return hits, total, next_sort, error
    payload: Dict[str, Any] = {
        "size": max(1, min(int(size), 100)),
        "query": query,
        "sort": [{"@timestamp": {"order": "asc"}}, {"_shard_doc": {"order": "asc"}}],
        "search_after": search_after,
    }
    url = f"{config.es_url.rstrip('/')}/{'/'.join(indices)}/_search"
    try:
        status, body = ES_TRANSPORT(
            "POST", url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            config.request_timeout_s,
        )
    except ServiceError as exc:
        return [], 0, None, _cap_string(str(exc), 200)
    except (OSError, TimeoutError) as exc:
        return [], 0, None, f"connection error: {_cap_string(str(exc), 160)}"
    if status in (401, 403):
        return [], 0, None, "elasticsearch rejected credentials"
    if status == 404:
        return [], 0, None, "index not found"
    if status != 200 or not isinstance(body, dict):
        return [], 0, None, f"elasticsearch HTTP {status}: {_compact_error(body)}"
    hits_block = body.get("hits") or {}
    raw_hits = [h for h in (hits_block.get("hits") or []) if isinstance(h, dict) and isinstance(h.get("_source"), dict)]
    total_field = hits_block.get("total")
    try:
        total = int(total_field.get("value") or 0) if isinstance(total_field, dict) else int(total_field or len(raw_hits))
    except (TypeError, ValueError):
        total = len(raw_hits)
    next_sort = raw_hits[-1].get("sort") if raw_hits else None
    if not isinstance(next_sort, list) or not next_sort:
        next_sort = None
    return raw_hits, total, next_sort, None


# --------------------------------------------------------------------------- #
# Event record construction
# --------------------------------------------------------------------------- #


def _build_event_record(
    hit_source: Dict[str, Any],
    index: str,
    document_id: str,
    correlation_method: str,
    strength: str,
    reason: str,
    config: PipelineConfig,
) -> Dict[str, Any]:
    source = hit_source if isinstance(hit_source, dict) else {}
    host_name, agent_name = _host_fields(source)
    relevant = redact_value(_cap_event_strings(source, config.string_cap))
    return {
        "index": index,
        "document_id": _cap_string(document_id, 80),
        "timestamp": _cap_string(source.get("@timestamp") or "", 40),
        "event_created": _cap_string(_nested(source, "event", "created") or "", 40),
        "event_ingested": _cap_string(_nested(source, "event", "ingested") or "", 60),
        "host": host_name if host_name is not None else agent_name,
        "event_id": _cap_string(
            _first_not_none(_nested(source, "event", "code"), _nested(source, "winlog", "event_id")) or "", 30
        ),
        "provider": _cap_string(
            _first_not_none(_nested(source, "event", "provider"), _nested(source, "winlog", "provider_name")) or "",
            120,
        ),
        "channel": _cap_string(_nested(source, "winlog", "channel") or "", 160),
        "correlation": {
            "method": correlation_method,
            "strength": strength,
            "reason": _cap_string(reason, 300),
        },
        "relevant_fields": relevant,
    }


def _dedupe_sort_events(events: List[Dict[str, Any]], *, with_count: bool = False):
    unique: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    duplicates = 0
    for event in events:
        marker = (str(event.get("index")), str(event.get("document_id")))
        if marker in seen:
            duplicates += 1
            continue
        seen.add(marker)
        unique.append(event)
    unique.sort(
        key=lambda e: (str(e.get("timestamp") or ""), str(e.get("index")), str(e.get("document_id")))
    )
    return (unique, duplicates) if with_count else unique


# --------------------------------------------------------------------------- #
# Metadata blocks
# --------------------------------------------------------------------------- #


def _sigma_detection(alert_source: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not isinstance(alert_source, dict):
        return None
    rule = _nested(alert_source, "kibana", "alert", "rule") or {}
    if not isinstance(rule, dict) or not rule:
        prefix = "kibana.alert.rule."
        rule = {
            key[len(prefix):]: value
            for key, value in alert_source.items()
            if key.startswith(prefix)
        }
    if not rule:
        return None

    def _cap_list(values: Any, limit: int, cap: int = 12) -> List[str]:
        return [
            redact_text(_cap_string(str(v), limit))
            for v in (values or [])[:cap]
            if v is not None
        ]

    return {
        "name": _cap_string(rule.get("name") or "", 200),
        "rule_id": rule.get("rule_id"),
        "uuid": rule.get("uuid"),
        "type": rule.get("type"),
        "severity": rule.get("severity"),
        "risk_score": rule.get("risk_score"),
        "author": _cap_list(rule.get("author"), 120),
        "references": _cap_list(rule.get("references"), 300),
        "false_positives": _cap_list(rule.get("false_positives"), 160),
        "threat": _cap_list(rule.get("threat"), 400),
        "description": redact_text(_cap_string(rule.get("description") or "", 1500)),
        "tags": _cap_list(rule.get("tags"), 60),
        "indices": _cap_list(rule.get("indices"), 120),
        "created_at": rule.get("created_at"),
        "interval": rule.get("interval"),
    }


def _classify_rule_source_from_alert(alert_source: Optional[Dict[str, Any]]) -> str:
    """Author-only provenance classification for legacy audit records.

    The poller (which also matches local Sigma ``id:`` values) writes
    ``rule_source`` for every new record; this fallback serves records written
    before provenance tracking and uses only metadata that exists in the alert
    document itself. No guesswork: no evidence means ``unknown``.
    """
    if not isinstance(alert_source, dict):
        return "unknown"
    rule = _nested(alert_source, "kibana", "alert", "rule") or {}
    if not isinstance(rule, dict) or not rule:
        prefix = "kibana.alert.rule."
        rule = {key[len(prefix):]: value for key, value in alert_source.items() if key.startswith(prefix)}
    authors = rule.get("author")
    if authors is None and isinstance(alert_source.get("author"), list):
        authors = alert_source.get("author")
    if isinstance(authors, str):
        authors = [authors]
    if not isinstance(authors, list):
        return "unknown"
    authored_by_elastic = False
    authored_by_project_importer = False
    for entry in authors:
        text = str(entry).strip().lower()
        if text == "elastic":
            authored_by_elastic = True
        elif text == "soc automation & detection engineering team":
            authored_by_project_importer = True
    if authored_by_elastic and authored_by_project_importer:
        return "unknown"
    if authored_by_elastic:
        return "native_elastic"
    if authored_by_project_importer:
        return "sigma_import"
    return "unknown"


def _rule_provenance(
    record: Dict[str, Any],
    alert_source: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Provenance of the detection rule behind this alert (additive package key).

    Prefers the poller's classification carried in the audit record
    (``rule_source`` / ``rule_type`` / ``rule_tags``). Legacy audit records,
    written before provenance was tracked, fall back to classifying from the
    alert document itself using the same metadata-based classifier; the basis
    of the classification is reported either way. This block answers only one
    question — where does this rule come from? Full rule metadata (author,
    references, tags, MITRE) stays in ``sigma_detection`` for compatibility.
    """
    provenance: Dict[str, Any] = {
        "source": record.get("rule_source") or None,
        "rule_type": record.get("rule_type") or None,
        "rule_tags": record.get("rule_tags") or None,
        "classification_basis": "poller_record",
    }
    if provenance["source"] in (None, "", "unknown"):
        provenance["source"] = _classify_rule_source_from_alert(alert_source)
        provenance["classification_basis"] = "alert_document"
    return provenance


def _alert_block(
    record: Dict[str, Any],
    alert_source: Optional[Dict[str, Any]],
    config: PipelineConfig,
) -> Dict[str, Any]:
    rule = record.get("rule") if isinstance(record.get("rule"), dict) else {}
    host = record.get("host") if isinstance(record.get("host"), dict) else {}
    event = record.get("event") if isinstance(record.get("event"), dict) else {}
    block: Dict[str, Any] = {
        "alert_id": record.get("alert_id") or record.get("alert_uuid") or record.get("dedup_key"),
        "alert_uuid": record.get("alert_uuid"),
        "space": record.get("space") or "default",
        "rule_name": rule.get("name"),
        "rule_id": rule.get("rule_id") or rule.get("id"),
        "rule_uuid": rule.get("uuid"),
        "severity": rule.get("severity") or record.get("severity"),
        "risk_score": rule.get("risk_score"),
        "timestamp": record.get("alert_timestamp"),
        "host": host.get("name") if host else record.get("host"),
        "event_code": event.get("code"),
        "event_provider": event.get("provider"),
        "collected_at": record.get("collected_at"),
        "status": record.get("status"),
        "workflow_status": record.get("workflow_status"),
        "original_document": None,
    }
    original_time = None
    if isinstance(alert_source, dict):
        original_time = _nested(alert_source, "kibana", "alert", "original_time")
        if original_time in (None, ""):
            original_time = alert_source.get("kibana.alert.original_time")
        block["original_document"] = redact_value(_cap_event_strings(alert_source, config.string_cap))
    ref = _anchor_information(record)
    if original_time in (None, "") and ref.get("original_time"):
        original_time = ref.get("original_time")
    block["original_time"] = original_time
    return block


def _audit_and_triage(record: Dict[str, Any]) -> Dict[str, Any]:
    triage = record.get("triage") if isinstance(record.get("triage"), dict) else {}
    analysis = triage.get("analysis") if isinstance(triage.get("analysis"), dict) else {}
    simulation = record.get("simulation") if isinstance(record.get("simulation"), dict) else {}
    payload: Dict[str, Any] = {
        "collected_at": record.get("collected_at"),
        "source": record.get("source"),
        "space": record.get("space"),
        "triage_status": triage.get("status"),
        "triage_model": triage.get("model"),
        "classification": analysis.get("classification"),
        "confidence": analysis.get("confidence"),
        "reasoning": redact_text(_cap_string(analysis.get("reasoning") or "", 1500)),
        "recommended_next_steps": [
            redact_text(_cap_string(str(s), 300))
            for s in (analysis.get("recommended_next_steps") or [])[:8]
            if s
        ],
        "triage_error": redact_text(_cap_string(triage.get("error") or "", 300)),
        "label": triage.get("label"),
    }
    if simulation:
        payload["simulation"] = {
            key: simulation.get(key)
            for key in ("run_id", "marker", "activity_context")
            if simulation.get(key) is not None
        }
    return payload


# --------------------------------------------------------------------------- #
# Correlation window
# --------------------------------------------------------------------------- #


def _build_query_window(
    record: Dict[str, Any],
    alert_source: Optional[Dict[str, Any]],
    config: PipelineConfig,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """(window, anchor_note). Window is None when no anchor timestamp exists."""
    candidates: List[Any] = []
    if isinstance(alert_source, dict):
        candidates.append(_nested(alert_source, "kibana", "alert", "original_time"))
        candidates.append(alert_source.get("kibana.alert.original_time"))
        candidates.append(alert_source.get("@timestamp"))
    ref = _anchor_information(record)
    if ref:
        candidates.append(ref.get("original_time"))
    candidates.append(record.get("alert_timestamp"))
    anchor_raw = _first_not_none(*candidates)
    anchor = parse_es_timestamp(anchor_raw)
    if anchor is None:
        return None, "no parsable anchor timestamp for the correlation window"
    anchor_field = "record.alert_timestamp"
    if isinstance(alert_source, dict):
        nested_time = _nested(alert_source, "kibana", "alert", "original_time")
        if nested_time not in (None, "") and nested_time == anchor_raw:
            anchor_field = "kibana.alert.original_time"
        elif alert_source.get("kibana.alert.original_time") == anchor_raw:
            anchor_field = "kibana.alert.original_time"
        elif alert_source.get("@timestamp") == anchor_raw:
            anchor_field = "@timestamp"
        elif ref.get("original_time") == anchor_raw:
            anchor_field = "original_event_ref.original_time"
    elif ref.get("original_time") == anchor_raw:
        anchor_field = "original_event_ref.original_time"
    start = anchor - timedelta(seconds=config.window_before_s)
    end = anchor + timedelta(seconds=config.window_after_s)
    window = {
        "anchor": _iso(anchor),
        "anchor_field": anchor_field,
        "from": _iso(start),
        "to": _iso(end),
        "before_s": config.window_before_s,
        "after_s": config.window_after_s,
    }
    return window, None


# --------------------------------------------------------------------------- #
# Evidence package skeleton
# --------------------------------------------------------------------------- #


def _empty_package(record: Dict[str, Any], config: PipelineConfig) -> Dict[str, Any]:
    """Stable, versioned envelope created before any retrieval is attempted.

    ``source_event_retrieval.status`` starts as ``unavailable`` and is only
    promoted to ``complete``/``partial`` when the collector actually ran;
    a failed lookup can therefore never be mistaken for "no events".
    """
    return {
        "schema_name": EVIDENCE_PACKAGE_SCHEMA,
        "schema_version": EVIDENCE_PACKAGE_VERSION,
        "evidence_schema": EVIDENCE_SCHEMA_VERSION,
        "investigation_id": (
            record.get("dedup_key") or record.get("alert_id") or record.get("alert_uuid")
        ),
        "alert": {},
        "source_event_retrieval": {
            "status": STATUS_UNAVAILABLE,
            "indices": [],
            "query_window": None,
            "total_matches": 0,
            "returned_count": 0,
            "truncated": False,
            "retrieval_errors": [],
            "stages": {},
            "anchors_present": False,
            "attempted": False,
        },
        "events": [],
        "query_executions": [],
        "discover_queries": {"schema_version": "discover_query.v1", "generated_at": None,
                             "query_count": 0, "queries": [], "skipped": []},
        "mapping_discovery": {"status": "unavailable"},
        "sigma_detection": None,
        "rule_provenance": None,
        "audit_and_triage": {},
        "evidence_summary": {
            "confirmed_observations": [],
            "missing_data": [],
            "conflicts": [],
        },
        "provenance": {
            "collector": "siem_event_pipeline",
            "schema": EVIDENCE_SCHEMA_VERSION,
            "es_indices": [],
            "correlation_window_seconds": {
                "before_s": config.window_before_s,
                "after_s": config.window_after_s,
            },
        },
    }


# --------------------------------------------------------------------------- #
# Main collector
# --------------------------------------------------------------------------- #


def collect_evidence(
    record: Dict[str, Any],
    *,
    kibana: Any = None,
    es_password: Optional[str] = None,
    config: Optional[PipelineConfig] = None,
) -> Dict[str, Any]:
    """Build the versioned evidence package for one alert.

    Operational problems never raise: retrieval failures are reported
    honestly inside ``source_event_retrieval`` (stage statuses + errors).
    A record without an alert identifier raises ``ValueError``.
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a dict")
    cfg = config or PipelineConfig.from_env()
    alert_id = record.get("alert_id") or record.get("alert_uuid") or record.get("dedup_key")
    if not alert_id:
        raise ValueError("record carries no alert identifier")
    # ``alert_id`` is the canonical cross-system ID; Elasticsearch's
    # detection-engine lookup is keyed by ``kibana.alert.uuid``. Native rules
    # may have a distinct document ID, so prefer the persisted alert UUID.
    alert_lookup_id = record.get("alert_uuid") or alert_id

    stages: Dict[str, Any] = {}
    retrieval_errors: List[str] = []
    indices: Set[str] = set()
    truncated = False

    alert_source, alert_note = _lookup_alert_document(cfg, kibana, str(alert_lookup_id), stages)

    package = _empty_package(record, cfg)
    package["alert"] = _alert_block(record, alert_source, cfg)
    package["alert"]["lookup_note"] = alert_note or None
    package["sigma_detection"] = _sigma_detection(alert_source)
    package["rule_provenance"] = _rule_provenance(record, alert_source)
    package["audit_and_triage"] = _audit_and_triage(record)

    window, window_note = _build_query_window(record, alert_source, cfg)
    if window is None:
        stages["query_window"] = {"status": "skipped", "reason": window_note}
    package["source_event_retrieval"]["query_window"] = window
    headers = _es_headers(cfg, es_password)

    # ---- Stage E1: exact ancestor documents --------------------------------
    ancestors: List[Dict[str, Any]] = []
    if isinstance(alert_source, dict):
        ancestors = _parse_ancestors(alert_source)
    ref = _anchor_information(record)
    if not ancestors and ref.get("ancestors"):
        for entry in ref.get("ancestors") or []:
            if isinstance(entry, dict) and entry.get("index") and entry.get("id"):
                ancestors.append(
                    {"index": str(entry["index"]), "id": str(entry["id"]), "depth": entry.get("depth")}
                )

    exact_events: List[Dict[str, Any]] = []
    total_matches = 0  # sum of ES hits.total across bounded searches
    fetched_markers: Set[Tuple[str, str]] = set()
    if not ancestors:
        stages["exact_fetch"] = {"status": "skipped", "reason": "no event ancestors listed for the alert"}
    else:
        exact_errors = 0
        for anchor in ancestors[: cfg.max_exact_events]:
            source, error = _es_doc_get(cfg, headers, anchor["index"], anchor["id"])
            if source is None:
                exact_errors += 1
                retrieval_errors.append(
                    f"exact_fetch: ancestor {anchor['id']} from {anchor['index']} not retrieved ({error})"
                )
                continue
            indices.add(anchor["index"])
            fetched_markers.add((anchor["index"], anchor["id"]))
            exact_events.append(
                _build_event_record(
                    source,
                    anchor["index"],
                    anchor["id"],
                    correlation_method="alert_ancestors_exact",
                    strength=STRENGTH_EXACT,
                    reason=(
                        "document _id and _index match kibana.alert.ancestors "
                        f"(depth {anchor.get('depth')}) of alert {alert_id}"
                    ),
                    config=cfg,
                )
            )
        if len(ancestors) > cfg.max_exact_events:
            truncated = True
            retrieval_errors.append(
                f"exact_fetch: {len(ancestors) - cfg.max_exact_events} ancestor(s) beyond the configured cap"
            )
        if exact_events:
            stages["exact_fetch"] = {"status": "ok", "retrieved": len(exact_events), "errors": exact_errors}
        else:
            stages["exact_fetch"] = {"status": "error", "errors": exact_errors}

    # ---- Stage E2: exact fallback via _id search (ancestors whose GET failed)
    missed = [a for a in ancestors if (a["index"], a["id"]) not in fetched_markers]
    if missed:
        found = 0
        errors_e2 = 0
        # Retry every missed ancestor within the configured exact-event budget.
        for anchor in missed[: cfg.max_exact_events]:
            query = {"bool": {"filter": [{"term": {"_id": anchor["id"]}}]}}
            hits, _total, error = _es_search(cfg, headers, [anchor["index"]], query, cfg.max_exact_events)
            total_matches += int(_total or 0)
            if error:
                errors_e2 += 1
                retrieval_errors.append(f"exact_id_search: {_cap_string(error, 180)}")
                continue
            for hit in hits:
                if len(exact_events) >= cfg.max_exact_events:
                    truncated = True
                    break
                marker = (hit.get("_index") or anchor["index"], hit.get("_id") or anchor["id"])
                if marker in fetched_markers:
                    continue
                fetched_markers.add(marker)
                exact_events.append(
                    _build_event_record(
                        hit["_source"],
                        marker[0],
                        marker[1],
                        correlation_method="alert_ancestors_exact_search",
                        strength=STRENGTH_EXACT,
                        reason="document _id equals the alert ancestor id (search fallback)",
                        config=cfg,
                    )
                )
                if hit.get("_index"):
                    indices.add(hit["_index"])
                found += 1
        if len(missed) > cfg.max_exact_events:
            truncated = True
            retrieval_errors.append(
                f"exact_id_search: {len(missed) - cfg.max_exact_events} missed ancestor(s) not retried (cap)"
            )
        stages["exact_id_search"] = {
            "status": "ok" if found else ("error" if errors_e2 else "empty"),
            "retrieved": found,
            "errors": errors_e2,
        }

    events: List[Dict[str, Any]] = list(exact_events)

    # ---- Stage S1: strong correlation --------------------------------------
    strong_events: List[Dict[str, Any]] = []
    identity_sources: List[Dict[str, Any]] = []
    if isinstance(alert_source, dict):
        identity_sources.append(alert_source)
    for event in exact_events:
        identity_sources.append(event.get("relevant_fields") or {})
    strong_specs: List[Tuple[str, Any, Optional[str]]] = []  # (field, value, channel)
    seen_terms: Set[str] = set()
    for source in identity_sources:
        record_id = _nested(source, "winlog", "record_id")
        channel = _nested(source, "winlog", "channel")
        if record_id and channel:
            key = f"record:{record_id}"
            if key not in seen_terms:
                seen_terms.add(key)
                strong_specs.append(("winlog.record_id", str(record_id), str(channel)))
        activity = _nested(source, "winlog", "activity_id")
        if activity:
            key = f"activity:{activity}"
            if key not in seen_terms:
                seen_terms.add(key)
                strong_specs.append(("winlog.activity_id", str(activity), None))
        entity = _nested(source, "process", "entity_id")
        if entity:
            key = f"entity:{entity}"
            if key not in seen_terms:
                seen_terms.add(key)
                strong_specs.append(("process.entity_id", str(entity), None))
        pid = _nested(source, "winlog", "process", "pid")
        # A process identity (record_id / activity_id / entity_id) pins the
        # SAME event rather than the long-lived service-process group.  pid on
        # the WRAPPER SERVICE is shared by every event that service emits, so
        # correlating on it exhausts the strong budget with unrelated events
        # (visible as truncated=True / partial evidence).  Only use pid when
        # no stronger correlation exists.
        if pid is not None and not strong_specs:
            key = f"pid:{pid}"
            if key not in seen_terms:
                seen_terms.add(key)
                strong_specs.append(("winlog.process.pid", pid, None))

    strong_budget = cfg.max_strong_events
    if strong_specs and window is not None and strong_budget > 0:
        for field_name, value, channel in strong_specs:
            if len(strong_events) >= strong_budget:
                truncated = True
                break
            filter_clauses: List[Dict[str, Any]] = [
                {"term": {field_name: value}},
                {
                    "range": {
                        "@timestamp": {
                            "gte": window["from"],
                            "lte": window["to"],
                            "format": "strict_date_optional_time",
                        }
                    }
                },
            ]
            host_term = package["alert"].get("host")
            if host_term and field_name in ("winlog.process.pid", "process.entity_id"):
                filter_clauses.append({"term": {"agent.name": str(host_term)}})
            if channel:
                filter_clauses.append({"term": {"winlog.channel": channel}})
            excluded = [str(e.get("document_id")) for e in events] or ["__no_exclusions__"]
            query = {
                "bool": {
                    "filter": filter_clauses,
                    "must_not": [{"ids": {"values": excluded}}],
                }
            }
            hits, _total, error = _es_search(
                cfg, headers, _window_indices(indices, ancestors), query, cfg.max_strong_events
            )
            total_matches += int(_total or 0)
            if error:
                retrieval_errors.append(f"strong_search[{field_name}]: {_cap_string(error, 180)}")
                continue
            method_word = {
                "winlog.record_id": "record_identity_strong",
                "winlog.activity_id": "activity_id_strong",
                "process.entity_id": "process_entity_strong",
                "winlog.process.pid": "process_pid_strong",
            }.get(field_name, f"{field_name}_strong")
            for hit in hits:
                if len(strong_events) >= strong_budget:
                    truncated = True
                    break
                strong_events.append(
                    _build_event_record(
                        hit["_source"],
                        hit.get("_index") or "",
                        hit.get("_id") or "",
                        correlation_method=method_word,
                        strength=STRENGTH_STRONG,
                        reason=(
                            f"same {field_name}={value} (shared execution identity) on the alert host "
                            f"inside the bounded window {window['from']}..{window['to']}"
                        ),
                        config=cfg,
                    )
                )
                if hit.get("_index"):
                    indices.add(hit["_index"])
        if strong_events or not [
            err for err in retrieval_errors if err.startswith("strong_search")
        ]:
            stages["strong_search"] = {
                "status": "ok" if strong_events else "empty",
                "matched": len(strong_events),
                "terms": [_cap_string(str(v), 60) for _f, v, _c in strong_specs[:4]],
            }
        else:
            stages["strong_search"] = {"status": "error"}
    elif strong_specs and window is None:
        stages["strong_search"] = {"status": "skipped", "reason": "no correlation window available"}
    elif not strong_specs:
        stages["strong_search"] = {
            "status": "skipped",
            "reason": "no strong correlation identifiers (activity/record/process) available",
        }
    else:
        stages["strong_search"] = {"status": "skipped", "reason": "contextual budget disabled by configuration"}
    events.extend(strong_events)

    # ---- Stage S2: user correlation (Sprint 3 — gated off by default) -------
    user_events: List[Dict[str, Any]] = []
    user_budget = int(getattr(cfg, "max_strong_user_events", 0) or 0)
    if user_budget <= 0:
        stages["user_search"] = {
            "status": "disabled",
            "reason": "SIEM_EVENT_MAX_STRONG_USER=0 (user-identity correlation off by default)",
        }
    elif window is None:
        stages["user_search"] = {"status": "skipped", "reason": "no correlation window available"}
    else:
        user_specs: List[Tuple[str, str, str]] = []
        seen_users: Set[str] = set()
        for source in identity_sources + [{}]:
            for field_name, method in _USER_CORRELATION_FIELDS:
                value = _nested(source, *field_name.split("."))
                if value is None or not isinstance(value, (str, int)) or not str(value).strip() or str(value).strip() == "-":
                    continue
                key = f"{method}:{value}"
                if key in seen_users:
                    continue
                seen_users.add(key)
                user_specs.append((field_name, str(value).strip(), method))
        if not user_specs:
            stages["user_search"] = {"status": "skipped", "reason": "no user identity available on the alert or exact events"}
        else:
            host_term = package["alert"].get("host") or _nested(alert_source or {}, "host", "name")
            user_search_error = None
            for field_name, value, method in user_specs:
                if len(user_events) >= user_budget:
                    truncated = True
                    break
                filter_clauses: List[Dict[str, Any]] = [
                    {"term": {field_name: value}},
                    {
                        "range": {
                            "@timestamp": {
                                "gte": window["from"],
                                "lte": window["to"],
                                "format": "strict_date_optional_time",
                            }
                        }
                    },
                ]
                if host_term:
                    filter_clauses.append({"term": {"agent.name": str(host_term)}})
                excluded = [str(e.get("document_id")) for e in events] or ["__no_exclusions__"]
                query = {
                    "bool": {
                        "filter": filter_clauses,
                        "must_not": [{"ids": {"values": excluded}}],
                    }
                }
                hits, _total, error = _es_search(
                    cfg, headers, _window_indices(indices, ancestors), query, user_budget
                )
                total_matches += int(_total or 0)
                if error:
                    retrieval_errors.append(f"user_search[{field_name}]: {_cap_string(error, 180)}")
                    user_search_error = f"user_search[{field_name}]: {_cap_string(error, 180)}"
                    continue
                for hit in hits:
                    if len(user_events) >= user_budget:
                        truncated = True
                        break
                    user_events.append(
                        _build_event_record(
                            hit["_source"],
                            hit.get("_index") or "",
                            hit.get("_id") or "",
                            correlation_method=method,
                            strength=STRENGTH_STRONG,
                            reason=(
                                f"same {field_name}={value} attributed to an alert user on the alert host "
                                f"inside the bounded window {window['from']}..{window['to']} "
                                "(user correlation — strong, host+window-restricted)"
                            ),
                            config=cfg,
                        )
                    )
                    if hit.get("_index"):
                        indices.add(hit["_index"])
            if user_search_error and not user_events:
                stages["user_search"] = {"status": "error", "error": user_search_error}
            elif user_events:
                stages["user_search"] = {"status": "ok", "matched": len(user_events)}
            else:
                stages["user_search"] = {"status": "empty"}
    events.extend(user_events)

    # ---- Stage C1: contextual correlation ----------------------------------
    context_events: List[Dict[str, Any]] = []
    context_channel: Optional[str] = None
    for source in identity_sources + [{}]:
        channel = _nested(source, "winlog", "channel") if isinstance(source, dict) else None
        if channel:
            context_channel = str(channel)
            break
    if context_channel is None:
        event_block = record.get("event") if isinstance(record.get("event"), dict) else {}
        context_channel = event_block.get("channel")
    if window is not None and cfg.max_context_events > 0:
        filter_clauses = [
            {
                "range": {
                    "@timestamp": {
                        "gte": window["from"],
                        "lte": window["to"],
                        "format": "strict_date_optional_time",
                    }
                }
            }
        ]
        if context_channel:
            filter_clauses.append({"term": {"winlog.channel": str(context_channel)}})
        host_term = package["alert"].get("host") or _nested(alert_source or {}, "host", "name")
        if host_term:
            filter_clauses.append({"term": {"agent.name": str(host_term)}})
        excluded = [str(e.get("document_id")) for e in events] or ["__no_exclusions__"]
        query = {
            "bool": {"filter": filter_clauses, "must_not": [{"ids": {"values": excluded}}]}
        }
        hits, _total, error = _es_search(
            cfg, headers, _window_indices(indices, ancestors), query, cfg.max_context_events
        )
        total_matches += int(_total or 0)
        if error:
            retrieval_errors.append(f"contextual_search: {_cap_string(error, 180)}")
            stages["contextual_search"] = {"status": "error", "error": _cap_string(error, 180)}
        else:
            for hit in hits:
                if len(context_events) >= cfg.max_context_events:
                    truncated = True
                    break
                context_events.append(
                    _build_event_record(
                        hit["_source"],
                        hit.get("_index") or "",
                        hit.get("_id") or "",
                        correlation_method="host_channel_time_window",
                        strength=STRENGTH_CONTEXTUAL,
                        reason=(
                            "same host and channel as the alert inside the bounded window "
                            f"{window['from']}..{window['to']} (contextual, lower confidence)"
                        ),
                        config=cfg,
                    )
                )
                if hit.get("_index"):
                    indices.add(hit["_index"])
            stages["contextual_search"] = (
                {"status": "ok", "matched": len(context_events)} if context_events
                else {"status": "empty", "note": "zero documents in window (query result, not an error)"}
            )
    elif window is None:
        stages["contextual_search"] = {"status": "skipped", "reason": "no correlation window available"}
    else:
        stages["contextual_search"] = {"status": "disabled", "reason": "contextual retrieval disabled by configuration"}
    events.extend(context_events)

    # ---- Stage Q: query-driven evidence discovery --------------------------
    # Derive deterministic ES DSL queries from the alert, rule and mapping,
    # execute them through the SAME verified transport, and record full
    # per-query provenance.  Additive: legacy stages above are untouched.
    discovery_events: List[Dict[str, Any]] = []
    try:
        import siem_query_discovery as qd

        exact_sources = [e.get("relevant_fields") or {} for e in exact_events]
        if cfg.mapping_enabled:
            mapping_info = qd.inspect_mappings(
                sorted(indices), es_url=cfg.es_url, headers=headers,
                transport=ES_TRANSPORT, timeout=cfg.request_timeout_s,
                verified_sources=exact_sources,
            )
        else:
            mapping_info = qd.MappingInfo(status="disabled")
            for src in exact_sources:
                if isinstance(src, dict):
                    for key in src:
                        mapping_info.verified_fields.add(str(key))
        specs, skipped_specs = qd.derive_queries(
            record, alert_source, window, exact_sources, sorted(indices), mapping_info, cfg,
        )
        existing_markers = {
            (str(e.get("index") or ""), str(e.get("document_id") or ""))
            for e in events
        }
        def _discovery_search(idx, dsl, size):
            return _es_search(cfg, headers, idx, dsl, size)

        def _discovery_page(idx, dsl, size, after):
            return _es_search_page(cfg, headers, idx, dsl, size, after)

        result = qd.execute_query_plan(
            specs, es_url=cfg.es_url, headers=headers, transport=ES_TRANSPORT,
            config=cfg, existing_markers=existing_markers,
            build_event=_build_event_record, search_fn=_discovery_search,
            page_fn=_discovery_page,
        )
        discovery_events = result.events
        events.extend(discovery_events)
        if result.errors:
            retrieval_errors.extend(f"query_discovery: {e}"[:180] for e in result.errors)
        if result.truncated:
            truncated = True
        query_records = result.records + list(skipped_specs)
        summary = qd.build_query_summary(query_records, result.errors, mapping_info)
        stages["query_discovery"] = {
            "status": "ok" if not result.errors else "partial",
            "summary": summary,
        }
        package["query_executions"] = query_records
        package["mapping_discovery"] = summary["mapping"]
        try:
            def _kql_validator(kql_text, kql_indices):
                return qd.validate_kql(
                    kql_text, es_url=cfg.es_url, headers=headers,
                    transport=ES_TRANSPORT, timeout=cfg.request_timeout_s,
                    indices=kql_indices,
                )

            package["discover_queries"] = qd.build_discover_query_package(
                record, alert_source, specs, mapping_info, skipped_specs,
                validation_fn=_kql_validator,
            )
            stages["query_discovery"]["discover_kql_count"] = sum(
                1 for q in package["discover_queries"].get("queries", []) if q.get("kql")
            )
        except Exception as exc:  # noqa: BLE001 - projection must never fail retrieval
            retrieval_errors.append(f"discover_kql_projection: {_cap_string(str(exc), 180)}")
        if result.timed_out:
            retrieval_errors.append("query_discovery: total query deadline reached; remaining queries skipped")
    except Exception as exc:  # noqa: BLE001 - discovery must never fail the alert
        retrieval_errors.append(f"query_discovery stage failed: {_cap_string(str(exc), 180)}")
        stages["query_discovery"] = {"status": "error", "error": _cap_string(str(exc), 180)}
        package.setdefault("query_executions", [])
        package.setdefault("mapping_discovery", {"status": "unavailable"})

    # ---- Final consolidation ------------------------------------------------
    events, duplicates_removed = _dedupe_sort_events(events, with_count=True)
    retrieved_count = len(events)
    if len(events) > cfg.max_total_events:
        truncated = True
        # Preserve the alert's exact ancestor event before applying the package
        # cap. A plain chronological slice can discard the triggering event
        # when earlier same-host discovery results fill the cap first.
        retrieval = package["source_event_retrieval"]
        window = retrieval.get("query_window") or {}
        anchor_value = (
            window.get("anchor")
            or package.get("alert", {}).get("original_time")
            or package.get("alert", {}).get("timestamp")
        )
        anchor_dt = parse_es_timestamp(anchor_value or "")
        tier_order = {STRENGTH_EXACT: 0, STRENGTH_STRONG: 1, STRENGTH_CONTEXTUAL: 2}

        def _retention_key(event: Dict[str, Any]) -> Tuple[Any, ...]:
            correlation = event.get("correlation") if isinstance(event.get("correlation"), dict) else {}
            strength = str(correlation.get("strength") or "")
            event_dt = parse_es_timestamp(event.get("timestamp") or "")
            distance = (
                abs((event_dt - anchor_dt).total_seconds())
                if event_dt is not None and anchor_dt is not None
                else float("inf")
            )
            return (
                tier_order.get(strength, 3),
                distance,
                str(event.get("timestamp") or ""),
                str(event.get("index") or ""),
                str(event.get("document_id") or ""),
            )

        retained = sorted(events, key=_retention_key)[: cfg.max_total_events]
        # Keep chronological presentation after choosing by evidence priority.
        events = _dedupe_sort_events(retained)

    package["events"] = events
    retrieval = package["source_event_retrieval"]
    retrieval["indices"] = sorted(indices)
    retrieval["retrieved_count"] = retrieved_count
    retrieval["parsed_count"] = sum(1 for e in events if isinstance(e, dict))
    retrieval["unique_count"] = len(events)
    retrieval["duplicates_removed"] = duplicates_removed
    retrieval["returned_count"] = len(events)
    retrieval["included_count"] = len(events)
    query_totals = sum(
        int(rec.get("es_total_matches") or rec.get("total_matches") or 0)
        for rec in (package.get("query_executions") or [])
        if isinstance(rec, dict)
    )
    retrieval["total_matches"] = max(total_matches, query_totals)
    retrieval["total_matches_is_lower_bound"] = bool(truncated or retrieval_errors)
    # Lower bound: the prompt also applies a character budget, so more events
    # may be omitted from the prompt than from the package itself.
    _prompt_event_limit = _env_int("SIEM_INVESTIGATION_MAX_EVENTS", 8, 1, 64)
    retrieval["omitted_from_prompt"] = max(0, len(events) - _prompt_event_limit)
    retrieval["omission_reasons"] = []
    if duplicates_removed:
        retrieval["omission_reasons"].append(
            {"count": duplicates_removed, "reason": "duplicate (index, document_id)", "limit": None}
        )
    if retrieved_count > len(events):
        retrieval["omission_reasons"].append(
            {"count": retrieved_count - len(events), "reason": "max_total_events", "limit": cfg.max_total_events}
        )
    retrieval["truncated"] = truncated
    retrieval["stages"] = stages
    retrieval["retrieval_errors"] = retrieval_errors[:20]
    retrieval["anchors_present"] = bool(ancestors) or bool(ref)
    _activity_statuses = {"ok", "error", "empty", "partial", "not_found"}
    retrieval["attempted"] = any(
        str(s.get("status")) in _activity_statuses
        for s in stages.values() if isinstance(s, dict)
    )
    if not retrieval["attempted"]:
        retrieval["attempt_status"] = "not_attempted"
    elif retrieval_errors:
        retrieval["attempt_status"] = "attempted_with_errors"
    elif not events:
        retrieval["attempt_status"] = "attempted_no_results"
    else:
        retrieval["attempt_status"] = "attempted_success"

    stage_error = bool(retrieval_errors)
    if not events:
        if stage_error:
            retrieval["status"] = STATUS_FAILED
        elif not (ancestors or ref) and not window:
            retrieval["status"] = STATUS_NO_IDENTIFIERS
        else:
            retrieval["status"] = STATUS_COMPLETE
    elif truncated or stage_error:
        retrieval["status"] = STATUS_PARTIAL
    else:
        retrieval["status"] = STATUS_COMPLETE

    package["evidence_summary"] = _build_evidence_summary(package, exact_events, strong_events, context_events)
    package["provenance"]["es_indices"] = sorted(indices)
    return package


def _window_indices(indices: Set[str], ancestors: List[Dict[str, Any]]) -> List[str]:
    if indices:
        return sorted(indices)
    for anchor in ancestors[:3]:
        return [anchor["index"]]
    return ["*"]  # legacy bounded-by-time fallback; recorded as unverified index scope


# --------------------------------------------------------------------------- #
# Evidence summary (deterministic)
# --------------------------------------------------------------------------- #


def _build_evidence_summary(
    package: Dict[str, Any],
    exact_events: List[Dict[str, Any]],
    strong_events: List[Dict[str, Any]],
    context_events: List[Dict[str, Any]],
) -> Dict[str, List[str]]:
    confirmed: List[str] = []
    missing: List[str] = []
    conflicts: List[str] = []
    retrieval = package.get("source_event_retrieval") or {}
    window = retrieval.get("query_window") or {}
    stages = retrieval.get("stages") or {}
    errors: List[str] = retrieval.get("retrieval_errors") or []

    if exact_events:
        ids = ", ".join(e["document_id"] for e in exact_events[:3])
        confirmed.append(
            f"Exact original event document(s) {ids} retrieved from "
            f"{exact_events[0]['index']} by direct lookup (kibana.alert.ancestors)."
        )
    if strong_events:
        confirmed.append(
            f"{len(strong_events)} strongly correlated event(s) retrieved via shared "
            "execution identity (activity/record/process identity) inside the bounded window."
        )
    if context_events:
        confirmed.append(
            f"{len(context_events)} contextual event(s) retrieved via same host and channel "
            "inside the bounded window (lower correlation confidence)."
        )
    if stages.get("exact_fetch", {}).get("status") == "skipped":
        confirmed.append(
            "The alert document did not list event ancestors (kibana.alert.ancestors); "
            "no exact original event could be resolved by identity."
        )
    if stages.get("contextual_search", {}).get("status") == "empty":
        confirmed.append(
            "Contextual search over the alert channel returned zero documents inside the "
            "bounded window (a query result, not a retrieval failure)."
        )
    if window:
        confirmed.append(
            f"Correlation window anchored on {window.get('anchor_field')} at {window.get('anchor')} "
            f"and bounded to {window.get('before_s')}s before / {window.get('after_s')}s after."
        )

    for error in errors:
        missing.append(_cap_string(f"Retrieval stage failure - {error}", 300))
    if retrieval.get("truncated"):
        missing.append(
            "Event retrieval hit configured caps; this package is not the complete set "
            "of matching documents."
        )
    if retrieval.get("status") == STATUS_FAILED:
        missing.append(
            "Original-event retrieval FAILED; no Discover-equivalent evidence could be "
            "collected for this alert."
        )
    if package.get("sigma_detection") is None:
        note = (retrieval.get("stages", {}).get("alert_lookup") or {})
        if note.get("status") == "ok":
            missing.append("Sigma/detection rule metadata was not present in the alert document.")
    if anchor_time_skew(package) is not None:
        conflicts.append(
            f"Alert timestamp and original event timestamp differ by "
            f"{anchor_time_skew(package)}s (expected detection latency; recorded, not an error)."
        )

    events = package.get("events") or []
    alert = package.get("alert") or {}
    for event in events:
        event_code = str(event.get("event_id") or "")
        alert_code = str(alert.get("event_code") or "")
        if alert_code and event_code and event_correlated_to_alert(event) and event_code != alert_code:
            conflicts.append(
                f"Event code mismatch: alert carries event code {alert_code} but correlated "
                f"document {event.get('document_id')} carries {event_code}."
            )
        event_host = str(event.get("host") or "").strip().lower()
        alert_host = str(alert.get("host") or "").strip().lower()
        if event_host and alert_host and event_host not in (alert_host, alert_host + ".") \
                and not alert_host.startswith(event_host):
            conflicts.append(
                f"Host mismatch: alert host {alert.get('host')} vs event host {event.get('host')} "
                f"in document {event.get('document_id')}."
            )
        break  # cross-check only the primary (first) event
    return {"confirmed_observations": confirmed, "missing_data": missing, "conflicts": conflicts}


def event_correlated_to_alert(event: Dict[str, Any]) -> bool:
    strength = (event.get("correlation") or {}).get("strength")
    return strength in (STRENGTH_EXACT, STRENGTH_STRONG)


def anchor_time_skew(package: Dict[str, Any]) -> Optional[int]:
    """Signed seconds between alert @timestamp and the exact event timestamp."""
    alert = package.get("alert") or {}
    alert_ts = parse_es_timestamp(alert.get("timestamp") or "")
    exact = [
        e for e in (package.get("events") or [])
        if (e.get("correlation") or {}).get("strength") == STRENGTH_EXACT
    ]
    if alert_ts is None or not exact:
        return None
    event_ts = parse_es_timestamp(exact[0].get("timestamp"))
    if event_ts is None:
        return None
    return int((alert_ts - event_ts).total_seconds())


# --------------------------------------------------------------------------- #
# Prompt-ready rendering helpers used by siem_report
# --------------------------------------------------------------------------- #


def compact_events_for_prompt(
    package: Dict[str, Any], max_events: Optional[int] = None, max_chars: Optional[int] = None
) -> Tuple[str, int, int]:
    """Deterministic compact JSON of events, weighted exact > strong > contextual.

    Returns ``(json_text, included_count, omitted_count)``.
    """
    events = package.get("events") or []
    tier_order = {STRENGTH_EXACT: 0, STRENGTH_STRONG: 1, STRENGTH_CONTEXTUAL: 2}
    ordered = sorted(
        events,
        key=lambda e: (
            tier_order.get((e.get("correlation") or {}).get("strength", "contextual"), 3),
            str(e.get("timestamp") or ""),
        ),
    )
    limit = int(max_events if max_events is not None else _env_int("SIEM_INVESTIGATION_MAX_EVENTS", 8, 1, 64))
    char_limit = int(
        max_chars if max_chars is not None else _env_int("SIEM_INVESTIGATION_EVENTS_CHARS", 12000, 500, 200_000)
    )
    included: List[Dict[str, Any]] = []
    omitted = 0
    used = 0
    for event in ordered[:limit]:
        text = json.dumps(event, ensure_ascii=False)
        if used + len(text) > char_limit and included:
            break
        included.append(event)
        used += len(text)
    omitted = len(events) - len(included)
    # C3/WP3-C: persist per-document exclusion reasons without changing the
    # public 3-tuple contract of this function.
    details = []
    for skipped_event in ordered[len(included):]:
        reason = "event_limit" if len(included) >= limit else "character_budget"
        details.append({
            "index": skipped_event.get("index"),
            "document_id": skipped_event.get("document_id"),
            "timestamp": skipped_event.get("timestamp"),
            "query_family": (skipped_event.get("query_family")
                             or (skipped_event.get("correlation") or {}).get("method")),
            "reason": reason,
            "limit": limit if reason == "event_limit" else char_limit,
            "content_in_prompt": False,
        })
    _sr = package.setdefault("source_event_retrieval", {})
    _sr["prompt_omissions"] = details[:64]
    _sr["prompt_omissions_total"] = len(details)
    _sr["prompt_omissions_dropped_from_record"] = max(0, len(details) - 64)
    return json.dumps(included, ensure_ascii=False), len(included), omitted


def render_retrieval_line(package: Dict[str, Any]) -> str:
    """One-line human-readable retrieval status (for reports/logs)."""
    retrieval = package.get("source_event_retrieval") or {}
    window = retrieval.get("query_window") or {}
    return (
        f"status={retrieval.get('status')} | returned={retrieval.get('returned_count')} "
        f"| truncated={bool(retrieval.get('truncated'))} "
        f"| window={window.get('from')}..{window.get('to')} "
        f"| indices={','.join(retrieval.get('indices') or []) or 'none'}"
    )
