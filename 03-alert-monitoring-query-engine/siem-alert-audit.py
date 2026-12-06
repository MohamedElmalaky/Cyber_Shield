#!/usr/bin/env python3
"""Local Elastic SIEM alert triage poller.

Retrieves detection alerts through the supported Kibana Detection Engine API,
writes append-only JSONL audit records, and optionally asks a local Ollama model
for unverified triage guidance.  It never performs remediation.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import json
import logging
import os
import random
import re
import signal
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# Files default to living beside this module so the project is relocatable.
_APP_DIR = Path(__file__).resolve().parent

SCHEMA_VERSION = "1.0"
TRIAGE_SCHEMA_VERSION_V2 = "2.0"
EVENT_RAW_RECORD_TYPE = "siem_event_raw"
EVENT_RAW_SCHEMA_VERSION = "1.0"
EVIDENCE_REF_MAX = 10
DEFAULT_KIBANA_URL = os.environ.get("KIBANA_URL", "http://localhost:5601")
DEFAULT_KIBANA_USERNAME = os.environ.get("KIBANA_USERNAME", "elastic")
DEFAULT_KIBANA_SPACE = os.environ.get("KIBANA_SPACE", "default")
DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
DEFAULT_POLL_INTERVAL = int(os.environ.get("SIEM_POLL_INTERVAL_SECONDS", "30"))
DEFAULT_PAGE_SIZE = int(os.environ.get("SIEM_PAGE_SIZE", "100"))
DEFAULT_KIBANA_TIMEOUT = int(os.environ.get("KIBANA_TIMEOUT_SECONDS", "30"))
DEFAULT_OLLAMA_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "300"))
DEFAULT_OLLAMA_KEEP_ALIVE = os.environ.get("OLLAMA_KEEP_ALIVE", "30m")
DEFAULT_AUDIT_LOG = os.environ.get("SIEM_AUDIT_LOG", str(_APP_DIR / "audit.jsonl"))
DEFAULT_STATE_FILE = os.environ.get(
    "SIEM_STATE_FILE", str(_APP_DIR / "audit.state.json")
)

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

WORKER_STATE: Dict[str, Any] = {
    "status": "running",
    "last_successful_poll": None,
    "consecutive_failures": 0,
    "poll_interval_seconds": DEFAULT_POLL_INTERVAL,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def is_local_url(url: str) -> bool:
    try:
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].strip("[]")
    except Exception:
        return False
    return host in LOCAL_HOSTS


def make_ssl_context(url: str, verify: bool) -> Optional[ssl.SSLContext]:
    if not url.lower().startswith("https://"):
        return None
    if verify or not is_local_url(url):
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


def http_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: int,
    ssl_context: Optional[ssl.SSLContext],
) -> Tuple[int, Any]:
    request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ssl_context) as response:
            raw = response.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else None
            return response.status, parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
            message = parsed.get("message") or parsed.get("error") or body
        except json.JSONDecodeError:
            message = body.strip() or exc.reason
        raise HttpError(exc.code, str(message)) from exc
    except urllib.error.URLError as exc:
        raise ConnectionError(f"connection failed: {exc.reason}") from exc


class KibanaClient:
    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        space: str,
        verify_tls: bool,
        timeout: int,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.space = space
        self.timeout = timeout
        self.ssl_context = make_ssl_context(self.base_url, verify_tls)

    def _api_url(self, path: str) -> str:
        path = path.lstrip("/")
        if self.space and self.space != "default":
            return f"{self.base_url}/s/{self.space}/api/{path}"
        return f"{self.base_url}/api/{path}"

    def _headers(self) -> Dict[str, str]:
        token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        return {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "kbn-xsrf": "true",
        }

    def status(self) -> Dict[str, Any]:
        _, parsed = http_request(
            "GET",
            self._api_url("status"),
            headers=self._headers(),
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        return parsed or {}

    def count_alerts(self) -> int:
        body = {"size": 0, "query": {"match_all": {}}}
        _, parsed = http_request(
            "POST",
            self._api_url("detection_engine/signals/search"),
            headers=self._headers(),
            data=json.dumps(body).encode("utf-8"),
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        return int((parsed or {}).get("hits", {}).get("total", {}).get("value", 0))

    def search_alerts(
        self,
        size: int,
        search_after: Optional[List[Any]] = None,
        lookback_start: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[List[Any]]]:
        """Query detection alerts sorted by [@timestamp asc, kibana.alert.uuid asc].

        Pagination uses an ES keyset (search_after-style) cursor implemented as
        an explicit ``bool.should`` / ``minimum_should_match: 1`` OR over
        ``(@timestamp > cursor_ts) OR (@timestamp >= cursor_ts AND uuid > cursor_uuid)``.
        The cursor format is ``[sort_value, sort_value]`` exactly as returned in
        each hit's ``sort`` field, which keeps the incremental scan and the
        bounded late-arrival reconciliation pass cursor-compatible.
        """
        should_clauses: List[Dict[str, Any]] = []
        if isinstance(search_after, list) and len(search_after) >= 1:
            cursor_value = search_after[0]
            cursor_uuid = str(search_after[1]) if len(search_after) > 1 else ""
            cursor_ts = (
                float(cursor_value)
                if isinstance(cursor_value, (int, float)) and not isinstance(cursor_value, bool)
                else str(cursor_value)
            )
            should_clauses.append({"range": {"@timestamp": {"gt": cursor_ts}}})
            if cursor_uuid and cursor_uuid not in {"", "None"}:
                should_clauses.append(
                    {
                        "bool": {
                            "must": [
                                {"range": {"@timestamp": {"gte": cursor_ts}}},
                                {"range": {"kibana.alert.uuid": {"gt": cursor_uuid}}},
                            ]
                        }
                    }
                )
        if should_clauses:
            query: Dict[str, Any] = {
                "bool": {"should": should_clauses, "minimum_should_match": 1},
            }
            if lookback_start:
                query["bool"]["filter"] = [{"range": {"@timestamp": {"gte": lookback_start}}}]
        elif lookback_start:
            query = {"bool": {"filter": [{"range": {"@timestamp": {"gte": lookback_start}}}]}}
        else:
            query = {"match_all": {}}
        body: Dict[str, Any] = {
            "size": size,
            "sort": [{"@timestamp": "asc"}, {"kibana.alert.uuid": "asc"}],
            "query": query,
        }
        _, parsed = http_request(
            "POST",
            self._api_url("detection_engine/signals/search"),
            headers=self._headers(),
            data=json.dumps(body).encode("utf-8"),
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        hits = (parsed or {}).get("hits", {}).get("hits", [])
        next_cursor = hits[-1].get("sort") if hits else None
        return hits, next_cursor


class OllamaClient:
    def __init__(self, base_url: str, model: Optional[str], timeout: int, verify: bool = True, health_timeout: Optional[int] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.health_timeout = max(1, int(health_timeout or timeout))
        self.ssl_context = make_ssl_context(self.base_url, verify)

    def list_models(self) -> List[str]:
        _, parsed = http_request(
            "GET",
            f"{self.base_url}/api/tags",
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        models = []
        for item in (parsed or {}).get("models", []):
            name = item.get("name") or item.get("model")
            if name:
                models.append(str(name))
        return models

    def health(self) -> Dict[str, Any]:
        """Bounded Ollama health check (short timeout so /status never hangs)."""
        status, body = http_request(
            "GET",
            f"{self.base_url}/api/tags",
            timeout=self.health_timeout,
            ssl_context=self.ssl_context,
        )
        if status != 200 or not isinstance(body, dict):
            return {"reachable": False, "model_present": False, "models": []}
        models = [
            str(item.get("name"))
            for item in body.get("models", [])
            if isinstance(item, dict) and item.get("name")
        ]
        return {
            "reachable": True,
            "model_present": bool(self.model and self.model in models),
            "models": models,
        }

    def generate_json(self, prompt: str) -> Dict[str, Any]:
        if not self.model:
            raise RuntimeError("no Ollama model configured")
        body = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "keep_alive": DEFAULT_OLLAMA_KEEP_ALIVE,
            "format": "json",
        }
        _, parsed = http_request(
            "POST",
            f"{self.base_url}/api/generate",
            headers={"Content-Type": "application/json"},
            data=json.dumps(body).encode("utf-8"),
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        response_text = (parsed or {}).get("response")
        if not isinstance(response_text, str) or not response_text.strip():
            raise ValueError("Ollama returned an empty response")
        try:
            result = json.loads(response_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Ollama returned invalid JSON: {exc}") from exc
        if not isinstance(result, dict):
            raise ValueError("Ollama JSON response is not an object")
        return result


def load_state(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {
            "schema_version": SCHEMA_VERSION,
            "cursor": None,
            "processed_alert_ids": [],
            "stats": {
                "collected": 0,
                "duplicates_skipped": 0,
                "ai_success": 0,
                "ai_failure": 0,
            },
        }
    try:
        with path.open("r", encoding="utf-8") as handle:
            state = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        backup = path.with_name(f"{path.name}.corrupt-{int(time.time() * 1_000_000)}")
        try:
            path.replace(backup)
        except OSError:
            pass
        logging.warning("State file was corrupt and has been quarantined: %s", backup)
        state = {
            "schema_version": SCHEMA_VERSION,
            "cursor": None,
            "processed_alert_ids": [],
            "stats": {
                "collected": 0,
                "duplicates_skipped": 0,
                "ai_success": 0,
                "ai_failure": 0,
            },
        }
        return state
    if not isinstance(state, dict):
        state = {}
    state.setdefault("schema_version", SCHEMA_VERSION)
    state.setdefault("cursor", None)
    state.setdefault("processed_alert_ids", [])
    state.setdefault(
        "stats",
        {"collected": 0, "duplicates_skipped": 0, "ai_success": 0, "ai_failure": 0},
    )
    if not isinstance(state["processed_alert_ids"], list):
        state["processed_alert_ids"] = []
    # M1: valid JSON with wrong types must not create an endless failure loop.
    if not isinstance(state.get("stats"), dict):
        state["stats"] = {"collected": 0, "duplicates_skipped": 0, "ai_success": 0, "ai_failure": 0}
    if state.get("cursor") is not None and not isinstance(state["cursor"], list):
        state["cursor"] = None
    return state


def save_state(path: Path, state: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, ensure_ascii=False, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def load_audit_ids(path: Path, repair: bool = False) -> Tuple[set, int, bool, int]:
    """Return (ids, valid_count, partial_final_line, corrupt_complete_lines).

    With repair=False this function never modifies the audit file.  With
    repair=True an invalid final line may be removed after creating a backup.
    """
    if not path.exists():
        return set(), 0, False, 0
    with path.open("rb") as handle:
        data = handle.read()
    if not data:
        return set(), 0, False, 0
    lines = data.splitlines()
    ends_with_newline = data.endswith(b"\n")
    ids: set = set()
    valid_count = 0
    partial_final_line = False
    corrupt_complete_lines = 0

    for index, raw_line in enumerate(lines):
        if not raw_line.strip():
            continue
        try:
            record = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            is_final = index == len(lines) - 1
            if is_final and not ends_with_newline:
                partial_final_line = True
                if repair:
                    backup = path.with_name(f"{path.name}.bak-{int(time.time() * 1_000_000)}")
                    backup.write_bytes(data)
                    newline_pos = data.rfind(b"\n")
                    new_size = newline_pos + 1 if newline_pos >= 0 else 0
                    with path.open("rb+") as handle:
                        handle.truncate(new_size)
                    partial_final_line = False
                    logging.warning("Repaired partial final audit line using backup %s", backup)
            elif is_final:
                corrupt_complete_lines += 1
                if repair:
                    backup = path.with_name(f"{path.name}.bak-{int(time.time() * 1_000_000)}")
                    backup.write_bytes(data)
                    line_start = data.rfind(b"\n", 0, len(data) - len(raw_line)) + 1
                    if line_start < 0:
                        line_start = 0
                    with path.open("rb+") as handle:
                        handle.truncate(line_start)
                    corrupt_complete_lines -= 1
                    logging.warning("Repaired corrupt final audit line using backup %s", backup)
            else:
                corrupt_complete_lines += 1
                logging.warning("Skipping corrupt audit line %d", index + 1)
            continue
        valid_count += 1
        # Lifecycle bookkeeping rows are NOT "processed" markers: they only
        # describe how far an alert got.  Counting them would mark alerts as
        # processed before any work was done for them.
        if record.get("record_type") == "siem_alert_pipeline_state":
            continue
        key = record.get("dedup_key") or record.get("alert_id")
        if key is not None:
            ids.add(str(key))
    return ids, valid_count, partial_final_line, corrupt_complete_lines


def append_audit_record(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


SIMULATION_MARKER_RE = re.compile(
    r"SIMRUNMARKER-([A-Za-z0-9][A-Za-z0-9._-]{0,63})"
)


def _nested_value(source: Dict[str, Any], *path: str) -> Any:
    current: Any = source
    for part in path:
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def extract_simulation_context(source: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return lab-run correlation metadata when the alert carries a run marker.

    The marker is only read from the alert's own event text. No marker means
    ``None`` -- the alert is not labelled as synthetic.
    """
    candidates = [
        source.get("powershell.file.script_block_text"),
        _nested_value(source, "powershell", "file", "script_block_text"),
        _nested_value(source, "winlog", "event_data", "ScriptBlockText"),
        source.get("message"),
    ]
    for text in candidates:
        if not text:
            continue
        match = SIMULATION_MARKER_RE.search(str(text))
        if match:
            run_id = match.group(1)
            return {
                "run_id": run_id,
                "marker": match.group(0),
                "activity_context": "SYNTHETIC LAB VALIDATION",
            }
    return None


# ---------------------------------------------------------------------------
# Rule provenance (native-Elastic support: real metadata, never a name guess)
# ---------------------------------------------------------------------------
# The project's Sigma rules are imported into Kibana with their original Sigma
# UUID as ``rule_id``. Classification therefore uses ACTUAL metadata first
# (a rule_id match against the local Sigma inventory, then the rule author)
# and never merely the host application of a query. Alerts whose provenance
# cannot be established are explicitly labelled ``unknown`` - never guessed.

_SIGMA_IDS_CACHE: Optional[set] = None


def _sigma_rule_ids() -> set:
    """Read the ``id:`` field from the project's local Sigma rule YAML files.

    Fails soft (empty set) when the folder or files are unavailable; this must
    never block alert processing. The Sigma files are small, owned by this
    project, and declare ``id:`` at document level, so no YAML library is
    required.
    """
    global _SIGMA_IDS_CACHE
    if _SIGMA_IDS_CACHE is not None:
        return _SIGMA_IDS_CACHE
    ids: set = set()
    try:
        sigma_dir = Path(__file__).resolve().parent / "Sigma Rules"
        for yaml_path in sorted(sigma_dir.glob("*.yml")):
            try:
                for line in yaml_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    match = re.match(r"^id:\s*([0-9a-fA-F][0-9a-fA-F-]{7,})\s*$", line)
                    if match:
                        ids.add(match.group(1).strip().lower())
                        break
            except OSError:
                continue
    except Exception:  # noqa: BLE001 - provenance is best-effort metadata
        ids = set()
    _SIGMA_IDS_CACHE = ids
    return ids


def _flatten_rule_block(source: Dict[str, Any]) -> Dict[str, Any]:
    """Rule metadata from an alert hit, tolerating nested or flattened forms."""
    rule = _nested_value(source, "kibana", "alert", "rule")
    if isinstance(rule, dict) and rule:
        return rule
    prefix = "kibana.alert.rule."
    return {
        key[len(prefix):]: value
        for key, value in source.items()
        if key.startswith(prefix)
    }


def _classify_rule_source(source: Dict[str, Any], rule_external_id: Any) -> str:
    """Classify one alert's detection-rule provenance from actual metadata.

    Returns ``sigma_import`` (the rule_id exists in the project's local Sigma
    inventory, or the rule carries this project's importer authorship),
    ``native_elastic`` (authored by Elastic), or ``unknown`` (no evidence).
    """
    ids = _sigma_rule_ids()
    external = str(rule_external_id or "").strip().lower()
    if external and external in ids:
        return "sigma_import"
    rule = _flatten_rule_block(source)
    authors = rule.get("author")
    if not authors and isinstance(source.get("author"), list):
        authors = source.get("author")
    authored_by_elastic = False
    authored_by_project_importer = False
    if isinstance(authors, list):
        for entry in authors:
            text = str(entry).strip().lower()
            if text == "elastic":
                authored_by_elastic = True
            elif text == "soc automation & detection engineering team":
                authored_by_project_importer = True
    elif isinstance(authors, str):
        text = authors.strip().lower()
        authored_by_elastic = text == "elastic"
        authored_by_project_importer = text == "soc automation & detection engineering team"
    if authored_by_elastic and authored_by_project_importer:
        return "unknown"
    if authored_by_elastic:
        return "native_elastic"
    if authored_by_project_importer:
        return "sigma_import"
    return "unknown"


def _extract_original_event_ref(source: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Capture the exact source-event anchors carried by a detection alert.

    Handles both the nested ``kibana.alert`` object and the flattened
    ``kibana.alert.*`` keys returned by the detection-engine search API, so the
    report pipeline can retrieve the original documents even when the alert
    document lookup is unavailable later.
    """
    alert_block = source.get("kibana")
    alert_block = alert_block.get("alert") if isinstance(alert_block, dict) else None
    nested = alert_block if isinstance(alert_block, dict) else {}

    ancestors = nested.get("ancestors")
    if ancestors is None:
        ancestors = source.get("kibana.alert.ancestors")
    original_time = nested.get("original_time")
    if original_time is None:
        original_time = source.get("kibana.alert.original_time")
    original_event = nested.get("original_event")
    if original_event is None:
        original_event = source.get("kibana.alert.original_event")

    cleaned: List[Dict[str, Any]] = []
    if isinstance(ancestors, list):
        seen = set()
        for entry in ancestors[:16]:
            if not isinstance(entry, dict):
                continue
            index = entry.get("index")
            doc_id = entry.get("id")
            if not index or not doc_id or (str(index), str(doc_id)) in seen:
                continue
            seen.add((str(index), str(doc_id)))
            cleaned.append(
                {
                    "index": str(index),
                    "id": str(doc_id),
                    "depth": entry.get("depth"),
                    "type": entry.get("type"),
                }
            )
    ref: Dict[str, Any] = {}
    if cleaned:
        ref["ancestors"] = cleaned
    if original_time not in (None, ""):
        ref["original_time"] = str(original_time)
    if isinstance(original_event, dict):
        ref["original_event"] = original_event
    return ref or None


def _alert_context_subset(value: Any, keys: Optional[tuple] = None, cap: int = 12) -> Optional[Dict[str, Any]]:
    """Bounded, deterministic copy of an ECS object from the original alert.

    Absent objects become None; keys present with null values stay null so the
    distinction between absent, null and empty is preserved.
    """
    if not isinstance(value, dict):
        return None
    selected = list(keys) if keys else list(value.keys())[:cap]
    out: Dict[str, Any] = {}
    for key in selected[:cap]:
        if key not in value:
            continue
        item = value[key]
        if isinstance(item, str):
            out[key] = item[:300]
        elif isinstance(item, (int, float, bool)) or item is None:
            out[key] = item
    return out or None


def normalize_alert(hit: Dict[str, Any], space: str) -> Dict[str, Any]:
    source = hit.get("_source") or {}
    host = source.get("host")
    host_name = host.get("name") if isinstance(host, dict) else host
    event = source.get("event") if isinstance(source.get("event"), dict) else {}
    winlog = source.get("winlog") if isinstance(source.get("winlog"), dict) else {}
    rule_block = _flatten_rule_block(source)
    # Prefer the flattened Kibana fields, but fall back to the nested rule
    # block so either alert-document shape keeps its identity (the artifact
    # naming gate must not see "Unknown rule" when metadata exists).
    rule_uuid = source.get("kibana.alert.rule.uuid") or rule_block.get("uuid")
    rule_external_id = (
        source.get("kibana.alert.rule.rule_id")
        or rule_block.get("rule_id")
        or rule_block.get("id")
    )
    rule_name = source.get("kibana.alert.rule.name") or rule_block.get("name")
    rule_tags = rule_block.get("tags")
    rule_author = rule_block.get("author")
    rule_type = rule_block.get("type")
    cap = 12
    return {
        "dedup_key": str(hit.get("_id")),
        "alert_id": str(hit.get("_id")),
        "alert_uuid": source.get("kibana.alert.uuid"),
        "alert_timestamp": source.get("@timestamp"),
        "collected_at": utc_now(),
        "space": space,
        "rule": {
            "name": rule_name,
            "id": rule_uuid or rule_external_id,
            "rule_id": rule_external_id,
            "uuid": rule_uuid,
            "severity": source.get("kibana.alert.severity"),
            "risk_score": source.get("kibana.alert.risk_score"),
        },
        "rule_source": _classify_rule_source(source, rule_external_id),
        "rule_type": rule_type if isinstance(rule_type, str) else None,
        "rule_tags": [str(tag) for tag in rule_tags[:cap]] if isinstance(rule_tags, list) else None,
        "rule_author": (
            [str(entry) for entry in rule_author[:4]]
            if isinstance(rule_author, list)
            else ([str(rule_author)] if isinstance(rule_author, str) else None)
        ),
        "status": source.get("kibana.alert.status"),
        "workflow_status": source.get("kibana.alert.workflow_status"),
        "host": {"name": host_name},
        "event": {
            "code": source.get("kibana.alert.original_event.code") or event.get("code"),
            "provider": source.get("kibana.alert.original_event.provider") or event.get("provider"),
            "channel": winlog.get("channel"),
        },
        "simulation": extract_simulation_context(source),
        "original_event_ref": _extract_original_event_ref(source),
        # Additive ECS context from the original alert document. Missing fields
        # stay absent; explicitly null keys are preserved as null.
        "user": _alert_context_subset(source.get("user")),
        "process": _alert_context_subset(source.get("process")),
        "process_parent": _alert_context_subset((source.get("process") or {}).get("parent") if isinstance(source.get("process"), dict) else None),
        "source_endpoint": _alert_context_subset(source.get("source")),
        "destination_endpoint": _alert_context_subset(source.get("destination")),
        "event_fields": _alert_context_subset(
            event, keys=("category", "action", "dataset", "created", "ingested", "kind", "module")
        ),
        "host_identity": _alert_context_subset(host, keys=("name", "id", "hostname", "domain"))
        if isinstance(host, dict) else None,
        "sort_cursor": hit.get("sort"),
    }


def validate_triage_result(result: Any) -> Dict[str, Any]:
    if not isinstance(result, dict):
        raise ValueError("triage result is not a JSON object")
    required = {
        "classification",
        "confidence",
        "reasoning",
        "supporting_evidence",
        "recommended_next_steps",
    }
    missing = required.difference(result)
    if missing:
        raise ValueError(f"triage result missing fields: {sorted(missing)}")
    if result["classification"] not in {"TP", "FP", "Inconclusive"}:
        raise ValueError("invalid classification")
    confidence = result["confidence"]
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        raise ValueError("confidence must be numeric")
    if confidence < 0 or confidence > 1:
        raise ValueError("confidence must be between 0 and 1")
    if not isinstance(result["reasoning"], str):
        raise ValueError("reasoning must be a string")
    if not isinstance(result["supporting_evidence"], list):
        raise ValueError("supporting_evidence must be a list")
    if not isinstance(result["recommended_next_steps"], list):
        raise ValueError("recommended_next_steps must be a list")
    return result


def _classify_ollama_error(exc: BaseException) -> str:
    """Classify the Ollama failure kind (Sprint 3 P0).

    Distinguishes: connection reset/refused (ConnectionError), timeout
    (TimeoutError / urllib timeout), invalid response (non-JSON / empty),
    schema-validation failure (validated triage fields), model unavailable,
    and anything else as ``unknown``.
    """
    if isinstance(exc, ConnectionError):
        return "ollama_connection_error"
    if isinstance(exc, TimeoutError):
        return "ollama_timeout"
    if isinstance(exc, RuntimeError):
        if str(exc) == "no Ollama model configured":
            return "ollama_model_unavailable"
        if "unreachable" in str(exc).lower():
            return "ollama_connection_error"
        return "unknown"
    if isinstance(exc, ValueError):
        text = str(exc)
        if "invalid JSON" in text or "empty response" in text:
            return "ollama_invalid_response"
        if "missing fields" in text or "must be" in text or "must be between" in text:
            return "triage_schema_validation_error"
        return "triage_schema_validation_error"
    if isinstance(exc, (OSError, urllib.error.URLError)):
        return "ollama_connection_error"
    return "unknown"


def analyze_alert(
    alert: Dict[str, Any],
    ollama: OllamaClient,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    minimal_context = {
        "rule": alert["rule"]["name"],
        "severity": alert["rule"]["severity"],
        "alert_timestamp": alert["alert_timestamp"],
        "host": alert["host"]["name"],
        "event_code": alert["event"]["code"],
        "event_provider": alert["event"]["provider"],
        "channel": alert["event"]["channel"],
        "status": alert["status"],
        "workflow_status": alert["workflow_status"],
    }
    for _key in ("user", "process", "process_parent", "source_endpoint",
                 "destination_endpoint", "event_fields", "host_identity"):
        if alert.get(_key):
            minimal_context[_key] = alert[_key]
    evidence_status = (
        str(evidence.get("retrieval_status") or "unavailable") if evidence else "unavailable"
    )
    prompt = (
        "You are a defensive SOC triage assistant. Analyze the following SIEM alert. "
        "Return only valid JSON with exactly these fields: "
        "classification (TP, FP, or Inconclusive), confidence (number from 0 to 1), "
        "reasoning (concise evidence-based explanation), supporting_evidence (list of observed fields), "
        "recommended_next_steps (list of safe investigation suggestions). "
        "Do not recommend destructive or automated remediation actions. "
        "Treat the result as an unverified recommendation, not a confirmed incident.\n\n"
        f"Alert context: {json.dumps(minimal_context, ensure_ascii=False)}\n"
        f"{_evidence_prompt_block(evidence)}"
    )
    try:
        raw = ollama.generate_json(prompt)
        if evidence is not None:
            validated = validate_triage_result_v2(raw)
            schema_version = TRIAGE_SCHEMA_VERSION_V2
        else:
            validated = validate_triage_result(raw)
            schema_version = SCHEMA_VERSION
        # Authoritative evidence fields come from the collector, never the model.
        events = [e for e in (evidence or {}).get("evidence_items") or []]
        validated["evidence_status"] = evidence_status
        validated["evidence_items_count"] = len(events)
        validated["evidence_refs"] = [
            f"{e.get('index') or 'unknown'}:{e.get('document_id') or 'unknown'}"
            for e in events[:EVIDENCE_REF_MAX]
            if isinstance(e, dict) and (e.get("document_id") or e.get("index"))
        ]
        validated["evidence_truncated"] = bool((evidence or {}).get("truncated"))
        if evidence is not None:
            validated.setdefault("analyst_review_required", True)
        logging.info(
            "Ollama triage for alert %s: evidence_status=%s evidence_items=%d classification=%s",
            alert.get("alert_id"),
            evidence_status,
            len(events),
            validated.get("classification"),
        )
        return {
            "status": "completed",
            "model": ollama.model,
            "analysis": validated,
            "error": None,
            "label": "unverified AI recommendation",
            "schema_version": schema_version,
        }
    except Exception as exc:  # noqa: BLE001 - preserve the alert even if AI fails
        logging.warning("Ollama triage failed for %s: %s", alert["dedup_key"], exc)
        return {
            "status": "failed",
            "model": ollama.model,
            "analysis": None,
            "error": str(exc),
            "error_kind": _classify_ollama_error(exc),
            "label": "unverified AI recommendation",
            "schema_version": TRIAGE_SCHEMA_VERSION_V2 if evidence is not None else SCHEMA_VERSION,
        }


def build_audit_record(
    alert: Dict[str, Any],
    triage: Dict[str, Any],
) -> Dict[str, Any]:
    record = {
        "schema_version": triage.get("schema_version") or SCHEMA_VERSION,
        "record_type": "siem_alert_triage",
        "collected_at": alert["collected_at"],
        "source": "kibana_detection_engine",
        "space": alert["space"],
        "dedup_key": alert["dedup_key"],
        "alert_id": alert["alert_id"],
        "alert_uuid": alert["alert_uuid"],
        "alert_timestamp": alert["alert_timestamp"],
        "rule": alert["rule"],
        "status": alert["status"],
        "workflow_status": alert["workflow_status"],
        "host": alert["host"],
        "event": alert["event"],
        "simulation": alert.get("simulation"),
        "triage": triage,
    }
    # Additive provenance fields (native-Elastic support). Older audit records
    # simply lack these keys; consumers must treat them as optional.
    if alert.get("rule_source"):
        record["rule_source"] = alert["rule_source"]
    if alert.get("rule_type"):
        record["rule_type"] = alert["rule_type"]
    if alert.get("rule_tags"):
        record["rule_tags"] = alert["rule_tags"]
    if alert.get("rule_author"):
        record["rule_author"] = alert["rule_author"]
    if alert.get("original_event_ref"):
        record["original_event_ref"] = alert["original_event_ref"]
    return record


def _append_event_raw_record(audit_path: Path, alert: Dict[str, Any], evidence: Optional[Dict[str, Any]]) -> None:
    """Append the separate, backward-compatible ``siem_event_raw`` audit record.

    A separate line (per PR2) so v1 readers stay untouched: every consumer
    filters by ``record_type``.  No record is appended when retrieval produced
    nothing (evidence is None).
    """
    evidence_record = build_event_raw_record(alert, evidence)
    if evidence_record is not None:
        append_audit_record(audit_path, evidence_record)


# --------------------------------------------------------------------------- #
# Raw-evidence integration (Sprint 1, PR1-PR3): evidence-aware poller triage
# --------------------------------------------------------------------------- #


def _evidence_max_events() -> int:
    """Bounded evidence ceiling from the collector config (default 25)."""
    try:
        from siem_event_pipeline import PipelineConfig

        return int(PipelineConfig.from_env().max_total_events)
    except Exception:  # noqa: BLE001 - fall back to the documented default
        return 25


def _cap_json(obj: Any, limit: int) -> str:
    text = json.dumps(obj, ensure_ascii=False)
    if len(text) <= limit:
        return text
    return text[:limit] + "...[truncated]"


def collect_alert_evidence(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Collect the bounded ES raw-event evidence for one alert (PR1).

    Reuses the existing collector (``siem_event_pipeline.collect_evidence``);
    there is no second retrieval engine.  Never raises: failures are reported
    honestly as ``retrieval_status`` ("failed" / "no_identifiers" /
    "unavailable") so a failed lookup can never be mistaken for "no events".
    """
    alert_id = alert.get("alert_id") or alert.get("alert_uuid") or alert.get("dedup_key")
    logging.info("Evidence retrieval started for alert %s", alert_id)
    try:
        from siem_event_pipeline import collect_evidence

        package = collect_evidence(alert)
    except Exception as exc:  # noqa: BLE001 - retrieval must never crash the alert
        logging.warning("Evidence retrieval failed for alert %s: %s", alert_id, exc)
        return {
            "evidence_schema": "evidence.v1",
            "retrieval_status": "failed",
            "evidence_items": [],
            "evidence_summary": {"confirmed_observations": [], "missing_data": [], "conflicts": []},
            "retrieval_errors": [f"collector raised: {exc}"[:180]],
            "retrieval_metadata": {"truncated": False, "stages": {}, "indices": []},
            "timeline": None,
            "provenance": {"collector": "siem_event_pipeline"},
            "discover_queries": {"schema_version": "discover_query.v1", "queries": []},
        }
    retrieval = package.get("source_event_retrieval") or {}
    events = [e for e in (package.get("events") or []) if isinstance(e, dict)]
    timeline = None
    try:
        from siem_investigation_upgrade import _build_timeline

        timeline = _build_timeline(events, retrieval)
    except Exception:  # timeline is optional context; never fail the flow
        timeline = None
    status = str(retrieval.get("status") or "unavailable")
    max_events = _evidence_max_events()
    logging.info(
        "Evidence retrieval completed for alert %s: status=%s events=%d truncated=%s",
        alert_id, status, len(events), bool(retrieval.get("truncated")),
    )
    return {
        "evidence_schema": str(package.get("schema_name") or "evidence.v1"),
        "evidence_package_version": package.get("schema_version"),
        "retrieval_status": status,
        "evidence_items": events[:max_events],
        "evidence_summary": package.get("evidence_summary") or {},
        "truncated": bool(retrieval.get("truncated")),
        "retrieval_errors": [str(e)[:180] for e in (retrieval.get("retrieval_errors") or [])][:20],
        "retrieval_metadata": {
            "indices": [str(i) for i in (retrieval.get("indices") or [])][:32],
            "returned_count": int(retrieval.get("returned_count") or 0),
            "retrieved_count": int(retrieval.get("retrieved_count") or 0),
            "unique_count": int(retrieval.get("unique_count") or 0),
            "duplicates_removed": int(retrieval.get("duplicates_removed") or 0),
            "total_matches": int(retrieval.get("total_matches") or 0),
            "total_matches_is_lower_bound": bool(retrieval.get("total_matches_is_lower_bound")),
            "omitted_from_prompt": max(0, int(retrieval.get("returned_count") or 0) - len(events[:max_events])),
            "omission_reasons": retrieval.get("omission_reasons") or [],
            "attempted": bool(retrieval.get("attempted")),
            "attempt_status": retrieval.get("attempt_status") or "not_attempted",
            "anchors_present": bool(retrieval.get("anchors_present")),
            "stages": {
                key: value
                for key, value in (retrieval.get("stages") or {}).items()
                if isinstance(value, (str, int, float, bool, list, dict))
            },
            "query_window": retrieval.get("query_window"),
        },
        "timeline": timeline,
        "provenance": package.get("provenance") or {},
        "query_executions": package.get("query_executions") or [],
        "discover_queries": package.get("discover_queries") or {},
        "mapping_discovery": package.get("mapping_discovery") or {"status": "unavailable"},
    }


_EVIDENCE_STRENGTH_TIER = {"exact": 0, "strong": 1, "contextual": 2}


def _order_evidence_for_prompt(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Present strongest/direct evidence first (exact, then strong, then contextual)."""
    return sorted(
        events,
        key=lambda e: _EVIDENCE_STRENGTH_TIER.get(
            str((e.get("correlation") or {}).get("strength") or ""), 3
        ),
    )


def _find_triggering_event(events: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The alert's exact triggering event, when present; otherwise the earliest."""
    for event in events:
        if (event.get("correlation") or {}).get("strength") == "exact":
            return event
    return events[0] if events else None


def _extract_user_from_evidence(events: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Best-effort user identity present in evidence (reporting only, never fabrication)."""
    for event in events[:8]:
        relevant = event.get("relevant_fields")
        relevant = relevant if isinstance(relevant, dict) else {}
        user = relevant.get("user") if isinstance(relevant.get("user"), dict) else None
        if user:
            name = user.get("name") or user.get("id")
            if name:
                return {"user_name": str(name)}
        for key in ("user.name", "user.id", "TargetUser.name"):
            if relevant.get(key):
                return {"user_name": str(relevant[key])}
    return None


def _evidence_prompt_block(evidence: Optional[Dict[str, Any]]) -> str:
    """Build the raw-evidence section of the Ollama triage prompt (PR3).

    Distinguishes directly observed, strongly correlated, contextually
    correlated, inferred and not-available facts; never fabricates evidence.
    """
    if not evidence:
        return (
            "- Raw event evidence: NONE retrieved (retrieval_status=unavailable). "
            "Base the assessment only on the alert metadata above; mark where "
            "conclusions are limited."
        )
    status = str(evidence.get("retrieval_status") or "unknown")
    events = [e for e in (evidence.get("evidence_items") or []) if isinstance(e, dict)]
    ordered = _order_evidence_for_prompt(events)
    triggering = _find_triggering_event(ordered)
    related = [e for e in ordered if e is not triggering]
    lines = [
        f"- Raw event evidence (schema={evidence.get('evidence_schema', 'evidence.v1')}, "
        f"retrieval_status={status}):",
        f"- Event count: {len(events)} (max {_evidence_max_events()})",
        f"- Evidence accounting: available={len(events)}, included={len(events)}, "
        f"omitted_before_triage={0}, truncation={bool(evidence.get('truncated'))}",
    ]
    _meta = evidence.get("retrieval_metadata") or {}
    if _meta.get("omitted_from_prompt") or _meta.get("duplicates_removed"):
        lines.append(
            "- Omission accounting: "
            f"omitted_from_prompt={int(_meta.get('omitted_from_prompt') or 0)}, "
            f"duplicates_removed={int(_meta.get('duplicates_removed') or 0)}; "
            "document IDs alone are not document content."
        )
    if evidence.get("truncated"):
        lines.append("- Evidence was truncated to the configured bound; strongest evidence is listed first.")
    errors = [str(e) for e in evidence.get("retrieval_errors") or []][:10]
    if errors:
        lines.append(f"- Retrieval errors (bounded): {json.dumps(errors, ensure_ascii=False)}")
    if triggering is not None:
        lines.append(f"- Triggering event (strength=exact): {_cap_json(triggering, 2000)}")
    else:
        lines.append("- Triggering event: none retrieved (no exact ancestor events)")
    if related:
        _shown = related[:15]
        lines.append(
            f"- Related events (correlated, available={len(related)}, included={len(_shown)}, "
            f"omitted={len(related) - len(_shown)}, max={_evidence_max_events()}): "
            f"{_cap_json(_shown, 12000)}"
        )
    user = _extract_user_from_evidence(ordered)
    if user:
        lines.append(f"- User information observed in evidence: {json.dumps(user, ensure_ascii=False)}")
    timeline = evidence.get("timeline")
    if isinstance(timeline, list) and timeline:
        lines.append(f"- Timeline: {_cap_json(timeline[:10], 6000)}")
    summary = evidence.get("evidence_summary") or {}
    for key, label in (
        ("confirmed_observations", "Confirmed observations"),
        ("missing_data", "Missing data"),
        ("conflicts", "Conflicts"),
    ):
        values = summary.get(key)
        if isinstance(values, list) and values:
            lines.append(f"- {label}: {json.dumps([str(v) for v in values[:10]], ensure_ascii=False)}")
    provenance = evidence.get("provenance") or {}
    if provenance.get("collector"):
        lines.append(f"- Evidence provenance: collector={provenance.get('collector')}")
    # Query-driven discovery provenance (bounded): the model sees which ES
    # queries were derived from real fields, what they returned and what failed.
    query_records = [r for r in (evidence.get("query_executions") or []) if isinstance(r, dict)]
    if query_records:
        families: Dict[str, int] = {}
        failed_q = 0
        empty_q = 0
        for qr in query_records:
            families[str(qr.get("family"))] = families.get(str(qr.get("family")), 0) + 1
            if qr.get("status") == "failed":
                failed_q += 1
            elif qr.get("status") == "empty":
                empty_q += 1
        mapping = evidence.get("mapping_discovery") or {}
        lines.append(
            "- Query discovery: "
            f"{len(query_records)} deterministic ES query/queries from alert+rule+mapping fields; "
            f"families={json.dumps(families, ensure_ascii=False)}; "
            f"failed={failed_q}; empty={empty_q}; "
            f"mapping={mapping.get('status', 'unavailable') if isinstance(mapping, dict) else 'unavailable'}"
        )
        lines.append(
            "- Query semantics: queries were derived ONLY from verified alert/rule/event fields, "
            "never invented. A failed or empty query is NOT evidence that activity did not occur; "
            "report it as unavailable, never as a negative finding."
        )
        dq = evidence.get("discover_queries") or {}
        if isinstance(dq, dict) and dq.get("queries"):
            generated = sum(1 for q in dq["queries"] if isinstance(q, dict) and q.get("kql"))
            warned = sum(1 for q in dq["queries"] if isinstance(q, dict) and q.get("warnings"))
            lines.append(
                "- Discover KQL: "
                f"{generated}/{len(dq['queries'])} query/queries produced copyable KQL; "
                f"{warned} with warnings. Use the time range in the evidence package for Discover."
            )
    lines.append(
        "- Provenance semantics: each event carries correlation {method, strength, reason}; "
        "strength=exact means directly observed, strength=strong means strongly correlated "
        "(same process identity / activity), strength=contextual means supporting context only. "
        "Do not infer causation from contextual correlation."
    )
    lines.append(
        "- Distinguish in reasoning: directly observed, strongly correlated, contextually "
        "correlated, inferred, or not available. Do not claim a TP/FP verdict without "
        "supporting evidence."
    )
    lines.append(
        "- Only report fields present in the evidence; never fabricate command lines, "
        "usernames, IP addresses, file paths or other events."
    )
    return "\n".join(lines)


V2_OPTIONAL_TRIAGE_FIELDS = (
    "evidence_status",
    "evidence_items_count",
    "evidence_refs",
    "evidence_truncated",
    "contradicting_evidence",
    "verdict_reason",
    "analyst_review_required",
    "risk_severity",
    "evidence_limitations",
)


def _validate_v2_optional_field(key: str, value: Any) -> Any:
    """Validate one optional v2 triage field; return None when malformed."""
    if key == "evidence_status":
        return value if isinstance(value, str) and value.strip() else None
    if key == "evidence_items_count":
        return int(value) if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
    if key in ("evidence_refs", "contradicting_evidence", "evidence_limitations"):
        if not isinstance(value, list):
            return None
        cleaned = [str(v)[:200] for v in value[:10] if v is not None and str(v).strip()]
        return cleaned or None
    if key == "evidence_truncated":
        return value if isinstance(value, bool) else None
    if key == "verdict_reason":
        return str(value)[:300] if isinstance(value, str) and value.strip() else None
    if key == "analyst_review_required":
        return value if isinstance(value, bool) else None
    if key == "risk_severity":
        return str(value)[:30] if isinstance(value, str) and value.strip() else None
    return None


def validate_triage_result_v2(result: Any) -> Dict[str, Any]:
    """Validate a triage result against the backward-compatible v2 schema.

    The v1 core fields are mandatory (see validate_triage_result).  Optional v2
    fields the model returned are kept when they type-check; malformed
    optional fields are dropped (never trusted) — the authoritative evidence
    fields are filled by analyze_alert() from the collector, not from the model.
    """
    validated = validate_triage_result(result)
    for key, value in list(validated.items()):  # copy: fields are dropped in place
        if key in V2_OPTIONAL_TRIAGE_FIELDS:
            kept = _validate_v2_optional_field(key, value)
            if kept is None:
                validated.pop(key, None)
            else:
                validated[key] = kept
    return validated


def build_event_raw_record(
    alert: Dict[str, Any], evidence: Optional[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """Build the durable ``siem_event_raw`` audit record for one alert (PR2).

    Additive: readers filter by ``record_type``, so v1 records are unaffected.
    The record is bounded: event items and stage data are capped.
    """
    if not evidence:
        return None
    retrieval = evidence.get("retrieval_metadata") or {}
    events = [e for e in (evidence.get("evidence_items") or []) if isinstance(e, dict)]
    summary = evidence.get("evidence_summary") or {}
    stages = retrieval.get("stages") or {}
    return {
        "schema_version": EVENT_RAW_SCHEMA_VERSION,
        "record_type": EVENT_RAW_RECORD_TYPE,
        "collected_at": utc_now(),
        "source": "siem_event_pipeline",
        "alert_id": str(alert.get("alert_id") or ""),
        "alert_uuid": alert.get("alert_uuid"),
        "dedup_key": alert.get("dedup_key"),
        "report_id": "",
        "evidence_version": str(evidence.get("evidence_schema") or "evidence.v1"),
        "retrieval_status": str(evidence.get("retrieval_status") or "unavailable"),
        "retrieval_metadata": {
            "indices": [str(i) for i in (retrieval.get("indices") or [])][:32],
            "returned_count": int(retrieval.get("returned_count") or len(events)),
            "total_matches": int(retrieval.get("total_matches") or 0),
            "truncated": bool(evidence.get("truncated") or retrieval.get("truncated")),
            "retrieval_errors": [str(e)[:180] for e in (evidence.get("retrieval_errors") or [])][:10],
            "stages": {
                key: value
                for key, value in (stages or {}).items()
                if isinstance(value, (str, int, float, bool, list, dict))
            },
            "anchors_present": bool(retrieval.get("anchors_present")),
            "attempted": bool(retrieval.get("attempted")),
            "query_window": retrieval.get("query_window"),
        },
        "evidence_items": events[:_evidence_max_events()],
        "evidence_summary": {
            "confirmed_observations": [str(v) for v in (summary.get("confirmed_observations") or [])[:10]],
            "missing_data": [str(v) for v in (summary.get("missing_data") or [])[:10]],
            "conflicts": [str(v) for v in (summary.get("conflicts") or [])[:10]],
        },
        "timeline": evidence.get("timeline"),
        "provenance": evidence.get("provenance"),
        "discover_queries": {
            "schema_version": (evidence.get("discover_queries") or {}).get("schema_version"),
            "query_count": (evidence.get("discover_queries") or {}).get("query_count", 0),
            "queries": (evidence.get("discover_queries") or {}).get("queries", [])[:32],
        },
    }


def build_notification_summary_record(
    alert: Dict[str, Any],
    summary: Dict[str, Any],
    pipeline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compact, append-only record of the notification processing result.

    Per-recipient/per-channel delivery detail lives in the notification journal
    (see siem_notify.py); this audit record keeps the alert -> notification link
    so the full lifecycle is auditable from audit.jsonl alone.
    """
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "siem_alert_notification",
        "collected_at": utc_now(),
        "source": "siem_notify",
        "space": alert["space"],
        "dedup_key": f"{alert['dedup_key']}:notification",
        "alert_id": alert["alert_id"],
        "alert_uuid": alert["alert_uuid"],
        "alert_timestamp": alert["alert_timestamp"],
        "notification": {
            "mode": summary.get("mode"),
            "downgraded_from": summary.get("downgraded_from"),
            "report_id": summary.get("report_id"),
            "counts": summary.get("counts"),
            "outcomes": summary.get("outcomes"),
            "error": summary.get("error"),
        },
    }
    if pipeline is not None:
        record["pipeline"] = pipeline
    return record


def _siem_notify_module() -> Any:
    import siem_notify  # local import keeps module import side-effect free
    return siem_notify


def _pipeline_module() -> Any:
    """Import the durable pipeline-state module (optional dependency)."""
    try:
        import siem_pipeline_state

        return siem_pipeline_state
    except Exception as exc:  # noqa: BLE001 - the ledger must never break the poller
        logging.warning("Pipeline state module unavailable: %s", exc)
        return None


def record_pipeline_state(
    audit_path: Path,
    alert_id: str,
    state: str,
    **fields: Any,
) -> None:
    """Append one durable lifecycle transition to the audit journal.

    The transition is written to the *existing* append-only audit journal, so
    no parallel state store is introduced.  Failures are logged and never
    break collection.
    """
    module = _pipeline_module()
    if module is None or not alert_id:
        return
    try:
        module.PipelineLedger(audit_path).record(alert_id, state, **fields)
    except Exception as exc:  # noqa: BLE001 - bookkeeping must never break the pipeline
        logging.warning("Could not record pipeline state %s for %s: %s", state, alert_id, exc)


def siem_notify_report_gate_status(report_meta: Optional[Dict[str, Any]]) -> Tuple[bool, str]:
    """Delivery-gate status for one report payload (delegates to siem_notify)."""
    try:
        return _siem_notify_module().report_gate_status(report_meta)
    except Exception as exc:  # noqa: BLE001 - defensive: same predicate, degraded reason
        if (
            isinstance(report_meta, dict)
            and report_meta.get("report_id")
            and report_meta.get("analysis_status") == "completed"
            and report_meta.get("report_status") == "completed"
            and report_meta.get("investigation_status") == "completed"
        ):
            return True, ""
        return False, f"report not validated (delivery gate helpers unavailable: {type(exc).__name__})"


def siem_notify_gate_valid(report_meta: Optional[Dict[str, Any]]) -> bool:
    return siem_notify_report_gate_status(report_meta)[0]


def run_notifications(
    notifier: Any,
    record: Dict[str, Any],
    alert: Dict[str, Any],
    audit_path: Path,
    *,
    reports_dir: Optional[Path] = None,
    report_generator: Optional[Any] = None,
) -> None:
    """Run the notification step for one audited alert.

    When a reports directory is configured, a persistent incident report is
    generated first and its compact metadata travels with the notification so
    every delivery row maps alert -> report -> recipient -> channel. Report
    failures are logged and never block notifications or collection.
    """
    notification_record = record
    try:
        from siem_suppression import is_suppressed_alert
        if isinstance(alert, dict) and is_suppressed_alert(alert):
            logging.warning(
                "Notification suppressed for alert %s (owner-approved Sigma rule output suppression: %s)",
                alert.get("alert_id"), (alert.get("rule") or {}).get("rule_id"),
            )
            return
    except Exception:  # noqa: BLE001 - suppression must never crash the notifier
        pass
    report_meta: Optional[Dict[str, Any]] = None
    report_started = time.perf_counter()
    if reports_dir is not None:
        try:
            if report_generator is None:
                import siem_report

                event_source = os.environ.get("SIEM_REPORT_EVENT_SOURCE", "auto")
                canonical_raw = os.environ.get("SIEM_CANONICAL_REPORT", "0")
                canonical_norm = canonical_raw.strip().lower()
                if canonical_norm not in {"0", "false", "no", "off", "1", "true", "yes", "on"}:
                    logging.warning(
                        "SIEM_CANONICAL_REPORT=%r is not a recognized value; using the legacy reporting path",
                        canonical_raw,
                    )
                use_canonical = canonical_norm in {"1", "true", "yes", "on"}
                if use_canonical:
                    import siem_investigation_integration as _integration

                    report_generator = lambda rec, out: _integration.canonical_report_generator(
                        rec, str(out)
                    )
                else:
                    report_generator = lambda rec, out: siem_report.report_meta(
                        siem_report.generate_report(
                            rec,
                            ai=siem_report.default_ai_client(),
                            out_dir=str(out),
                            event_source=event_source,
                        )
                    )
            meta = report_generator(record, Path(reports_dir))
            if isinstance(meta, dict) and meta.get("report_id"):
                report_meta = meta
        except Exception as exc:  # noqa: BLE001 - reports must not break the pipeline
            logging.error(
                "Incident report generation failed for %s: %s", alert["dedup_key"], exc
            )

        # Round 6 bounded re-generation: transient Ollama outages at report
        # time must not freeze a degraded report into the pipeline forever.
        # At most two extra generation attempts with a short fixed backoff —
        # never an infinite loop, never fabricated content.
        if report_generator is not None:
            for attempt in (1, 2):
                if report_meta is not None and siem_notify_gate_valid(report_meta):
                    break
                time.sleep(1)
                try:
                    meta = report_generator(record, Path(reports_dir))
                except Exception as exc:  # noqa: BLE001
                    logging.warning(
                        "Report re-generation attempt %d failed for %s: %s",
                        attempt,
                        alert["dedup_key"],
                        exc,
                    )
                    continue
                if isinstance(meta, dict) and meta.get("report_id"):
                    report_meta = meta
        if isinstance(report_meta, dict) and report_meta.get("report_id"):
            notification_record = dict(record)
            notification_record["report"] = report_meta
    report_seconds = round(time.perf_counter() - report_started, 3)
    pipeline: Optional[Dict[str, Any]] = None
    if report_meta is not None:
        confirmed = report_meta.get("confirmed_findings")
        suspicious = report_meta.get("suspicious_indicators")
        pipeline = {
            "report_step_seconds": report_seconds,
            "report_id": report_meta.get("report_id"),
            "evidence_status": report_meta.get("evidence_status"),
            "source_events_returned": report_meta.get("source_events_returned"),
            "confirmed_findings": confirmed,
            "suspicious_indicators": suspicious,
            "requires_analyst_review": report_meta.get("requires_analyst_review", True),
        }
    require_valid_report = False
    hold_reason = ""
    if reports_dir is not None:
        gate_valid, gate_reason = siem_notify_report_gate_status(report_meta)
        require_valid_report = True
        if not gate_valid:
            hold_reason = gate_reason
            logging.error(
                "Notification held for %s: report not validated (%s); analyst review required",
                alert["dedup_key"],
                gate_reason,
            )
    elif getattr(notifier, "config", None) is not None and notifier.config.mode == "production":
        # Defence in depth: a production call path without a report must never
        # be treated as a validated investigation.
        require_valid_report = True
        hold_reason = "report generation disabled; delivery held for analyst review"
        logging.error("Notification held for %s: no validated report (generation disabled)", alert["dedup_key"])
    try:
        # Bounded retries with backoff for retryable delivery failures;
        # never resends a successfully delivered message (journal idempotency).
        retry_enabled = os.environ.get("SIEM_NOTIFY_RETRY", "1").strip().lower() not in {
            "0",
            "false",
            "no",
        }
        summary = notifier.notify_record(
            notification_record,
            retry=retry_enabled,
            require_valid_report=require_valid_report,
            hold_reason=hold_reason,
        )
    except Exception as exc:  # noqa: BLE001 - notifications must not break collection
        logging.error("Notification step failed for %s: %s", alert["dedup_key"], exc)
        summary = {
            "mode": None,
            "downgraded_from": None,
            "counts": {"error": 1},
            "outcomes": [],
            "error": str(exc)[:300],
        }
    if report_meta and isinstance(summary, dict) and not summary.get("report_id"):
        summary["report_id"] = report_meta.get("report_id")
    append_audit_record(audit_path, build_notification_summary_record(alert, summary, pipeline))

    # --- durable lifecycle states -----------------------------------------
    alert_id = str(alert.get("alert_id") or "")
    report_id = ""
    if isinstance(report_meta, dict):
        report_id = str(report_meta.get("report_id") or "")
    if reports_dir is not None:
        if report_id:
            record_pipeline_state(
                audit_path,
                alert_id,
                "REPORTS_READY",
                detail="incident report generated",
                report_id=report_id,
            )
            if isinstance(report_meta, dict) and report_meta.get("kb_persisted"):
                record_pipeline_state(
                    audit_path,
                    alert_id,
                    "KNOWLEDGE_BASE_SAVED",
                    detail="investigation persisted to the knowledge base",
                    report_id=report_id,
                )
        else:
            record_pipeline_state(
                audit_path,
                alert_id,
                "REPORT_GENERATION_FAILED",
                detail="report generation did not produce a report id",
                error=str(summary.get("error") or "")[:400] if isinstance(summary, dict) else "",
            )
    _record_delivery_states(audit_path, alert_id, summary, report_id)


AI_RETRY_ERROR_MARKERS = ("ai triage disabled", "connection failed", "connection error", "connection refused", "actively refused", "timed out")
AI_RETRY_MAX_ATTEMPTS = 3

# ---------------------------------------------------------------------------
# On-demand AI queue: durable retry state for alerts whose AI investigation
# could not complete (Ollama down, model unavailable, investigation failure).
# The queue lives in the EXISTING state store (audit.state.json["ai_queue"]) so
# it survives poller restarts; no competing state store is created.
# States: retry_wait -> (investigating) -> recovered+delivered
#         retry_wait -> needs_analyst_review (attempt budget exhausted)
# ---------------------------------------------------------------------------
AI_QUEUE_MAX_ATTEMPTS = int(os.environ.get("SIEM_AI_QUEUE_MAX_ATTEMPTS", "6"))
AI_RETRY_DELAYS_S = [30, 60, 120, 300, 600, 900]
_AI_RUNTIME: Dict[str, Any] = {"owned": None, "client": None}  # process-scoped ownership


def _ai_retry_next_iso(attempts: int) -> str:
    """Bounded backoff (existing schedule) with small jitter — never tighter than the base delay."""
    base = AI_RETRY_DELAYS_S[min(max(attempts, 0), len(AI_RETRY_DELAYS_S) - 1)]
    jitter = random.randint(0, max(0, base // 10))
    return (datetime.now(timezone.utc) + timedelta(seconds=base + jitter)).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _enqueue_ai_pending(state: Dict[str, Any], alert: Dict[str, Any], triage: Dict[str, Any]) -> None:
    """Durably queue one alert for AI investigation (idempotent per alert)."""
    queue = state.setdefault("ai_queue", {})
    alert_id = str(alert.get("alert_id") or "")
    if not alert_id:
        return
    entry = queue.get(alert_id) or {
        "alert_id": alert_id,
        "first_queued_utc": utc_now(),
        "attempts": 0,
        "status": "retry_wait",
    }
    entry["dedup_key"] = str(alert.get("dedup_key") or "")
    entry["last_error"] = str(triage.get("error") or "")[:200]
    entry["last_error_kind"] = str(triage.get("error_kind") or "")
    if not entry.get("next_attempt_utc"):
        entry["next_attempt_utc"] = _ai_retry_next_iso(int(entry.get("attempts") or 0))
    entry["status"] = "retry_wait" if entry.get("status") != "needs_analyst_review" else entry["status"]
    queue[alert_id] = entry
    state["ai_queue"] = queue


def _record_ai_review_required(audit_path: Path, alert_id: str, entry: Dict[str, Any]) -> None:
    """Append the durable analyst-review record for an exhausted alert."""
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "siem_alert_ai_review_required",
        "collected_at": utc_now(),
        "source": "siem-alert-audit",
        "alert_id": alert_id,
        "dedup_key": entry.get("dedup_key"),
        "attempts": entry.get("attempts"),
        "last_error": entry.get("last_error"),
        "action_required": (
            "AI investigation could not complete within the retry budget; the alert "
            "and its evidence are preserved. Repair Ollama/model availability, then "
            "re-run the documented SOC report flow for this alert."
        ),
    }
    append_audit_record(audit_path, record)


def _fetch_alert_source_by_uuid(kibana: KibanaClient, alert_id: str) -> Optional[Dict[str, Any]]:
    """Fetch the current alert document by UUID (restart-safe recovery source)."""
    try:
        payload = {"size": 1, "query": {"term": {"kibana.alert.uuid": alert_id}}}
        status, parsed = http_request(
            "POST",
            kibana._api_url("detection_engine/signals/search"),
            headers=kibana._headers(),
            data=json.dumps(payload).encode("utf-8"),
            timeout=kibana.timeout,
            ssl_context=kibana.ssl_context,
        )
    except Exception:  # noqa: BLE001 - recovery must never raise
        return None
    if status != 200 or not isinstance(parsed, dict):
        return None
    hits = (parsed.get("hits") or {}).get("hits") or []
    if not hits:
        return None
    source = hits[0].get("_source")
    return source if isinstance(source, dict) else None


def _drain_ai_queue(
    *,
    kibana: KibanaClient,
    state: Dict[str, Any],
    state_path: Path,
    processed: set,
    stats: Dict[str, int],
    cycle: Dict[str, int],
    audit_path: Path,
    notifier: Optional[Any],
    reports_dir: Optional[Path],
    ai_ensure: Optional[Any],
    ollama: Optional[OllamaClient],
) -> Dict[str, int]:
    """Investigate queued alerts when Ollama is (or becomes) available.

    Bounded backoff per entry; exhausted alerts become durable
    ``siem_alert_ai_review_required`` records (never silently dropped).
    Recovered alerts get a fresh completed triage record (``#ai-recovered``)
    and then the normal report -> gate -> notification chain (journal
    idempotency prevents duplicate Telegram sends).
    """
    queue = state.setdefault("ai_queue", {})
    result = {"recovered": 0, "backoff": 0, "review": 0, "remaining": 0}
    now = datetime.now(timezone.utc)
    for alert_id, entry in sorted(list(queue.items())):
        if entry.get("status") == "needs_analyst_review":
            continue
        attempts = int(entry.get("attempts") or 0)
        if attempts >= AI_QUEUE_MAX_ATTEMPTS:
            _record_ai_review_required(audit_path, alert_id, entry)
            entry["status"] = "needs_analyst_review"
            queue[alert_id] = entry
            stats["ai_review_required"] = stats.get("ai_review_required", 0) + 1
            result["review"] += 1
            save_state(state_path, state)
            logging.warning("AI queue: alert %s moved to analyst review after %d attempts", alert_id, attempts)
            continue
        next_at = _parse_utc_iso(entry.get("next_attempt_utc"))
        if next_at is not None and next_at > now:
            continue

        client = ollama
        diagnostic = ""
        if client is None and ai_ensure is not None:
            client, _owned_now, diagnostic = ai_ensure()
        if client is None:
            entry["attempts"] = attempts + 1
            entry["last_error"] = (diagnostic or "Ollama unavailable")[:200]
            if entry["attempts"] >= AI_QUEUE_MAX_ATTEMPTS:
                _record_ai_review_required(audit_path, alert_id, entry)
                entry["status"] = "needs_analyst_review"
                stats["ai_review_required"] = stats.get("ai_review_required", 0) + 1
                result["review"] += 1
            else:
                entry["next_attempt_utc"] = _ai_retry_next_iso(entry["attempts"])
                entry["status"] = "retry_wait"
                result["backoff"] += 1
            save_state(state_path, state)
            logging.warning(
                "AI queue: Ollama unavailable for %s (attempt %d/%d, kind=%s): %s",
                alert_id, entry["attempts"], AI_QUEUE_MAX_ATTEMPTS,
                entry.get("last_error_kind") or "unknown", entry["last_error"],
            )
            continue

        source = _fetch_alert_source_by_uuid(kibana, alert_id)
        if source is None:
            entry["attempts"] = attempts + 1
            entry["last_error"] = "alert document not found during AI recovery"
            entry["last_error_kind"] = "recovery_fetch_failed"
            if entry["attempts"] >= AI_QUEUE_MAX_ATTEMPTS:
                _record_ai_review_required(audit_path, alert_id, entry)
                entry["status"] = "needs_analyst_review"
                stats["ai_review_required"] = stats.get("ai_review_required", 0) + 1
                result["review"] += 1
            else:
                entry["next_attempt_utc"] = _ai_retry_next_iso(entry["attempts"])
                entry["status"] = "retry_wait"
                result["backoff"] += 1
            save_state(state_path, state)
            continue

        alert = normalize_alert({"_id": alert_id, "_source": source, "sort": None}, kibana.space)
        evidence = collect_alert_evidence(alert)
        triage = analyze_alert(alert, client, evidence=evidence)
        if triage.get("status") == "completed":
            recovered_alert = dict(alert)
            recovered_alert["dedup_key"] = f"{alert['dedup_key']}#ai-recovered"
            record = build_audit_record(recovered_alert, triage)
            record["ai_recovered"] = True
            append_audit_record(audit_path, record)
            _append_event_raw_record(audit_path, recovered_alert, evidence)
            processed.add(str(recovered_alert["dedup_key"]))
            state["processed_alert_ids"] = sorted(processed)
            queue.pop(alert_id, None)
            stats["ai_recovered"] = stats.get("ai_recovered", 0) + 1
            cycle["ai_recovered"] = cycle.get("ai_recovered", 0) + 1
            result["recovered"] += 1
            logging.info("AI queue: alert %s investigated after recovery; proceeding to report/notification", alert_id)
            if notifier is not None:
                run_notifications(
                    notifier,
                    record,
                    recovered_alert,
                    audit_path,
                    reports_dir=reports_dir,
                )
            save_state(state_path, state)
        else:
            cycle["ai_failure"] = cycle.get("ai_failure", 0) + 1
            stats["ai_failure"] = stats.get("ai_failure", 0) + 1
            entry["attempts"] = attempts + 1
            entry["last_error"] = str(triage.get("error") or "investigation failed")[:200]
            entry["last_error_kind"] = str(triage.get("error_kind") or "unknown")
            if entry["attempts"] >= AI_QUEUE_MAX_ATTEMPTS:
                _record_ai_review_required(audit_path, alert_id, entry)
                entry["status"] = "needs_analyst_review"
                stats["ai_review_required"] = stats.get("ai_review_required", 0) + 1
                result["review"] += 1
            else:
                entry["next_attempt_utc"] = _ai_retry_next_iso(entry["attempts"])
                entry["status"] = "retry_wait"
                result["backoff"] += 1
            save_state(state_path, state)
    result["remaining"] = sum(1 for e in queue.values() if e.get("status") == "retry_wait")
    cycle["ai_queue_remaining"] = result["remaining"]
    return result


def _record_delivery_states(
    audit_path: Path,
    alert_id: str,
    summary: Any,
    report_id: str = "",
) -> None:
    """Translate a notification summary into durable delivery lifecycle states.

    The states are derived from the *actual* delivery outcomes written by
    ``siem_notify`` — a message is only reported as sent when the provider
    returned a real message id.
    """
    if not alert_id or not isinstance(summary, dict):
        return
    outcomes = summary.get("outcomes") or []
    counts = summary.get("counts") or {}
    if not outcomes and not counts:
        record_pipeline_state(
            audit_path,
            alert_id,
            "DELIVERY_PENDING",
            detail="no delivery outcome was recorded",
            report_id=report_id,
        )
        return
    sent = int(counts.get("sent") or 0) + int(counts.get("test_captured") or 0)
    review = int(counts.get("needs_analyst_review") or 0)
    retrying = int(counts.get("failed_retryable") or 0)
    failed = int(counts.get("failed_permanent") or 0)
    blocked = int(counts.get("skipped_below_threshold") or 0) + int(
        counts.get("skipped_channel_disabled") or 0
    ) + int(counts.get("skipped_recipient_disabled") or 0) + int(
        counts.get("skipped_test_target") or 0
    )

    message_ids = []
    for outcome in outcomes:
        if isinstance(outcome, dict) and outcome.get("message_id") is not None:
            message_ids.append(outcome.get("message_id"))
    if sent:
        record_pipeline_state(
            audit_path,
            alert_id,
            "TELEGRAM_SENT",
            detail=f"{sent} message(s) confirmed by the provider",
            report_id=report_id,
            message_id=message_ids[0] if message_ids else None,
            extra={"delivered_count": sent},
        )
    if review:
        record_pipeline_state(
            audit_path,
            alert_id,
            "DELIVERY_BLOCKED_REVIEW",
            detail=f"{review} recipient(s) held for analyst review",
            report_id=report_id,
        )
    if retrying:
        module = _pipeline_module()
        next_attempt = ""
        if module is not None:
            next_attempt = module.next_attempt_utc(1)
        record_pipeline_state(
            audit_path,
            alert_id,
            "DELIVERY_RETRYING",
            detail=f"{retrying} transient delivery failure(s)",
            report_id=report_id,
            next_attempt=next_attempt,
        )
    if failed:
        record_pipeline_state(
            audit_path,
            alert_id,
            "DELIVERY_FAILED",
            detail=f"{failed} permanent delivery failure(s)",
            report_id=report_id,
        )
    if not (sent or review or retrying or failed) and blocked:
        record_pipeline_state(
            audit_path,
            alert_id,
            "DELIVERY_BLOCKED_REVIEW",
            detail=f"{blocked} recipient(s) not eligible for delivery",
            report_id=report_id,
        )


def _load_triage_records(audit_path: Path) -> Dict[str, Dict[str, Any]]:
    """Latest triage record per alert id, read from the audit journal."""
    latest: Dict[str, Dict[str, Any]] = {}
    try:
        if not audit_path.is_file():
            return latest
        with audit_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(record, dict):
                    continue
                if record.get("record_type") != "siem_alert_triage":
                    continue
                alert_id = str(record.get("alert_id") or "")
                if alert_id:
                    latest[alert_id] = record
    except OSError:
        return latest
    return latest


def _resume_unfinished_pipeline(
    *,
    kibana: KibanaClient,
    ollama: Optional[OllamaClient],
    audit_path: Path,
    state_path: Path,
    state: Dict[str, Any],
    processed: set,
    stats: Dict[str, int],
    cycle: Dict[str, int],
    notifier: Optional[Any],
    reports_dir: Optional[Path],
    report_generator: Optional[Any],
    ai_enabled: bool,
    ai_ensure: Optional[Any],
    max_resume: int = 25,
    exclude_alert_ids: Optional[set] = None,
    max_attempts: int = 5,
) -> Dict[str, int]:
    """Re-drive alerts that were captured but never finished.

    An alert is resumable when its last durable lifecycle state says the work
    was still owed.  The resume path is idempotent:

    * the investigation is re-run only when the triage never completed,
    * the report id is deterministic per alert, so re-generating it does not
      duplicate the report index row,
    * the delivery journal's idempotency key prevents a duplicate message.
    """
    module = _pipeline_module()
    result = {"resumed": 0, "skipped": 0, "failed": 0}
    if module is None:
        return result
    if notifier is None:
        return result

    latest_states = module.PipelineLedger(audit_path).latest_states(audit_path)
    if not latest_states:
        return result
    triage_records = _load_triage_records(audit_path)
    if not triage_records:
        return result

    delivered = set()
    journal_path = getattr(notifier, "journal_path", None)
    if journal_path is not None:
        try:
            for entry in module.read_journal_records(Path(journal_path)):
                if str(entry.get("status") or "") in module.DELIVERED_DELIVERY_STATUSES:
                    delivered.add(str(entry.get("alert_id") or ""))
        except Exception as exc:  # noqa: BLE001
            logging.warning("Could not read the delivery journal for resume: %s", exc)

    excluded = set(exclude_alert_ids or set())
    candidates = []
    for alert_id, state_record in latest_states.items():
        state_name = str(state_record.get("state") or "")
        if state_name not in module.RESUMABLE_STATES:
            continue
        if alert_id in delivered:
            continue
        if alert_id in excluded:
            # Captured during this very cycle: it gets the normal treatment
            # first and is only resumed in a later cycle if it is still owed.
            continue
        candidates.append(alert_id)
    candidates.sort()
    if not candidates:
        return result

    # How many times was each alert already resumed?  The bound keeps a
    # permanently failing dependency from causing an endless retry loop; the
    # alert is then handed to the analyst instead of being forgotten.
    resume_counts: Dict[str, int] = {}
    for record in module.read_audit_records(audit_path):
        if record.get("record_type") != module.RECORD_TYPE:
            continue
        if str(record.get("state") or "") != "INVESTIGATION_RUNNING":
            continue
        key = str(record.get("alert_id") or "")
        if key:
            resume_counts[key] = resume_counts.get(key, 0) + 1

    for alert_id in candidates[:max_resume]:
        record = triage_records.get(alert_id)
        if record is None:
            result["skipped"] += 1
            continue
        if resume_counts.get(alert_id, 0) >= max_attempts:
            record_pipeline_state(
                audit_path,
                alert_id,
                "DELIVERY_BLOCKED_REVIEW",
                detail=(
                    f"the alert could not be completed after {max_attempts} resume "
                    "attempts; analyst action is required"
                ),
            )
            result["skipped"] += 1
            continue
        triage = record.get("triage") if isinstance(record.get("triage"), dict) else {}
        triage_status = str(triage.get("status") or "")
        alert = {
            "space": record.get("space") or "default",
            "dedup_key": record.get("dedup_key") or alert_id,
            "alert_id": alert_id,
            "alert_uuid": record.get("alert_uuid") or "",
            "alert_timestamp": record.get("alert_timestamp") or "",
        }
        try:
            if triage_status == "queued_for_ai":
                recovered = _resume_ai_investigation(
                    kibana=kibana,
                    ollama=ollama,
                    ai_enabled=ai_enabled,
                    ai_ensure=ai_ensure,
                    audit_path=audit_path,
                    state=state,
                    state_path=state_path,
                    alert_id=alert_id,
                )
                if recovered is None:
                    result["skipped"] += 1
                    continue
                record = recovered
                alert = {
                    "space": record.get("space") or "default",
                    "dedup_key": record.get("dedup_key") or alert_id,
                    "alert_id": alert_id,
                    "alert_uuid": record.get("alert_uuid") or "",
                    "alert_timestamp": record.get("alert_timestamp") or "",
                }
            record_pipeline_state(
                audit_path,
                alert_id,
                "INVESTIGATION_RUNNING",
                detail="resuming an unfinished alert",
                attempt=int(resume_counts.get(alert_id, 0)) + 1,
            )
            run_notifications(
                notifier,
                record,
                alert,
                audit_path,
                reports_dir=reports_dir,
                report_generator=report_generator,
            )
            result["resumed"] += 1
            stats["pipeline_resumed"] = stats.get("pipeline_resumed", 0) + 1
            cycle["pipeline_resumed"] = cycle.get("pipeline_resumed", 0) + 1
            logging.info("Pipeline resume: re-drove unfinished alert %s", alert_id)
        except Exception as exc:  # noqa: BLE001 - one bad alert must not stop the rest
            result["failed"] += 1
            logging.error("Pipeline resume failed for %s: %s", alert_id, exc)
            record_pipeline_state(
                audit_path,
                alert_id,
                "DELIVERY_RETRYING",
                detail="pipeline resume attempt failed",
                error=str(exc)[:400],
            )
    return result


def _resume_ai_investigation(
    *,
    kibana: KibanaClient,
    ollama: Optional[OllamaClient],
    ai_enabled: bool,
    ai_ensure: Optional[Any],
    audit_path: Path,
    state: Dict[str, Any],
    state_path: Path,
    alert_id: str,
) -> Optional[Dict[str, Any]]:
    """Re-run the AI investigation for an alert that never completed it."""
    client = ollama
    if client is None and ai_ensure is not None:
        client, _owned, _diag = ai_ensure()
    if client is None or not ai_enabled:
        return None
    source = _fetch_alert_source_by_uuid(kibana, alert_id)
    if source is None:
        return None
    alert = normalize_alert({"_id": alert_id, "_source": source, "sort": None}, kibana.space)
    evidence = collect_alert_evidence(alert)
    triage = analyze_alert(alert, client, evidence=evidence)
    if triage.get("status") != "completed":
        return None
    recovered = dict(alert)
    recovered["dedup_key"] = f"{alert['dedup_key']}#ai-recovered"
    record = build_audit_record(recovered, triage)
    record["ai_recovered"] = True
    append_audit_record(audit_path, record)
    _append_event_raw_record(audit_path, recovered, evidence)
    queue = state.setdefault("ai_queue", {})
    queue.pop(alert_id, None)
    save_state(state_path, state)
    return record


def _drain_delivery_retries(
    *,
    notifier: Optional[Any],
    audit_path: Path,
    stats: Dict[str, int],
    cycle: Dict[str, int],
) -> Dict[str, int]:
    """Re-attempt due transient delivery failures and missing attachments.

    The retry schedule lives in the durable delivery journal
    (``next_attempt_utc``), so the backoff survives a restart of the poller,
    the bot or the whole machine.
    """
    result = {"messages": 0, "attachments": 0, "failed": 0}
    if notifier is None:
        return result
    module = _pipeline_module()
    if module is None:
        return result
    records_by_id = _load_triage_records(audit_path)
    message_retry = getattr(notifier, "retry_failed", None)
    attachment_retry = getattr(notifier, "retry_failed_attachments", None)
    if message_retry is None and attachment_retry is None:
        return result
    try:
        # The automatic background retry honours the durable bounded-backoff
        # schedule stored in the delivery journal.
        message_results = (
            message_retry(records_by_id=records_by_id, respect_schedule=True)
            if message_retry else []
        )
    except Exception as exc:  # noqa: BLE001 - retries must never break the cycle
        logging.error("Delivery retry drain failed: %s", exc)
        message_results = []
    for entry in message_results or []:
        if isinstance(entry, dict) and entry.get("status") in ("sent", "test_captured"):
            result["messages"] += 1
    try:
        attachment_results = (
            attachment_retry(records_by_id=records_by_id, respect_schedule=True)
            if attachment_retry else []
        )
    except Exception as exc:  # noqa: BLE001
        logging.error("Attachment retry drain failed: %s", exc)
        attachment_results = []
    for entry in attachment_results or []:
        if isinstance(entry, dict) and entry.get("status") in ("sent", "test_captured"):
            result["attachments"] += 1
    if message_results or attachment_results:
        stats["delivery_retries"] = stats.get("delivery_retries", 0) + len(message_results or [])
        cycle["delivery_retries"] = cycle.get("delivery_retries", 0) + len(message_results or [])
        logging.info(
            "Delivery retries: %d message(s), %d attachment(s) recovered",
            result["messages"], result["attachments"],
        )
    return result


def _make_ai_ensure(args: Any) -> Any:
    """Build the on-demand Ollama ensure callback for one worker process."""
    base_url = args.ollama_url
    model = args.model or os.environ.get("OLLAMA_MODEL") or "qwen2.5:3b"
    verify_tls = os.environ.get("OLLAMA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"}

    def factory(url: str) -> OllamaClient:
        return OllamaClient(
            base_url=url,
            model=model,
            timeout=DEFAULT_OLLAMA_TIMEOUT,
            verify=verify_tls,
            health_timeout=3,
        )

    def ensure() -> Tuple[Optional[OllamaClient], bool, str]:
        import siem_ai_runtime as runtime

        owned = _AI_RUNTIME["owned"]
        if _AI_RUNTIME["client"] is not None:
            healthy, _models = runtime.probe_ollama(base_url)
            if healthy:
                return _AI_RUNTIME["client"], False, "reused session client"
            # The owned server no longer answers (hung/dead). Recovery rule:
            # NEVER spawn a replacement while an owned instance is still
            # alive — stop it first (tree-contained, idempotent), and refuse
            # to continue when cleanup fails.
            _AI_RUNTIME["client"] = None
            if owned is not None:
                if owned.is_alive():
                    if not owned.stop(wait_s=5.0) or owned.containment_warning:
                        logging.error(
                            "AI runtime recovery: owned Ollama cleanup problem (ok=%s; %s; warning=%s)",
                            owned.stopped, owned.stop_note, owned.containment_warning or "none",
                        )
                        if not owned.stopped:
                            return None, False, "owned Ollama cleanup failed; replacement runtime not started (fail-closed)"
                _AI_RUNTIME["owned"] = None
        elif owned is not None:
            # Owned handle cached without a client (safe across restarts).
            _AI_RUNTIME["owned"] = None
            if owned.is_alive():
                if not owned.stop(wait_s=5.0) or owned.containment_warning:
                    logging.error(
                        "AI runtime recovery: owned Ollama cleanup problem (ok=%s; %s; warning=%s)",
                        owned.stopped, owned.stop_note, owned.containment_warning or "none",
                    )
                    if not owned.stopped:
                        return None, False, "owned Ollama cleanup failed; replacement runtime not started (fail-closed)"
        result = runtime.ensure_ollama(
            base_url=base_url,
            model=model,
            client_factory=factory,
            startup_deadline_s=float(os.environ.get("OLLAMA_STARTUP_TIMEOUT_S", "90")),
            warmup_timeout_s=int(os.environ.get("OLLAMA_WARMUP_TIMEOUT_S", "120")),
            logger=lambda message: logging.info("%s", message),
        )
        if result.client is not None:
            _AI_RUNTIME["client"] = result.client
            if result.owned and result.handle is not None:
                _AI_RUNTIME["owned"] = result.handle
        return result.client, result.owned, result.diagnostic

    return ensure


def _shutdown_owned_ai_runtime(reason: str) -> None:
    """Stop ONLY the Ollama runtime this process owns.

    Idempotent and safe to call on any exit path. Externally owned (user)
    Ollama instances are never referenced, never probed for killing, and
    never terminated. A cleanup that could not be verified is raised as an
    explicit operational ERROR instead of being silently ignored.
    """
    owned_handle = _AI_RUNTIME["owned"]
    _AI_RUNTIME["owned"] = None
    _AI_RUNTIME["client"] = None
    if owned_handle is None:
        return
    stop_ok = owned_handle.stop()
    detail = f"ok={stop_ok}; {owned_handle.stop_note}"
    if owned_handle.containment_warning:
        detail += f"; warning={owned_handle.containment_warning}"
    if not stop_ok or owned_handle.containment_warning:
        logging.error("OWNED AI RUNTIME CLEANUP PROBLEM after %s (%s)", reason, detail)
        return
    logging.info("Owned Ollama runtime stopped after %s (%s)", reason, detail)


class _StopFlag:
    """Mutable holder for the poller's shutdown request (signal-safe)."""

    requested: bool = False


# Safety net: if the process exits without reaching _run_poll_loop's graceful
# shutdown (unhandled exception, abrupt SystemExit in some CLI mode), the
# owned runtime is still cleaned up. On Windows the Job Object additionally
# self-terminates the owned tree when the dying process releases its handle
# table (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
atexit.register(_shutdown_owned_ai_runtime, "interpreter exit")


def _is_ai_unavailable_error(error: Any) -> bool:
    """True when a triage result failed because Ollama itself was unavailable.

    Real model-quality failures (invalid schema, refused analysis, etc.) are
    never retried; this only covers AI was-down / could-not-connect cases.
    """
    if not isinstance(error, str):
        return False
    lowered = error.lower()
    return any(marker in lowered for marker in AI_RETRY_ERROR_MARKERS)


def lookback_boundary(cursor: Any, lookback_hours: int) -> Optional[str]:
    if not isinstance(cursor, list) or not cursor:
        return None
    value = cursor[0]
    cursor_time: Optional[datetime] = None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        timestamp = float(value)
        if timestamp > 1_000_000_000_000:
            timestamp /= 1000.0
        cursor_time = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    elif isinstance(value, str):
        try:
            cursor_time = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if cursor_time is None:
        return None
    if cursor_time.tzinfo is None:
        cursor_time = cursor_time.replace(tzinfo=timezone.utc)
    boundary = cursor_time - timedelta(hours=lookback_hours)
    return boundary.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_backoff_seconds(attempt: int, base: float, factor: float, cap: float) -> float:
    """Bounded exponential backoff: base * factor**(attempt-1), capped."""
    if attempt <= 1:
        return max(0.0, min(float(base), float(cap)))
    return max(0.0, min(float(base) * (float(factor) ** (attempt - 1)), float(cap)))


def _sleep_interruptibly(seconds: float, stop_check: Callable[[], bool], stop_file: Path) -> bool:
    """Sleep in small slices so a stop request / stop file is honoured promptly.

    ``stop_check`` is called on every ~1 s slice, so a signal delivered after
    the sleep began is observed (the previous parameter was an outdated bool
    snapshot, which silently let the poller sleep through SIGTERM requests).
    """
    remaining = max(0.0, float(seconds))
    while remaining > 0 and not stop_check() and not stop_file.exists():
        step = min(1.0, remaining)
        time.sleep(step)
        remaining -= step
    return bool(stop_check() or stop_file.exists())


def _process_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        process_query_limited_information = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(
            process_query_limited_information, False, pid
        )
        if not handle:
            return False
        ctypes.windll.kernel32.CloseHandle(handle)
        return True
    except Exception:  # noqa: BLE001 - non-Windows fallback (mirrors the bot's _pid_alive)
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


def acquire_instance_lock(lock_path: Path) -> Path:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    unlink_attempts = 0
    while True:
        try:
            descriptor = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                pid = int(lock_path.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                pid = None
            if pid is not None and _process_is_alive(pid):
                raise RuntimeError(f"another poller instance is running (pid {pid})")
            try:
                lock_path.unlink()
                unlink_attempts = 0
            except OSError:
                unlink_attempts += 1
                if unlink_attempts >= 10:
                    raise RuntimeError("could not clear stale lock file after 10 attempts")
                time.sleep(0.1)
                continue
            continue
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(str(os.getpid()))
            handle.flush()
            os.fsync(handle.fileno())
        return lock_path


def release_instance_lock(lock_path: Optional[Path]) -> None:
    if lock_path is None:
        return
    try:
        lock_path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        logging.warning("Could not remove lock file: %s", lock_path)


def _process_alert_hit(
    alert: Dict[str, Any],
    *,
    state_cursor: Optional[List[Any]],
    state: Dict[str, Any],
    state_path: Path,
    processed: set,
    stats: Dict[str, int],
    cycle: Dict[str, int],
    audit_path: Path,
    ollama: Optional[OllamaClient],
    ai_enabled: bool,
    advance_cursor: bool,
    count_duplicates: bool = True,
    notifier: Optional[Any] = None,
    reports_dir: Optional[Path] = None,
    report_generator: Optional[Any] = None,
    ai_ensure: Optional[Any] = None,
) -> bool:
    """Audit one alert hit, persisting state after each change.

    Returns True when this call newly captured the alert (a durable triage
    record was written).  The poll cycle uses that signal so an alert that
    was just captured is not re-driven by the resume pass in the same cycle.

    With advance_cursor=False (reconciliation pass) the checkpoint cursor is
    never moved; only processed IDs and stats are persisted.

    AI-unavailable alerts are NEVER turned into degraded reports: the alert is
    durably recorded (``queued_for_ai`` triage status) and queued in
    ``state["ai_queue"]`` for bounded retries; report/notification generation
    happens only after a completed investigation (recovered or immediate).
    """
    if advance_cursor:
        state["cursor"] = state_cursor

    # Owner-approved targeted suppression (Sigma rule output, not the rule):
    # SIGMA - Scheduled Task Creation. Recorded as a suppressed audit entry;
    # never triaged/investigated/reported/notified.
    try:
        from siem_suppression import suppressed_rule_reason
        suppressed_reason = suppressed_rule_reason(alert) \
            if isinstance(alert, dict) else None
    except Exception:  # noqa: BLE001 - suppression must never crash processing
        suppressed_reason = None
    if suppressed_reason:
        append_audit_record(audit_path, {
            "schema_version": "1.0",
            "record_type": "siem_alert_suppressed",
            "collected_at": utc_now(),
            "alert_id": str(alert.get("alert_id") or ""),
            "alert_uuid": alert.get("alert_uuid"),
            "dedup_key": alert.get("dedup_key"),
            "rule_id": str((alert.get("rule") or {}).get("rule_id") or ""),
            "rule_name": str((alert.get("rule") or {}).get("name") or ""),
            "reason": suppressed_reason,
            "action": "suppressed_before_investigation",
        })
        processed.add(alert["dedup_key"])
        stats["suppressed"] = int(stats.get("suppressed", 0)) + 1
        cycle["suppressed"] = int(cycle.get("suppressed", 0)) + 1
        if advance_cursor:
            state["processed_alert_ids"] = sorted(processed)
            state["stats"] = stats
            save_state(state_path, state)
        return False

    if alert["dedup_key"] in processed:
        if count_duplicates:
            cycle["duplicates_skipped"] += 1
            stats["duplicates_skipped"] += 1
        if advance_cursor:
            state["processed_alert_ids"] = sorted(processed)
            state["stats"] = stats
            save_state(state_path, state)
        return False

    # On-demand runtime: an eligible alert that needs AI may start Ollama.
    if ai_enabled and ollama is None and ai_ensure is not None:
        ollama, _owned_now, _diag = ai_ensure()

    evidence = None
    if ai_enabled and ollama is not None:
        # PR1/PR2: collect bounded raw ES evidence BEFORE the Ollama request.
        evidence = collect_alert_evidence(alert)
        triage = analyze_alert(alert, ollama, evidence=evidence)
    elif ai_enabled:
        triage = {
            "status": "queued_for_ai",
            "model": None,
            "analysis": None,
            "error": "Ollama unavailable; alert durably queued for AI investigation retry",
            "label": "unverified AI recommendation",
        }
    else:
        triage = {
            "status": "skipped",
            "model": None,
            "analysis": None,
            "error": "AI triage disabled",
            "label": "unverified AI recommendation",
        }

    if triage["status"] == "completed":
        cycle["ai_success"] += 1
        stats["ai_success"] += 1
    elif triage["status"] == "failed":
        cycle["ai_failure"] += 1
        stats["ai_failure"] += 1

    record = build_audit_record(alert, triage)
    # Degraded-report prevention: an alert whose AI investigation did not
    # complete is queued (durable, bounded retries) instead of producing an
    # ``ai_unavailable`` report. The existing gate remains the last line of
    # defense for anything that still reaches it.
    ai_needs_queue = ai_enabled and triage["status"] in ("failed", "skipped", "queued_for_ai")
    if ai_needs_queue:
        # Durable state reflects the queue (mission state machine); the
        # original failure reason stays in triage.error.
        record["triage"]["status"] = "queued_for_ai"
    append_audit_record(audit_path, record)
    # PR2: persist the bounded raw-evidence record (separate line, v1-safe).
    _append_event_raw_record(audit_path, alert, evidence)

    alert_id = str(alert.get("alert_id") or "")
    record_pipeline_state(
        audit_path,
        alert_id,
        "CAPTURED",
        detail="triage record written",
        report_id=None,
    )

    if ai_needs_queue:
        record_pipeline_state(
            audit_path,
            alert_id,
            "QUEUED",
            detail="AI investigation pending",
            error=str(triage.get("error") or "")[:400],
        )
        _enqueue_ai_pending(state, alert, triage)
        logging.warning(
            "Alert %s queued for AI investigation (status=%s); no report/notification until AI completes",
            alert.get("alert_id"), triage["status"],
        )
        if advance_cursor:
            state["processed_alert_ids"] = sorted(processed)
            state["stats"] = stats
            save_state(state_path, state)

    if notifier is not None and not ai_needs_queue:
        run_notifications(
            notifier,
            record,
            alert,
            audit_path,
            reports_dir=reports_dir,
            report_generator=report_generator,
        )

    processed.add(alert["dedup_key"])
    state["processed_alert_ids"] = sorted(processed)
    cycle["collected"] += 1
    stats["collected"] += 1
    state["stats"] = stats
    save_state(state_path, state)
    return True


def _reconcile_pass(
    kibana: KibanaClient,
    ollama: Optional[OllamaClient],
    audit_path: Path,
    state_path: Path,
    state: Dict[str, Any],
    processed: set,
    stats: Dict[str, int],
    cycle: Dict[str, int],
    page_size: int,
    max_pages: int,
    window_start: str,
    ai_enabled: bool,
    notifier: Optional[Any] = None,
    reports_dir: Optional[Path] = None,
    report_generator: Optional[Any] = None,
    ai_ensure: Optional[Any] = None,
) -> None:
    """Bounded overlap scan of [cursor - window, now] with UUID deduplication.

    Catches alerts that were indexed late: their sort key lies before the
    persisted cursor, so the incremental search_after pass skips them, even
    when they fall inside the lookback window.  The scan is bounded by the
    configured window and max_pages; documents already audited are skipped via
    the processed-ID set, so no duplicate records are produced and the
    checkpoint cursor is never moved backwards or forwards by this pass.
    """
    rec_cursor: Optional[List[Any]] = None
    pages = 0
    while pages < max_pages:
        pages += 1
        hits, next_cursor = kibana.search_alerts(page_size, rec_cursor, window_start)
        if not hits:
            break
        for hit in hits:
            alert = normalize_alert(hit, kibana.space)
            cycle["reconciliation_scanned"] += 1
            stats["reconciliation_scanned"] += 1
            collected_before = cycle["collected"]
            _process_alert_hit(
                alert,
                state_cursor=None,
                state=state,
                state_path=state_path,
                processed=processed,
                stats=stats,
                cycle=cycle,
                audit_path=audit_path,
                ollama=ollama,
                ai_enabled=ai_enabled,
                advance_cursor=False,
                count_duplicates=False,
                notifier=notifier,
                reports_dir=reports_dir,
                report_generator=report_generator,
                ai_ensure=ai_ensure,
            )
            if cycle["collected"] > collected_before:
                cycle["reconciliation_collected"] += 1
                stats["reconciliation_collected"] += 1
        if len(hits) < page_size:
            break
        rec_cursor = next_cursor


def _collect_ai_retry_targets(audit_path: Path, since_iso: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """Map alert_id -> minimal info for the most recent AI-unavailable triage.

    A later ``completed`` triage record for the same alert clears the target;
    the latest record always wins, so retried (failed-again) alerts stay
    eligible until the retry attempt budget is exhausted.
    """
    targets: Dict[str, Dict[str, Any]] = {}
    if not audit_path.exists():
        return targets
    with audit_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict) or record.get("record_type") != "siem_alert_triage":
                continue
            alert_id = str(record.get("alert_id") or "")
            if not alert_id:
                continue
            ts = str(record.get("collected_at") or record.get("ts") or "")
            if since_iso and ts and ts < since_iso:
                continue
            if "#ai-retry" in str(record.get("dedup_key") or ""):
                # retry records are trial outcomes of the same alert; a
                # completed retry clears the target, a failed one does not.
                if ((record.get("triage") or {}).get("status")) == "completed":
                    targets.pop(alert_id, None)
                continue
            triage = record.get("triage") or {}
            status = triage.get("status")
            if status == "skipped" and _is_ai_unavailable_error(triage.get("error")):
                targets[alert_id] = {"dedup_key": str(record.get("dedup_key") or alert_id), "ts": ts}
            elif status == "failed" and _is_ai_unavailable_error(triage.get("error")):
                targets[alert_id] = {"dedup_key": str(record.get("dedup_key") or alert_id), "ts": ts}
            elif status == "completed":
                targets.pop(alert_id, None)
    return targets


def _run_ai_catchup(
    kibana: KibanaClient,
    ollama: OllamaClient,
    audit_path: Path,
    state_path: Path,
    state: Dict[str, Any],
    processed: set,
    stats: Dict[str, int],
    cycle: Dict[str, int],
    window_start: str,
    page_size: int,
    max_pages: int,
) -> int:
    """Bounded re-triage of alerts whose Ollama triage never completed.

    Runs only when an Ollama client is available. Scans the bounded lookback
    window for alerts already audited with a skipped/failed AI-unavailable
    triage, re-runs the investigation and appends a ``#ai-retry``-suffixed
    audit record. Notifications and reports are NOT regenerated (the original
    notification/report already exist); only the AI verdict is repaired.
    The attempt ledger in state caps retries per alert.
    """
    targets = _collect_ai_retry_targets(audit_path, window_start)
    if not targets:
        return 0
    attempts: Dict[str, int] = state.setdefault("ai_retry_attempts", {})
    retried = 0
    rec_cursor: Optional[List[Any]] = None
    pages = 0
    while pages < max_pages and retried < len(targets):
        pages += 1
        hits, next_cursor = kibana.search_alerts(page_size, rec_cursor, window_start)
        if not hits:
            break
        for hit in hits:
            alert = normalize_alert(hit, kibana.space)
            alert_id = str(alert.get("alert_id") or "")
            info = targets.get(alert_id)
            if info is None or alert.get("dedup_key") != info.get("dedup_key"):
                continue
            if str(alert.get("dedup_key")) not in processed:
                continue  # normal path owns freshly collected alerts
            attempt_no = int(attempts.get(alert_id, 0))
            if attempt_no >= AI_RETRY_MAX_ATTEMPTS:
                continue
            # M2: catch-up must use the same evidence-grounded path as the
            # normal and restart-recovery paths, never an evidence-free v1 verdict.
            evidence = collect_alert_evidence(alert)
            triage = analyze_alert(alert, ollama, evidence=evidence)
            if triage.get("status") == "completed":
                cycle["ai_success"] += 1
                stats["ai_success"] += 1
                targets.pop(alert_id, None)
            elif triage.get("status") == "failed":
                cycle["ai_failure"] += 1
                stats["ai_failure"] += 1
            attempts[alert_id] = attempt_no + 1
            alert = dict(alert)
            alert["dedup_key"] = f"{alert['dedup_key']}#ai-retry{attempt_no + 1}"
            record = build_audit_record(alert, triage)
            record["ai_retry"] = True
            append_audit_record(audit_path, record)
            processed.add(str(alert["dedup_key"]))
            retried += 1
            cycle["ai_retried"] += 1
            stats["ai_retried"] = stats.get("ai_retried", 0) + 1
            state["processed_alert_ids"] = sorted(processed)
            state["stats"] = stats
            state["ai_retry_attempts"] = attempts
            save_state(state_path, state)
            logging.info(
                "AI retry %d/%d for %s -> %s",
                attempt_no + 1,
                AI_RETRY_MAX_ATTEMPTS,
                alert_id,
                triage.get("status"),
            )
            if triage.get("status") == "completed":
                break
            if retried >= len(targets):
                break
        if len(hits) < page_size:
            break
        rec_cursor = next_cursor
    return retried


def run_one_cycle(
    kibana: KibanaClient,
    ollama: Optional[OllamaClient],
    audit_path: Path,
    state_path: Path,
    page_size: int,
    max_pages: int,
    ai_enabled: bool,
    lookback_hours: int = 24,
    reconcile_hours: int = 0,
    notifier: Optional[Any] = None,
    reports_dir: Optional[Path] = None,
    report_generator: Optional[Any] = None,
    ai_ensure: Optional[Any] = None,
) -> Dict[str, int]:
    state = load_state(state_path)
    audit_ids, valid_audit_lines, repaired, corrupt_lines = load_audit_ids(audit_path, repair=True)
    if repaired:
        logging.info("Repaired an invalid final audit line in %s", audit_path)
    if corrupt_lines:
        logging.warning("%d corrupt audit line(s) remain in %s", corrupt_lines, audit_path)
    processed = {
        str(key)
        for key in (set(state.get("processed_alert_ids", [])) | audit_ids)
        if not str(key).endswith(":notification")
    }
    cursor = state.get("cursor")
    lookback_start = lookback_boundary(cursor, lookback_hours)
    stats = state.get("stats", {})
    for key in (
        "collected",
        "duplicates_skipped",
        "ai_success",
        "ai_failure",
        "ai_retried",
        "ai_recovered",
        "reconciliation_scanned",
        "reconciliation_collected",
    ):
        stats.setdefault(key, 0)

    cycle = {
        "collected": 0,
        "duplicates_skipped": 0,
        "ai_success": 0,
        "ai_failure": 0,
        "ai_retried": 0,
        "ai_recovered": 0,
        "reconciliation_scanned": 0,
        "reconciliation_collected": 0,
        "ai_queue_remaining": 0,
        "suppressed": 0,
    }
    pages = 0
    captured_this_cycle: set = set()

    while pages < max_pages:
        pages += 1
        hits, next_cursor = kibana.search_alerts(page_size, cursor, lookback_start)
        if not hits:
            break

        for hit in hits:
            alert = normalize_alert(hit, kibana.space)
            cursor = alert["sort_cursor"] or next_cursor
            captured = _process_alert_hit(
                alert,
                state_cursor=cursor,
                state=state,
                state_path=state_path,
                processed=processed,
                stats=stats,
                cycle=cycle,
                audit_path=audit_path,
                ollama=ollama,
                ai_enabled=ai_enabled,
                advance_cursor=True,
                notifier=notifier,
                reports_dir=reports_dir,
                report_generator=report_generator,
                ai_ensure=ai_ensure,
            )
            if captured:
                captured_this_cycle.add(str(alert.get("alert_id") or ""))

        if len(hits) < page_size:
            break

    # Durable AI queue drain: recovered alerts proceed through the normal
    # report -> gate -> notification chain (idempotent). Runs before the
    # reconciliation pass so freshly recovered alerts are prioritized.
    ai_queue_result = {"recovered": 0, "backoff": 0, "review": 0, "remaining": 0}
    if ai_enabled:
        try:
            ai_queue_result = _drain_ai_queue(
                kibana=kibana,
                state=state,
                state_path=state_path,
                processed=processed,
                stats=stats,
                cycle=cycle,
                audit_path=audit_path,
                notifier=notifier,
                reports_dir=reports_dir,
                ai_ensure=ai_ensure,
                ollama=ollama,
            )
        except Exception as exc:  # noqa: BLE001 - queue problems never kill the cycle
            logging.error("AI queue drain failed (alerts stay queued): %s", exc)
            cycle["ai_queue_remaining"] = sum(
                1 for e in (state.get("ai_queue") or {}).values() if e.get("status") == "retry_wait"
            )

    # Durable pipeline resume: alerts that were captured but never finished
    # (crash, Windows shutdown, machine restart) are re-driven here.  The
    # delivery journal's idempotency key prevents a duplicate message.
    try:
        _resume_unfinished_pipeline(
            kibana=kibana,
            ollama=ollama,
            audit_path=audit_path,
            state_path=state_path,
            state=state,
            processed=processed,
            stats=stats,
            cycle=cycle,
            notifier=notifier,
            reports_dir=reports_dir,
            report_generator=report_generator,
            ai_enabled=ai_enabled,
            ai_ensure=ai_ensure,
            exclude_alert_ids=captured_this_cycle,
        )
    except Exception as exc:  # noqa: BLE001 - resume problems never kill the cycle
        logging.error("Pipeline resume pass failed (alerts stay pending): %s", exc)

    # Durable delivery retries: transient Telegram failures and missing
    # attachments are retried on the schedule stored in the delivery journal.
    try:
        _drain_delivery_retries(
            notifier=notifier,
            audit_path=audit_path,
            stats=stats,
            cycle=cycle,
        )
    except Exception as exc:  # noqa: BLE001
        logging.error("Delivery retry drain failed: %s", exc)

    if reconcile_hours > 0:
        window_start = lookback_boundary(state.get("cursor"), reconcile_hours)
        if window_start:
            _reconcile_pass(
                kibana=kibana,
                ollama=ollama,
                audit_path=audit_path,
                state_path=state_path,
                state=state,
                processed=processed,
                stats=stats,
                cycle=cycle,
                page_size=page_size,
                max_pages=max_pages,
                window_start=window_start,
                ai_enabled=ai_enabled,
                notifier=notifier,
                reports_dir=reports_dir,
                report_generator=report_generator,
                ai_ensure=ai_ensure,
            )

    # Bounded AI catch-up: only when an Ollama client is actually available.
    if ai_enabled and ollama is not None:
        catchup_hours = max(1, min(int(lookback_hours), 24))
        catchup_start = (datetime.now(timezone.utc) - timedelta(hours=catchup_hours)).isoformat().replace("+00:00", "Z")
        try:
            retried = _run_ai_catchup(
                kibana=kibana,
                ollama=ollama,
                audit_path=audit_path,
                state_path=state_path,
                state=state,
                processed=processed,
                stats=stats,
                cycle=cycle,
                window_start=catchup_start,
                page_size=page_size,
                max_pages=max_pages,
            )
            if retried:
                logging.info("AI catch-up completed for %d alert(s)", retried)
        except Exception as exc:  # noqa: BLE001 - catch-up must never kill the cycle
            logging.warning("AI catch-up step failed (non-fatal): %s", exc)

    logging.info(
        "Poll cycle complete: collected=%d, duplicates_skipped=%d, ai_success=%d, ai_failure=%d, ai_retried=%d, "
        "ai_recovered=%d, ai_queue_remaining=%d, reconciles_scanned=%d, reconciled_collected=%d",
        cycle["collected"],
        cycle["duplicates_skipped"],
        cycle["ai_success"],
        cycle["ai_failure"],
        cycle["ai_retried"],
        cycle.get("ai_recovered", 0),
        cycle.get("ai_queue_remaining", 0),
        cycle["reconciliation_scanned"],
        cycle["reconciliation_collected"],
    )
    return cycle


def test_kibana(client: KibanaClient) -> int:
    status = client.status()
    count = client.count_alerts()
    print(f"Kibana reachable: yes")
    print(f"Kibana status: {status.get('status', {}).get('overall', {}).get('level', 'unknown')}")
    print(f"Detection alerts visible: {count}")
    return 0


def _recover_ollama_client(args: Any) -> Optional[OllamaClient]:
    """Bounded Ollama re-detection for a worker started while Ollama was down.

    Returns a usable client (with a model selected) or None; never raises.
    The probe uses a short health timeout so an idle cycle is not delayed.
    """
    health_timeout = int(os.environ.get("OLLAMA_RECOVERY_PROBE_SECONDS", "3"))
    try:
        client = OllamaClient(
            base_url=args.ollama_url,
            model=args.model,
            timeout=DEFAULT_OLLAMA_TIMEOUT,
            verify=os.environ.get("OLLAMA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"},
            health_timeout=health_timeout,
        )
        if client.model:
            # Still verify reachability before re-enabling triage.
            health = client.health()
            if not health.get("reachable"):
                return None
            return client
        health = client.health()
        if not health.get("reachable"):
            return None
        models = [str(m) for m in (health.get("models") or [])] or client.list_models()
        if not models:
            logging.warning("Ollama reachable but no model is installed; AI triage stays disabled until a model exists")
            return None
        client.model = models[0]
        return client
    except Exception as exc:  # noqa: BLE001 - recovery probe must never raise
        logging.debug("Ollama recovery probe failed: %s", exc)
        return None


def test_ollama(ollama: OllamaClient) -> int:
    models = ollama.list_models()
    print(f"Ollama reachable: yes")
    print(f"Installed models: {', '.join(models) if models else '(none)'}")
    if not models:
        print("No installed model available; inference test skipped")
        return 1
    if not ollama.model:
        ollama.model = models[0]
    result = ollama.generate_json(
        'Return only valid JSON with fields ok (boolean) and message (string).'
    )
    if not isinstance(result.get("ok"), bool) or not isinstance(result.get("message"), str):
        raise ValueError("Ollama inference returned an unexpected JSON shape")
    print(f"Real Ollama inference succeeded using model: {ollama.model}")
    print(f"Response: {json.dumps(result, ensure_ascii=False)}")
    return 0


def validate_audit(path: Path) -> int:
    if not path.exists():
        print(f"Audit file does not exist: {path}")
        return 1
    ids, valid_count, partial_final, corrupt_lines = load_audit_ids(path, repair=False)
    total_lines = sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    print(f"Audit file: {path}")
    print(f"Total non-empty lines: {total_lines}")
    print(f"Valid JSON records: {valid_count}")
    print(f"Unique deduplication keys: {len(ids)}")
    if partial_final:
        print("ERROR: final audit line is incomplete; rerun the poller to repair it safely")
    if corrupt_lines:
        print(f"ERROR: {corrupt_lines} corrupt audit line(s) found")
    if partial_final or corrupt_lines or valid_count != total_lines:
        print("Audit validation failed: repair or quarantine the invalid final line before continuing")
        return 1
    print("All audit lines are valid JSON")
    return 0


def show_stats(state_path: Path, audit_path: Path) -> int:
    state = load_state(state_path)
    audit_ids, valid_count, _, _ = load_audit_ids(audit_path)
    print(f"State file: {state_path}")
    print(f"Cursor: {state.get('cursor')}")
    print(f"Processed IDs in state: {len(state.get('processed_alert_ids', []))}")
    print(f"Valid audit records: {valid_count}")
    print(f"Unique audit IDs: {len(audit_ids)}")
    stats = state.get("stats", {})
    print(f"Collected: {stats.get('collected', 0)}")
    print(f"Duplicates skipped: {stats.get('duplicates_skipped', 0)}")
    print(f"AI successes: {stats.get('ai_success', 0)}")
    print(f"AI failures: {stats.get('ai_failure', 0)}")
    return 0


def _last_triage_timestamp(audit_path: Path) -> Optional[str]:
    last_ts: Optional[str] = None
    if not audit_path.exists():
        return None
    with audit_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict) or entry.get("record_type") != "siem_alert_triage":
                continue
            candidate = entry.get("collected_at") or entry.get("alert_timestamp") or entry.get("ts")
            if candidate:
                last_ts = str(candidate)
    return last_ts


def build_health(
    kibana: Any,
    ollama: Optional[Any],
    audit_path: Path,
    state_path: Path,
    interval_seconds: int,
    notification_mode: str,
    worker_status: Optional[str] = None,
    last_successful_poll: Optional[str] = None,
    consecutive_failures: Optional[int] = None,
    ai_status: Optional[str] = None,
) -> Dict[str, Any]:
    """Truthful, read-only health snapshot for the always-on worker."""
    worker = {
        "status": worker_status or str(WORKER_STATE.get("status") or "running"),
        "last_successful_poll": last_successful_poll if last_successful_poll is not None else WORKER_STATE.get("last_successful_poll"),
        "consecutive_failures": consecutive_failures if consecutive_failures is not None else int(WORKER_STATE.get("consecutive_failures") or 0),
        "ai_status": ai_status or str(WORKER_STATE.get("ai_status") or ("enabled" if ollama is not None else "unknown")),
        "poll_interval_seconds": interval_seconds,
    }
    report: Dict[str, Any] = {
        "worker": worker,
        "kibana": {"reachable": False, "error": None, "status_level": None, "alert_count": None},
        "ollama": {"reachable": False, "model_present": False, "models": []},
        "collector": {"last_alert_ts": None, "processed_alerts": None},
        "notifications": {"mode": notification_mode},
    }
    try:
        status = kibana.status()
        if isinstance(status, dict):
            inner = status.get("status") if isinstance(status.get("status"), dict) else {}
            overall = inner.get("overall") if isinstance(inner, dict) else {}
            report["kibana"]["reachable"] = True
            report["kibana"]["status_level"] = overall.get("level") if isinstance(overall, dict) else None
        report["kibana"]["alert_count"] = kibana.count_alerts()
    except Exception as exc:  # noqa: BLE001 - health reporting must never raise
        report["kibana"]["error"] = f"{type(exc).__name__}: {exc}"[:300]
    if ollama is not None:
        try:
            report["ollama"] = ollama.health()
        except Exception as exc:  # noqa: BLE001
            report["ollama"] = {
                "reachable": False,
                "model_present": False,
                "models": [],
                "error": f"{type(exc).__name__}: {exc}"[:300],
            }
    last_ts = None
    processed = None
    try:
        state = load_state(state_path)
        processed = len(state.get("processed_alert_ids", []))
        last_ts = _last_triage_timestamp(audit_path)
    except Exception:  # noqa: BLE001
        pass
    report["collector"] = {"last_alert_ts": last_ts, "processed_alerts": processed}
    return report


def run_health(
    kibana: Any,
    ollama: Optional[Any],
    audit_path: Path,
    state_path: Path,
    interval_seconds: int,
    notification_mode: str,
) -> int:
    report = build_health(
        kibana=kibana,
        ollama=ollama,
        audit_path=audit_path,
        state_path=state_path,
        interval_seconds=interval_seconds,
        notification_mode=notification_mode,
        ai_status=("disabled" if str(os.environ.get("SIEM_HEALTH_AI_STATUS", "")).lower() == "disabled" else ("recovering" if ollama is None else "enabled")),
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local Elastic SIEM alert triage poller")
    parser.add_argument("--once", action="store_true", help="Run one polling cycle and exit")
    parser.add_argument("--interval", type=int, default=DEFAULT_POLL_INTERVAL, help="Polling interval in seconds")
    parser.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE, help="Kibana page size")
    parser.add_argument("--max-pages", type=int, default=100, help="Maximum pages per cycle")
    parser.add_argument("--lookback-hours", type=int, default=int(os.environ.get("SIEM_LOOKBACK_HOURS", "24")), help="Overlapping lookback window for late-arriving alerts")
    parser.add_argument(
        "--reconcile-hours",
        type=int,
        default=int(os.environ.get("SIEM_RECONCILE_HOURS", "0")),
        help="After each cycle, re-scan this many hours behind the cursor for late-arriving alerts (0 disables; bounded by window and --max-pages, UUID-deduplicated, cursor untouched)",
    )
    parser.add_argument("--lock-file", default=os.environ.get("SIEM_LOCK_FILE", str(Path(DEFAULT_STATE_FILE).with_name("audit.state.lock"))), help="Single-instance lock file")
    parser.add_argument("--kibana-url", default=DEFAULT_KIBANA_URL, help="Kibana base URL")
    parser.add_argument("--kibana-username", default=DEFAULT_KIBANA_USERNAME, help="Kibana username")
    parser.add_argument("--kibana-space", default=DEFAULT_KIBANA_SPACE, help="Kibana space")
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL, help="Ollama base URL")
    parser.add_argument("--model", default=os.environ.get("OLLAMA_MODEL"), help="Ollama model name")
    parser.add_argument("--audit-log", default=DEFAULT_AUDIT_LOG, help="Append-only JSONL audit log")
    parser.add_argument("--state-file", default=DEFAULT_STATE_FILE, help="Checkpoint/deduplication state file")
    parser.add_argument("--no-ai", action="store_true", help="Disable Ollama triage")
    parser.add_argument("--notify", action="store_true", help="Run the notification subsystem (siem_notify.py) for every newly audited alert")
    parser.add_argument(
        "--notification-mode",
        choices=("dry-run", "test", "production"),
        default=None,
        help="Override NOTIFICATION_MODE for this run (default: env value, else dry-run)",
    )
    parser.add_argument("--notify-recipients", default=None, help="Override the recipient directory path")
    parser.add_argument("--notify-min-severity", default=None, help="Override NOTIFY_MIN_SEVERITY for this run")
    parser.add_argument(
        "--report-dir",
        default=None,
        help="Directory for persistent incident reports (default: SIEM_REPORTS_DIR or workspace/reports)",
    )
    parser.add_argument("--no-report", action="store_true", help="Do not generate incident reports alongside notifications")
    parser.add_argument("--test-notification", action="store_true", help="Send the most recent audited alert through the notification subsystem (respects the configured mode) and exit")
    parser.add_argument("--allow-remote", action="store_true", help="Allow non-local Kibana/Ollama URLs")
    parser.add_argument("--test-kibana", action="store_true", help="Test Kibana connectivity and exit")
    parser.add_argument("--test-ollama", action="store_true", help="Test Ollama connectivity and real inference")
    parser.add_argument("--validate-audit", action="store_true", help="Validate the JSONL audit log")
    parser.add_argument("--stats", action="store_true", help="Show poller statistics")
    parser.add_argument("--health", action="store_true", help="Show the full read-only health snapshot and exit")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    return parser.parse_args()


def load_notifier(args: argparse.Namespace) -> Any:
    """Import siem_notify from the poller's directory and build the orchestrator."""
    script_dir = Path(__file__).resolve().parent
    if str(script_dir) not in sys.path:
        sys.path.insert(0, str(script_dir))
    import siem_notify  # local module next to this script

    config = siem_notify.NotifyConfig.from_env(mode=args.notification_mode)
    if args.notify_recipients:
        config.recipients_path = Path(args.notify_recipients)
    if args.notify_min_severity:
        config.min_severity = args.notify_min_severity
    if config.downgraded_from:
        logging.warning(
            "notification mode 'production' requested but NOTIFICATION_PRODUCTION_CONFIRMED=1 "
            "is not set; notifications will run in dry-run mode"
        )
    logging.info(
        "notification delivery mode loaded: %s (downgraded_from=%s)",
        config.mode,
        config.downgraded_from,
    )
    return siem_notify.NotificationOrchestrator(config)


def run_test_notification(notifier: Any, audit_path: Path) -> int:
    script_dir = Path(__file__).resolve().parent
    if str(script_dir) not in sys.path:
        sys.path.insert(0, str(script_dir))
    import siem_notify

    records = siem_notify.load_audit_records(audit_path)
    if not records:
        print("No audited alerts found; nothing to notify.", file=sys.stderr)
        return 1
    record = records[-1]
    summary = notifier.notify_record(record, retry=False)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    delivered = [
        outcome
        for outcome in summary.get("outcomes", [])
        if outcome.get("status") in ("sent", "dry_run", "test_captured")
    ]
    print(
        f"Notification test complete: alert={record.get('alert_id')} "
        f"mode={summary.get('mode')} delivered_or_rendered={len(delivered)} "
        f"counts={summary.get('counts')}"
    )
    return 0


def _run_poll_loop(
    args: Any,
    kibana: KibanaClient,
    ollama: Optional[OllamaClient],
    ai_enabled: bool,
    ai_ensure: Optional[Any],
    notifier: Optional[Any],
    reports_dir: Optional[Path],
    audit_path: Path,
    state_path: Path,
    stop_file: Path,
    stop_flag: Optional[_StopFlag] = None,
    run_cycle: Optional[Any] = None,
) -> int:
    """Continuous poller loop with the persistent owned-AI-runtime policy.

    Empty-cycle guarantee: Ollama is NOT started, warmed, spawned, or
    model-loading-probed on a cycle whose AI queue is empty and where no new
    alert needs investigation. ``ensure`` runs ONLY lazily inside a cycle
    when genuine AI work exists (``_process_alert_hit`` / ``_drain_ai_queue``).

    Persistent ownership: a healthy owned runtime persists across cycles —
    one owner, no per-cycle start/stop churn, no orphan accumulation — and is
    stopped exactly ONCE at graceful poller shutdown (tree contained;
    externally owned Ollama is never touched). ``run_cycle`` is an injected
    seam for isolated tests; production always uses :func:`run_one_cycle`.
    """
    if stop_flag is None:
        stop_flag = _StopFlag()
    cycle_runner = run_cycle if run_cycle is not None else run_one_cycle
    backoff_base = float(os.environ.get("SIEM_BACKOFF_BASE", "1"))
    backoff_factor = float(os.environ.get("SIEM_BACKOFF_FACTOR", "2"))
    backoff_cap = float(os.environ.get("SIEM_BACKOFF_CAP", "300"))
    consecutive_failures = 0
    last_successful_poll: Optional[str] = None
    WORKER_STATE["status"] = "running"
    WORKER_STATE["poll_interval_seconds"] = args.interval
    WORKER_STATE["ai_status"] = "enabled" if (ai_enabled and ollama is not None) else ("recovering" if ai_enabled else "disabled")
    while not stop_flag.requested:
        # H2: never trust a cached/adopted Ollama client blindly. A bounded
        # health probe resets a dead client so the lazy ensure() paths inside
        # the cycle can recover it; ensure() itself probes and reuses a healthy
        # session client, so no client is created needlessly.
        if ai_enabled and ollama is not None:
            try:
                healthy = bool(ollama.health().get("reachable"))
            except Exception:  # noqa: BLE001 - a failed probe means "not healthy"
                healthy = False
            if not healthy:
                logging.warning("Ollama client is unreachable; enabling bounded lazy recovery for this cycle")
                ollama = None
                WORKER_STATE["ai_status"] = "recovering"
        # Adopt a cached session client only after a health probe. Duck-typed
        # clients without health() are treated as healthy for compatibility.
        if ai_enabled and ollama is None and _AI_RUNTIME["client"] is not None:
            candidate = _AI_RUNTIME["client"]
            if hasattr(candidate, "health"):
                try:
                    healthy = bool(candidate.health().get("reachable"))
                except Exception:  # noqa: BLE001
                    healthy = False
            else:
                healthy = True
            if healthy:
                ollama = candidate
                WORKER_STATE["ai_status"] = "enabled"
            else:
                _AI_RUNTIME["client"] = None
                WORKER_STATE["ai_status"] = "recovering"
        try:
            cycle_counts = cycle_runner(
                kibana=kibana,
                ollama=ollama,
                audit_path=audit_path,
                state_path=state_path,
                page_size=args.page_size,
                max_pages=args.max_pages,
                ai_enabled=ai_enabled,
                lookback_hours=args.lookback_hours,
                reconcile_hours=args.reconcile_hours,
                notifier=notifier,
                reports_dir=reports_dir,
                ai_ensure=ai_ensure,
            )
            consecutive_failures = 0
            last_successful_poll = utc_now()
            WORKER_STATE["last_successful_poll"] = last_successful_poll
            WORKER_STATE["consecutive_failures"] = 0
            # Deliberate NO per-cycle stop: the owned runtime is retained
            # across cycles (older code stopped it here after every drained
            # queue, which produced a new server start/stop pair — and, via
            # the old bug, one orphan runner — on 60-second empty cycles).
            # Cleanup happens exactly once at graceful shutdown below.
        except Exception as exc:  # noqa: BLE001
            consecutive_failures += 1
            WORKER_STATE["consecutive_failures"] = consecutive_failures
            delay = compute_backoff_seconds(
                consecutive_failures, backoff_base, backoff_factor, backoff_cap
            )
            logging.error(
                "Polling cycle failed (failure %d); backing off %.1fs before retry: %s",
                consecutive_failures,
                delay,
                exc,
            )
            stop_flag.requested = _sleep_interruptibly(delay, lambda: stop_flag.requested, stop_file)
            continue
        stop_flag.requested = _sleep_interruptibly(float(args.interval), lambda: stop_flag.requested, stop_file)
    _shutdown_owned_ai_runtime("graceful poller shutdown")
    WORKER_STATE["status"] = "stopped"
    logging.info("Poller stopped")
    return 0


def main() -> int:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )

    audit_path = Path(args.audit_log)
    state_path = Path(args.state_file)

    if not args.allow_remote:
        if not is_local_url(args.kibana_url):
            print("Refusing non-local Kibana URL without --allow-remote", file=sys.stderr)
            return 2
        if not is_local_url(args.ollama_url):
            print("Refusing non-local Ollama URL without --allow-remote", file=sys.stderr)
            return 2

    password = os.environ.get("KIBANA_PASSWORD")
    if not password and not args.validate_audit and not args.stats and not args.test_notification and not args.health:
        print("KIBANA_PASSWORD environment variable is required", file=sys.stderr)
        return 2

    read_only = bool(
        args.validate_audit
        or args.stats
        or args.test_kibana
        or args.test_ollama
        or args.health
    )
    lock_path = Path(args.lock_file)
    if not read_only:
        try:
            acquire_instance_lock(lock_path)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        atexit.register(release_instance_lock, lock_path)

    kibana = KibanaClient(
        base_url=args.kibana_url,
        username=args.kibana_username,
        password=password or "",
        space=args.kibana_space,
        verify_tls=os.environ.get("KIBANA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"},
        timeout=DEFAULT_KIBANA_TIMEOUT,
    )

    if args.test_kibana:
        return test_kibana(kibana)

    if args.validate_audit:
        return validate_audit(audit_path)

    if args.stats:
        return show_stats(state_path, audit_path)

    ollama: Optional[OllamaClient] = None
    ai_enabled = not args.no_ai
    if ai_enabled:
        try:
            ollama = OllamaClient(
                base_url=args.ollama_url,
                model=args.model,
                timeout=DEFAULT_OLLAMA_TIMEOUT,
                verify=os.environ.get("OLLAMA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"},
            )
            if not ollama.model:
                models = ollama.list_models()
                if models:
                    ollama.model = models[0]
                    logging.info("Using first installed Ollama model: %s", ollama.model)
                else:
                    # Keep ai_enabled so the continuous loop can recover once a
                    # model appears; recovery probing is bounded per cycle.
                    logging.warning("No Ollama model is installed yet; AI triage will start once one appears")
                    ollama = None
        except Exception as exc:  # noqa: BLE001
            # The worker must not stay degraded forever: the continuous loop
            # re-probes (bounded) and re-enables AI when Ollama comes back.
            logging.warning("Ollama is unavailable at startup; the poller will keep probing and enable AI triage when it returns: %s", exc)
            ollama = None

    if args.test_ollama:
        if ollama is None:
            ollama = OllamaClient(
                base_url=args.ollama_url,
                model=args.model,
                timeout=DEFAULT_OLLAMA_TIMEOUT,
                verify=os.environ.get("OLLAMA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"},
            )
            if not ollama.model:
                models = ollama.list_models()
                if models:
                    ollama.model = models[0]
        return test_ollama(ollama)

    if args.health:
        script_dir = Path(__file__).resolve().parent
        if str(script_dir) not in sys.path:
            sys.path.insert(0, str(script_dir))
        import siem_notify

        notifier_config = siem_notify.NotifyConfig.from_env(mode=args.notification_mode)
        lock_path = Path(args.lock_file)
        owner_pid = None
        try:
            owner_pid = int(str(lock_path.read_text(encoding="utf-8")).strip())
        except (OSError, ValueError):
            owner_pid = None
        worker_status = "running" if (owner_pid and _process_is_alive(owner_pid)) else "stopped"
        health_report = build_health(
            kibana=kibana,
            ollama=ollama,
            audit_path=audit_path,
            state_path=state_path,
            interval_seconds=args.interval,
            notification_mode=notifier_config.mode,
            worker_status=worker_status,
        )
        print(json.dumps(health_report, indent=2, ensure_ascii=False))
        return 0

    stop_flag = _StopFlag()

    def request_stop(_signum: int, _frame: Any) -> None:
        stop_flag.requested = True
        logging.info("Shutdown requested; finishing the current operation")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    notifier: Optional[Any] = None
    if args.notify or args.test_notification:
        try:
            notifier = load_notifier(args)
        except Exception as exc:  # noqa: BLE001
            print(f"Failed to initialise the notification subsystem: {exc}", file=sys.stderr)
            return 2
    if args.test_notification:
        assert notifier is not None
        return run_test_notification(notifier, audit_path)

    reports_dir: Optional[Path] = None
    if notifier is not None and not args.no_report:
        default_reports = os.environ.get("SIEM_REPORTS_DIR", str(_APP_DIR / "reports"))
        reports_dir = Path(args.report_dir or default_reports)
    # M3: production delivery must fail closed when its report prerequisite is
    # disabled. Dry-run remains available for safe demonstrations.
    if notifier is not None and reports_dir is None and notifier_config.mode == "production":
        print(
            "refusing production notification: report generation is disabled "
            "(provide --report-dir and remove --no-report)",
            file=sys.stderr,
        )
        return 2

    if args.once:
        run_one_cycle(
            kibana=kibana,
            ollama=ollama,
            audit_path=audit_path,
            state_path=state_path,
            page_size=args.page_size,
            max_pages=args.max_pages,
            ai_enabled=ai_enabled,
            lookback_hours=args.lookback_hours,
            reconcile_hours=args.reconcile_hours,
            notifier=notifier,
            reports_dir=reports_dir,
            ai_ensure=_make_ai_ensure(args) if ai_enabled else None,
        )
        # One-shot mode: stop the OWNED runtime once the queue is drained
        # (tree-contained, idempotent; external/user Ollama never touched).
        _shutdown_owned_ai_runtime("one-shot cycle")
        return 0

    ai_ensure = _make_ai_ensure(args) if ai_enabled else None
    logging.info("Starting continuous polling every %d seconds", args.interval)
    stop_file = Path(
        os.environ.get("SIEM_STOP_FILE", str(_APP_DIR / "siem-poller.stop"))
    )
    if stop_file.exists():
        logging.info("removing stale stop file %s from a previous shutdown", stop_file)
        try:
            stop_file.unlink()
        except OSError:
            pass
    return _run_poll_loop(
        args=args,
        kibana=kibana,
        ollama=ollama,
        ai_enabled=ai_enabled,
        ai_ensure=ai_ensure,
        notifier=notifier,
        reports_dir=reports_dir,
        audit_path=audit_path,
        state_path=state_path,
        stop_file=stop_file,
        stop_flag=stop_flag,
    )


if __name__ == "__main__":
    raise SystemExit(main())