"""Persistent, searchable investigation knowledge base (kb.v1).

Every investigated alert gets a durable, versioned record on disk:

    <root>/meta.json                      -> {"schema": "kb.v1", "created": ...}
    <root>/investigations.jsonl           -> append-only index (one row per ingest)
    <root>/alerts/<aa>/<alert_id>/v<NNN>/
        investigation.json                -> the stored investigation bytes
        investigation.md                  -> human-readable (if supplied)
        investigation.pdf                 -> rendered PDF (if supplied)
        investigation.html                -> optional extra (if supplied)
        meta.json                        -> full provenance + sha256 of artifacts

Guarantees:
- atomic writes (tmp file in the same directory + os.replace + fsync)
- append-only index; corrupt trailing lines are tolerated and reported
- re-ingesting identical bytes for the same (alert_id) is a no-op
- a new, different investigation for the same alert becomes a new version;
  previous versions are preserved and the previous report_id link is kept
- no deletion API; no silent overwrite ever
- search by alert_id (exact/prefix), host, rule_name substring, rule_id,
  event_id, verdict, severity, analysis/investigation status, time range
- every artifact is sha256-verified on demand (integrity checks)

Storage root resolution: explicit ``root`` argument, else ``SIEM_KB_DIR``,
else ``raises KbNotConfigured`` — KB is never written into the protected
production state directory implicitly.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "kb.v1"
DEFAULT_ENV_VAR = "SIEM_KB_DIR"
ARTIFACT_NAMES = ("investigation.json", "investigation.md", "investigation.pdf", "investigation.html")


class KbError(Exception):
    """Base error for KB failures."""


class KbNotConfigured(KbError):
    """No KB root available (argument missing and SIEM_KB_DIR unset)."""


class KbIntegrityError(KbError):
    """An artifact failed its sha256 verification."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    _atomic_write_bytes(path, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _alert_id_from_report(report: Any) -> str:
    if not isinstance(report, dict):
        return ""
    direct = report.get("alert_id") or report.get("alert_uuid") or report.get("dedup_key")
    if direct:
        return str(direct)
    for key in ("alert", "source_alert", "investigation"):
        node = report.get(key)
        if isinstance(node, dict):
            for k in ("alert_id", "alert_uuid", "dedup_key"):
                if node.get(k):
                    return str(node[k])
    return ""


def _verdict_from_report(report: Any) -> str:
    if not isinstance(report, dict):
        return ""
    verdict = report.get("verdict")
    if isinstance(verdict, dict):
        return str(verdict.get("verdict") or "")
    for key in ("verdict", "verdict_category", "classification"):
        value = report.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


@dataclass
class IngestResult:
    alert_id: str
    version: int
    report_id: str
    action: str            # "created" | "already_ingested"
    investigation_dir: str
    sha256: Dict[str, str]
    verdict: str
    analysis_status: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "version": self.version,
            "report_id": self.report_id,
            "action": self.action,
            "investigation_dir": self.investigation_dir,
            "sha256": self.sha256,
            "verdict": self.verdict,
            "analysis_status": self.analysis_status,
        }


class KBStore:
    """On-disk knowledge base. Safe to use concurrently for reads; writes are
    atomic and append-only; a corrupt index tail is detected and tolerated."""

    def __init__(self, root: Optional[str] = None):
        configured = root or os.environ.get(DEFAULT_ENV_VAR, "").strip()
        if not configured:
            raise KbNotConfigured(
                f"knowledge base root not configured; set {DEFAULT_ENV_VAR} "
                "or pass root= explicitly"
            )
        self.root = Path(configured)
        self.index_path = self.root / "investigations.jsonl"
        self.meta_path = self.root / "meta.json"
        self.alerts_root = self.root / "alerts"
        self._ensure_initialized()

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    def _ensure_initialized(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.alerts_root.mkdir(parents=True, exist_ok=True)
        if not self.meta_path.is_file():
            _atomic_write_json(
                self.meta_path,
                {"schema": SCHEMA_VERSION, "created": _utc_now(), "artifacts": list(ARTIFACT_NAMES)},
            )
        if not self.index_path.is_file():
            _atomic_write_bytes(self.index_path, b"")

    # ------------------------------------------------------------------ #
    # index handling
    # ------------------------------------------------------------------ #
    def _read_index(self) -> Tuple[List[Dict[str, Any]], int]:
        rows: List[Dict[str, Any]] = []
        malformed = 0
        try:
            with open(self.index_path, encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        malformed += 1
                        continue
                    if isinstance(entry, dict):
                        rows.append(entry)
        except OSError:
            return [], 0
        return rows, malformed

    def _append_index(self, row: Dict[str, Any]) -> None:
        line = json.dumps(row, ensure_ascii=False) + "\n"
        with open(self.index_path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    # ------------------------------------------------------------------ #
    # ingestion
    # ------------------------------------------------------------------ #
    def ingest_report(
        self,
        report_json: bytes,
        *,
        alert_id: Optional[str] = None,
        report_id: Optional[str] = None,
        md: Optional[bytes] = None,
        pdf: Optional[bytes] = None,
        html: Optional[bytes] = None,
        index_row: Optional[Dict[str, Any]] = None,
        source: Optional[str] = None,
    ) -> IngestResult:
        if not isinstance(report_json, (bytes, bytearray)) or not report_json:
            raise KbError("report_json must be non-empty bytes")
        try:
            report = json.loads(report_json.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KbError(f"report_json is not valid JSON: {exc}") from exc

        resolved_alert = str(alert_id or _alert_id_from_report(report)).strip()
        if not resolved_alert:
            raise KbError("alert_id could not be determined from the report or argument")
        if not re.fullmatch(r"[0-9a-fA-F][0-9a-fA-F\-]{7,127}", resolved_alert):
            raise KbError("alert_id is not a valid identifier (expected hex/dash form)")
        resolved_report_id = str(report_id or (report.get("report_id") if isinstance(report, dict) else "") or "").strip()
        if not resolved_report_id:
            resolved_report_id = "rpt-" + hashlib.sha256(report_json).hexdigest()[:12]

        verdict = _verdict_from_report(report)
        analysis_status = str(
            (index_row or {}).get("analysis_status")
            or (report.get("analysis_status") if isinstance(report, dict) else "")
            or ""
        )

        json_sha = hashlib.sha256(report_json).hexdigest()
        alert_dir = self.alerts_root / resolved_alert[:2] / resolved_alert
        existing = self._existing_versions(alert_dir)
        for version, meta in existing.items():
            if (meta.get("sha256") or {}).get("investigation.json") == json_sha:
                target_done = alert_dir / f"v{version:03d}"
                added = self._complete_missing_artifacts(
                    target_done,
                    meta,
                    md=md,
                    pdf=pdf,
                    html=html,
                )
                action = "artifacts_completed" if added else "already_ingested"
                return IngestResult(
                    alert_id=resolved_alert,
                    version=version,
                    report_id=meta.get("report_id") or resolved_report_id,
                    action=action,
                    investigation_dir=str(target_done),
                    sha256=dict(meta.get("sha256") or {}),
                    verdict=meta.get("verdict") or verdict,
                    analysis_status=meta.get("analysis_status") or analysis_status,
                )

        version = max(existing) + 1 if existing else 1
        target = alert_dir / f"v{version:03d}"
        target.mkdir(parents=True)

        artifacts: Dict[str, bytes] = {"investigation.json": bytes(report_json)}
        if md is not None:
            artifacts["investigation.md"] = bytes(md)
        if pdf is not None:
            artifacts["investigation.pdf"] = bytes(pdf)
        if html is not None:
            artifacts["investigation.html"] = bytes(html)

        sha256_map: Dict[str, str] = {}
        for name, data in artifacts.items():
            _atomic_write_bytes(target / name, data)
            sha256_map[name] = hashlib.sha256(data).hexdigest()

        ts = _utc_now()
        artifact_sources = {
            name: "rendered" if name != "investigation.json" else "stored"
            for name in artifacts
        }
        def _first(*values: Any) -> Any:
            for value in values:
                if value not in (None, ""):
                    return value
            return None

        alert_node = report.get("alert") if isinstance(report, dict) else None
        if not isinstance(alert_node, dict):
            alert_node = {}
        source_node = report.get("source_alert") if isinstance(report, dict) else None
        if not isinstance(source_node, dict):
            source_node = {}

        meta = {
            "schema": SCHEMA_VERSION,
            "alert_id": resolved_alert,
            "version": version,
            "report_id": resolved_report_id,
            "previous_report_id": (existing.get(version - 1) or {}).get("report_id") if version > 1 else None,
            "investigation_class": _first((index_row or {}).get("investigation_class")),
            "rule_name": _first((index_row or {}).get("rule_name"), alert_node.get("rule_name")),
            "rule_id": _first((index_row or {}).get("rule_id"), alert_node.get("rule_id"), source_node.get("rule_id")),
            "host": _first((index_row or {}).get("host"), alert_node.get("host"), alert_node.get("hostname"), source_node.get("host")),
            "severity": _first((index_row or {}).get("severity"), alert_node.get("severity"), source_node.get("severity")),
            "event_id": _event_id_from_report(report),
            "alert_timestamp": _alert_ts_from_report(report),
            "verdict": verdict,
            "analysis_status": analysis_status,
            "report_status": _first((index_row or {}).get("report_status"), report.get("report_status") if isinstance(report, dict) else None),
            "investigation_status": _first((index_row or {}).get("investigation_status"), report.get("investigation_status") if isinstance(report, dict) else None),
            "schema_version": _first((index_row or {}).get("schema_version"), report.get("schema_version") if isinstance(report, dict) else None),
            "source": source or (index_row or {}).get("json_path") or "inline",
            "ts": ts,
            "artifact_sources": artifact_sources,
            "sha256": sha256_map,
            "delivery_status": _first((index_row or {}).get("delivery_status")),
            "delivery_message_id": _first((index_row or {}).get("delivery_message_id")),
            "delivery_channel": _first((index_row or {}).get("delivery_channel")),
            "delivered_at": _first((index_row or {}).get("delivered_at")),
            "index_row": dict(index_row) if index_row else None,
        }
        _atomic_write_json(target / "meta.json", meta)
        self._append_index({k: meta[k] for k in (
            "schema", "alert_id", "version", "report_id", "previous_report_id",
            "rule_name", "rule_id", "host", "severity", "event_id",
            "alert_timestamp", "verdict", "analysis_status", "report_status",
            "investigation_status", "ts",
        )} | {"sha256": sha256_map})
        return IngestResult(
            alert_id=resolved_alert,
            version=version,
            report_id=resolved_report_id,
            action="created",
            investigation_dir=str(target),
            sha256=sha256_map,
            verdict=verdict,
            analysis_status=analysis_status,
        )

    def _complete_missing_artifacts(
        self,
        target: Path,
        meta: Dict[str, Any],
        *,
        md: Optional[bytes],
        pdf: Optional[bytes],
        html: Optional[bytes],
    ) -> List[str]:
        """Fill in artifacts that a previous ingest lacked. Never overwrites an
        existing artifact; updates meta.json (sha256 map) + appends a ledger row."""
        additions = {
            "investigation.md": md,
            "investigation.pdf": pdf,
            "investigation.html": html,
        }
        added: List[str] = []
        sha256_map = dict(meta.get("sha256") or {})
        sources = dict(meta.get("artifact_sources") or {})
        for name, data in additions.items():
            if data is None:
                continue
            artifact = target / name
            if artifact.is_file():
                continue
            _atomic_write_bytes(artifact, bytes(data))
            sha256_map[name] = hashlib.sha256(bytes(data)).hexdigest()
            sources[name] = "rendered"
            added.append(name)
        if not added:
            return []
        meta["sha256"] = sha256_map
        meta["artifact_sources"] = sources
        meta["artifacts_completed_at"] = _utc_now()
        _atomic_write_json(target / "meta.json", meta)
        self._append_index({
            "schema": SCHEMA_VERSION,
            "alert_id": meta.get("alert_id"),
            "version": meta.get("version"),
            "report_id": meta.get("report_id"),
            "rule_name": meta.get("rule_name"),
            "host": meta.get("host"),
            "severity": meta.get("severity"),
            "verdict": meta.get("verdict"),
            "analysis_status": meta.get("analysis_status"),
            "ts": meta.get("ts"),
            "action": "artifacts_completed",
            "added_artifacts": added,
            "sha256": sha256_map,
        })
        return added

    def _existing_versions(self, alert_dir: Path) -> Dict[int, Dict[str, Any]]:
        found: Dict[int, Dict[str, Any]] = {}
        if not alert_dir.is_dir():
            return found
        for child in alert_dir.iterdir():
            match = re.fullmatch(r"v(\d{3})", child.name)
            if not match or not child.is_dir():
                continue
            meta_path = child / "meta.json"
            if not meta_path.is_file():
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(meta, dict):
                found[int(match.group(1))] = meta
        return found

    # ------------------------------------------------------------------ #
    # retrieval
    # ------------------------------------------------------------------ #
    def versions(self, alert_id: str) -> List[Dict[str, Any]]:
        alert_dir = self.alerts_root / str(alert_id)[:2] / str(alert_id)
        metas = self._existing_versions(alert_dir)
        return [metas[v] for v in sorted(metas)]

    def load(self, alert_id: str, version: Optional[int] = None) -> Optional[Dict[str, Any]]:
        metas = self.versions(alert_id)
        if not metas:
            return None
        if version is not None:
            for meta in metas:
                if meta.get("version") == version:
                    return self._load_version(alert_id, meta)
            return None
        return self._load_version(alert_id, metas[-1])

    def _load_version(self, alert_id: str, meta: Dict[str, Any]) -> Dict[str, Any]:
        version = int(meta.get("version") or 0)
        target = self.alerts_root / str(alert_id)[:2] / str(alert_id) / f"v{version:03d}"
        report_path = target / "investigation.json"
        report: Dict[str, Any] = {}
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            report = {}
        return {"meta": meta, "report": report, "dir": str(target)}

    def latest_version(self, alert_id: str) -> Optional[int]:
        metas = self.versions(alert_id)
        return int(metas[-1].get("version") or 0) if metas else None

    # ------------------------------------------------------------------ #
    # search
    # ------------------------------------------------------------------ #
    def search(
        self,
        *,
        alert_id: Optional[str] = None,
        host: Optional[str] = None,
        rule_id: Optional[str] = None,
        rule_name: Optional[str] = None,
        event_id: Optional[str] = None,
        verdict: Optional[str] = None,
        severity: Optional[str] = None,
        analysis_status: Optional[str] = None,
        investigation_status: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        latest_only: bool = True,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        rows, _malformed = self._read_index()

        def norm(value: Any) -> str:
            return str(value or "").strip().lower()

        def matches(row: Dict[str, Any]) -> bool:
            if alert_id and not norm(row.get("alert_id")).startswith(norm(alert_id)):
                return False
            if host and norm(host) not in norm(row.get("host")):
                return False
            if rule_id and norm(rule_id) != norm(row.get("rule_id")):
                return False
            if rule_name and norm(rule_name) not in norm(row.get("rule_name")):
                return False
            if event_id and norm(event_id) != norm(row.get("event_id")):
                return False
            if verdict and norm(verdict) not in norm(row.get("verdict")):
                return False
            if severity and norm(severity) != norm(row.get("severity")):
                return False
            if analysis_status and norm(analysis_status) != norm(row.get("analysis_status")):
                return False
            if investigation_status and norm(investigation_status) != norm(row.get("investigation_status")):
                return False
            ts = norm(row.get("alert_timestamp") or row.get("ts"))
            if since and ts and ts < norm(since):
                return False
            if until and ts and ts > norm(until):
                return False
            return True

        matched = [row for row in rows if matches(row)]
        if latest_only:
            best: Dict[str, Dict[str, Any]] = {}
            for row in matched:
                key = str(row.get("alert_id") or "")
                current = best.get(key)
                if current is None or int(row.get("version") or 0) >= int(current.get("version") or 0):
                    best[key] = row
            matched = sorted(best.values(), key=lambda r: str(r.get("alert_timestamp") or r.get("ts") or ""), reverse=True)
        else:
            matched = matched[::-1]
        return matched[: max(1, min(int(limit), 500))]

    # ------------------------------------------------------------------ #
    # integrity & stats
    # ------------------------------------------------------------------ #
    def verify_integrity(self, alert_id: str, version: Optional[int] = None) -> Dict[str, Any]:
        metas = self.versions(alert_id)
        if not metas:
            return {"ok": False, "errors": ["unknown alert_id"], "checked": 0}
        checked = 0
        errors: List[str] = []
        target_metas = metas if version is None else [m for m in metas if int(m.get("version") or 0) == version]
        for meta in target_metas:
            version_n = int(meta.get("version") or 0)
            directory = self.alerts_root / str(alert_id)[:2] / str(alert_id) / f"v{version_n:03d}"
            recorded = meta.get("sha256") or {}
            for name, expected in recorded.items():
                artifact = directory / name
                checked += 1
                if not artifact.is_file():
                    errors.append(f"missing artifact {name} in v{version_n:03d}")
                    continue
                if _sha256_file(artifact) != str(expected):
                    errors.append(f"sha256 mismatch for {name} in v{version_n:03d}")
        return {"ok": not errors, "errors": errors, "checked": checked}

    def verify_all(self, limit: int = 10_000) -> Dict[str, Any]:
        ids = {row.get("alert_id") for row in self._read_index()[0] if row.get("alert_id")}
        errors: List[str] = []
        checked = 0
        for alert_id in sorted(ids)[:limit]:
            result = self.verify_integrity(str(alert_id))
            checked += result["checked"]
            errors.extend(f"{alert_id}: {err}" for err in result["errors"])
        return {"ok": not errors, "errors": errors, "alerts": len(ids), "checked": checked}

    def stats(self) -> Dict[str, Any]:
        rows, malformed = self._read_index()
        latest = self.search(latest_only=True, limit=100_000) if rows else []
        by_status = {}
        for row in latest:
            status = str(row.get("analysis_status") or "unknown")
            by_status[status] = by_status.get(status, 0) + 1
        unique_alerts = len({str(row.get("alert_id") or "") for row in rows})
        return {
            "root": str(self.root),
            "index_rows": len(rows),
            "malformed_index_lines": malformed,
            "unique_alerts": unique_alerts,
            "investigations_latest_only": len(latest),
            "analysis_status": dict(sorted(by_status.items())),
        }


def _event_id_from_report(report: Any) -> str:
    if not isinstance(report, dict):
        return ""
    for path in (("alert", "event_id"), ("source_event_analysis", "event_id"),
                 ("triage_facts", "event_id"), ("source_evidence", "event_id")):
        node: Any = report
        for part in path:
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if node not in (None, ""):
            return str(node)
    value = report.get("event_id")
    return str(value) if value else ""


def _alert_ts_from_report(report: Any) -> str:
    if not isinstance(report, dict):
        return ""
    for path in (("alert", "timestamp"), ("source_alert", "alert_timestamp"),
                 ("alert", "alert_timestamp"), ("triage_facts", "alert_timestamp"),
                 ("evidence", "alert", "timestamp")):
        node: Any = report
        for part in path:
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if node not in (None, ""):
            return str(node)
    return str(report.get("alert_timestamp") or report.get("timestamp") or "")


def resolve_kb_root(root: Optional[str] = None) -> Path:
    candidate = root or os.environ.get(DEFAULT_ENV_VAR, "").strip()
    if not candidate:
        raise KbNotConfigured(f"knowledge base root not configured; set {DEFAULT_ENV_VAR}")
    return Path(candidate)
