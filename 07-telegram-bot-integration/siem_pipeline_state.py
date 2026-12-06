"""Durable alert-lifecycle state for the DEPI SIEM pipeline.

This module owns the **single, explicit vocabulary** for where an alert is in
the pipeline, and the **reconciliation** logic that proves no alert was
silently lost between Elasticsearch and Telegram.

Design rules
-------------
* Standard library only, so it can be deployed next to the production
  services without adding a dependency.
* It does **not** introduce a parallel state store.  Every lifecycle
  transition is appended to the *existing* append-only audit journal
  (``audit.jsonl``) as a ``siem_alert_pipeline_state`` record, and every
  delivery fact is read from the *existing* delivery journal
  (``notify.delivery.jsonl``).  The report index
  (``reports/report.index.jsonl``) remains the source of truth for reports.
* It never fabricates a state, a verdict, a message id or a timestamp.
* It never mutates the protected production state; it only reads it, except
  for appending pipeline-state records, which is exactly what the audit
  journal exists for.

Lifecycle vocabulary
--------------------
``DISCOVERED``                the alert was seen by the discovery query
``CAPTURED``                 a triage record was durably written
``QUEUED``                   the alert is waiting for AI investigation
``INVESTIGATION_RUNNING``    an investigation is in progress
``EVIDENCE_COLLECTION_FAILED`` evidence retrieval failed (retryable)
``INVESTIGATION_INCONCLUSIVE`` the investigation finished without a verdict
``INVESTIGATION_COMPLETED``  the investigation finished with a stored result
``REPORT_GENERATION_FAILED`` the report could not be produced (retryable)
``REPORTS_READY``            the report artifacts exist
``KNOWLEDGE_BASE_SAVED``     the investigation was persisted to the KB
``DELIVERY_PENDING``         the notification is queued for Telegram
``DELIVERY_RETRYING``        a delivery attempt failed and will be retried
``DELIVERY_BLOCKED_REVIEW``  delivery is held for analyst review
``TELEGRAM_SENT``            Telegram confirmed the message (real message id)
``DELIVERY_FAILED``          delivery failed permanently
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

SCHEMA_VERSION = "1.0"

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

DISCOVERED = "DISCOVERED"
CAPTURED = "CAPTURED"
QUEUED = "QUEUED"
INVESTIGATION_RUNNING = "INVESTIGATION_RUNNING"
EVIDENCE_PENDING = "EVIDENCE_PENDING"
EVIDENCE_COLLECTION_FAILED = "EVIDENCE_COLLECTION_FAILED"
INVESTIGATION_INCONCLUSIVE = "INVESTIGATION_INCONCLUSIVE"
INVESTIGATION_COMPLETED = "INVESTIGATION_COMPLETED"
REPORT_GENERATION_FAILED = "REPORT_GENERATION_FAILED"
REPORTS_READY = "REPORTS_READY"
KNOWLEDGE_BASE_PENDING = "KNOWLEDGE_BASE_PENDING"
KNOWLEDGE_BASE_SAVED = "KNOWLEDGE_BASE_SAVED"
DELIVERY_PENDING = "DELIVERY_PENDING"
DELIVERY_IN_PROGRESS = "DELIVERY_IN_PROGRESS"
DELIVERY_RETRYING = "DELIVERY_RETRYING"
DELIVERY_BLOCKED_REVIEW = "DELIVERY_BLOCKED_REVIEW"
TELEGRAM_SENT = "TELEGRAM_SENT"
DELIVERY_FAILED = "DELIVERY_FAILED"
AMBIGUOUS_DELIVERY = "AMBIGUOUS_DELIVERY"

PIPELINE_STATES: Tuple[str, ...] = (
    DISCOVERED,
    CAPTURED,
    QUEUED,
    INVESTIGATION_RUNNING,
    EVIDENCE_PENDING,
    EVIDENCE_COLLECTION_FAILED,
    INVESTIGATION_INCONCLUSIVE,
    INVESTIGATION_COMPLETED,
    REPORT_GENERATION_FAILED,
    REPORTS_READY,
    KNOWLEDGE_BASE_PENDING,
    KNOWLEDGE_BASE_SAVED,
    DELIVERY_PENDING,
    DELIVERY_IN_PROGRESS,
    DELIVERY_RETRYING,
    DELIVERY_BLOCKED_REVIEW,
    TELEGRAM_SENT,
    DELIVERY_FAILED,
    AMBIGUOUS_DELIVERY,
)

#: States after which no further automatic work is expected.
FINAL_STATES = frozenset({
    TELEGRAM_SENT,
    DELIVERY_BLOCKED_REVIEW,
    DELIVERY_FAILED,
    INVESTIGATION_INCONCLUSIVE,
})

#: States that represent an unfinished, retryable obligation.
RESUMABLE_STATES = frozenset({
    CAPTURED,
    QUEUED,
    INVESTIGATION_RUNNING,
    EVIDENCE_PENDING,
    EVIDENCE_COLLECTION_FAILED,
    REPORT_GENERATION_FAILED,
    REPORTS_READY,
    KNOWLEDGE_BASE_PENDING,
    DELIVERY_PENDING,
    DELIVERY_IN_PROGRESS,
    DELIVERY_RETRYING,
})

#: Outstanding work that must never be retried blindly (the provider may
#: already have delivered it).
NEVER_RETRY_STATES = frozenset({AMBIGUOUS_DELIVERY})

RECORD_TYPE = "siem_alert_pipeline_state"
TRIAGE_RECORD_TYPE = "siem_alert_triage"
NOTIFICATION_RECORD_TYPE = "siem_alert_notification"
REVIEW_RECORD_TYPE = "siem_alert_ai_review_required"

#: Delivery journal statuses that mean "not delivered, and still owed".
PENDING_DELIVERY_STATUSES = frozenset({
    "failed_retryable",
    "failed_ambiguous",
    "needs_analyst_review",
    "delivery_pending",
    "delivery_retrying",
})
FAILED_DELIVERY_STATUSES = frozenset({"failed_permanent", "delivery_failed"})
DELIVERED_DELIVERY_STATUSES = frozenset({"sent", "test_captured"})
#: The provider may have accepted the message but the response never arrived.
#: It is outstanding work, but it is never retried automatically (a blind
#: retry could duplicate the alert) — the owner decides.
AMBIGUOUS_DELIVERY_STATUSES = frozenset({"failed_ambiguous"})


# --------------------------------------------------------------------------- #
# Low level readers (never modify the files they read)
# --------------------------------------------------------------------------- #


def _iter_jsonl(path: Optional[Path]) -> Iterator[Dict[str, Any]]:
    if not path:
        return
    candidate = Path(path)
    if not candidate.is_file():
        return
    try:
        with candidate.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
                    yield record
    except OSError:
        return


def read_audit_records(path: Optional[Path]) -> List[Dict[str, Any]]:
    return list(_iter_jsonl(path))


def read_journal_records(path: Optional[Path]) -> List[Dict[str, Any]]:
    return list(_iter_jsonl(path))


def read_report_index(path: Optional[Path]) -> List[Dict[str, Any]]:
    return list(_iter_jsonl(path))


# --------------------------------------------------------------------------- #
# Pipeline ledger
# --------------------------------------------------------------------------- #


@dataclass
class PipelineEvent:
    """One durable lifecycle transition."""

    alert_id: str
    state: str
    ts: str = ""
    detail: str = ""
    error: str = ""
    attempt: int = 0
    next_attempt_utc: str = ""
    report_id: str = ""
    message_id: Any = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def as_record(self) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "record_type": RECORD_TYPE,
            "collected_at": self.ts or _utc_now(),
            "source": "siem-pipeline-state",
            "alert_id": self.alert_id,
            "dedup_key": f"{self.alert_id}:pipeline",
            "state": self.state,
            "attempt": int(self.attempt or 0),
        }
        if self.detail:
            record["detail"] = str(self.detail)[:500]
        if self.error:
            record["error"] = str(self.error)[:500]
        if self.next_attempt_utc:
            record["next_attempt_utc"] = self.next_attempt_utc
        if self.report_id:
            record["report_id"] = self.report_id
        if self.message_id is not None:
            record["message_id"] = self.message_id
        for key, value in self.extra.items():
            if value is not None:
                record[key] = value
        return record


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _parse_iso_epoch(value: Any) -> float:
    """Epoch seconds for an ISO-8601 timestamp; 0 when it cannot be read."""
    text = str(value or "").strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        from datetime import datetime, timezone

        parsed = datetime.fromisoformat(text)
    except (ValueError, TypeError):
        return 0.0
    try:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except (OverflowError, OSError, ValueError):
        return 0.0


def backoff_seconds(attempt: int, base: float = 30.0, factor: float = 2.0, cap: float = 900.0) -> float:
    """Bounded exponential backoff in seconds for ``attempt`` (1-based)."""
    attempt = max(1, int(attempt))
    return min(cap, base * (factor ** (attempt - 1)))


def next_attempt_utc(attempt: int, base: float = 30.0, factor: float = 2.0, cap: float = 900.0) -> str:
    """UTC timestamp of the next retry, using bounded exponential backoff."""
    delay = backoff_seconds(attempt, base=base, factor=factor, cap=cap)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + delay))


class PipelineLedger:
    """Append-only writer/reader for ``siem_alert_pipeline_state`` records."""

    def __init__(self, audit_path: Optional[Path]) -> None:
        self.audit_path = Path(audit_path) if audit_path else None

    # -- writing ---------------------------------------------------------- #

    def record(
        self,
        alert_id: str,
        state: str,
        *,
        detail: str = "",
        error: str = "",
        attempt: int = 0,
        report_id: str = "",
        message_id: Any = None,
        next_attempt: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Append one lifecycle transition. Returns the record, or None on failure."""
        if state not in PIPELINE_STATES:
            raise ValueError(f"unknown pipeline state '{state}'")
        if not alert_id:
            return None
        if self.audit_path is None:
            return None
        event = PipelineEvent(
            alert_id=str(alert_id),
            state=state,
            ts=_utc_now(),
            detail=detail,
            error=error,
            attempt=attempt,
            report_id=report_id,
            message_id=message_id,
            next_attempt_utc=next_attempt,
            extra=dict(extra or {}),
        )
        record = event.as_record()
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            return None
        return record

    # -- reading ---------------------------------------------------------- #

    def latest_states(self, audit_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
        """alert_id -> the most recent pipeline state record."""
        source = Path(audit_path) if audit_path else self.audit_path
        latest: Dict[str, Dict[str, Any]] = {}
        for record in _iter_jsonl(source):
            if record.get("record_type") != RECORD_TYPE:
                continue
            alert_id = str(record.get("alert_id") or "")
            if not alert_id:
                continue
            latest[alert_id] = record
        return latest


# --------------------------------------------------------------------------- #
# Reconciliation
# --------------------------------------------------------------------------- #


@dataclass
class AlertStatus:
    """The reconciled status of one alert across the whole pipeline."""

    alert_id: str
    captured: bool = False
    collected_at: str = ""
    rule_name: str = ""
    severity: str = ""
    triage_status: str = ""
    report_id: str = ""
    report_status: str = ""
    investigation_status: str = ""
    analysis_status: str = ""
    delivery_status: str = ""
    message_id: Any = None
    last_delivery_ts: str = ""
    pipeline_state: str = ""
    pipeline_detail: str = ""

    @property
    def stranded(self) -> bool:
        """Captured but neither reported nor notified and not explicitly failed."""
        if not self.captured:
            return False
        if self.pipeline_state in FINAL_STATES:
            return False
        if self.pipeline_state in RESUMABLE_STATES:
            return True
        if self.report_id or self.delivery_status:
            return False
        return True

    @property
    def lifecycle(self) -> str:
        if self.delivery_status in DELIVERED_DELIVERY_STATUSES:
            return "DELIVERED"
        if self.pipeline_state == DELIVERY_BLOCKED_REVIEW or self.delivery_status == "needs_analyst_review":
            return "NEEDS_ANALYST_REVIEW"
        if self.delivery_status == "failed_retryable" or self.pipeline_state == DELIVERY_RETRYING:
            return "RETRY_WAIT"
        if self.pipeline_state in (CAPTURED, QUEUED, INVESTIGATION_RUNNING):
            return "PIPELINE_PENDING"
        if self.report_id:
            return "REPORTED"
        if self.captured:
            return "CAPTURED"
        return "UNKNOWN"


def reconcile(
    audit_path: Optional[Path] = None,
    journal_path: Optional[Path] = None,
    report_index_path: Optional[Path] = None,
) -> List[AlertStatus]:
    """Reconcile the three durable stores into one view per alert."""
    audit = read_audit_records(audit_path)
    journal = read_journal_records(journal_path)
    reports = read_report_index(report_index_path)

    statuses: Dict[str, AlertStatus] = {}

    for record in audit:
        if record.get("record_type") != TRIAGE_RECORD_TYPE:
            continue
        alert_id = str(record.get("alert_id") or "")
        if not alert_id:
            continue
        status = statuses.setdefault(alert_id, AlertStatus(alert_id=alert_id))
        status.captured = True
        status.collected_at = str(record.get("collected_at") or "")
        rule = record.get("rule") if isinstance(record.get("rule"), dict) else {}
        status.rule_name = str(rule.get("name") or "")
        status.severity = str(rule.get("severity") or "")
        triage = record.get("triage") if isinstance(record.get("triage"), dict) else {}
        status.triage_status = str(triage.get("status") or "")

    for record in reports:
        alert_id = str(record.get("alert_id") or "")
        if not alert_id:
            continue
        status = statuses.setdefault(alert_id, AlertStatus(alert_id=alert_id))
        status.report_id = str(record.get("report_id") or "")
        status.report_status = str(record.get("report_status") or "")
        status.investigation_status = str(record.get("investigation_status") or "")
        status.analysis_status = str(record.get("analysis_status") or "")

    for entry in journal:
        alert_id = str(entry.get("alert_id") or "")
        if not alert_id:
            continue
        status = statuses.setdefault(alert_id, AlertStatus(alert_id=alert_id))
        status.delivery_status = str(entry.get("status") or "")
        if entry.get("message_id") is not None:
            status.message_id = entry.get("message_id")
        ts = str(entry.get("ts") or "")
        if ts and ts >= status.last_delivery_ts:
            status.last_delivery_ts = ts

    ledger = PipelineLedger(audit_path)
    for alert_id, record in ledger.latest_states().items():
        status = statuses.setdefault(alert_id, AlertStatus(alert_id=alert_id))
        status.pipeline_state = str(record.get("state") or "")
        status.pipeline_detail = str(record.get("detail") or record.get("error") or "")

    return sorted(statuses.values(), key=lambda s: s.collected_at or "", reverse=True)


def pipeline_counters(
    audit_path: Optional[Path] = None,
    journal_path: Optional[Path] = None,
    report_index_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Operational counters derived strictly from persisted state."""
    audit = read_audit_records(audit_path)
    journal = read_journal_records(journal_path)
    reports = read_report_index(report_index_path)

    triage = [r for r in audit if r.get("record_type") == TRIAGE_RECORD_TYPE]
    notifications = [r for r in audit if r.get("record_type") == NOTIFICATION_RECORD_TYPE]
    reviews = [r for r in audit if r.get("record_type") == REVIEW_RECORD_TYPE]

    discovered = len(triage)
    captured = len(triage)

    investigations_completed = sum(
        1 for r in reports if str(r.get("investigation_status") or "") == "completed"
    )
    investigations_awaiting_review = sum(
        1 for r in reports if str(r.get("investigation_status") or "") == "needs_analyst_review"
    )
    reports_generated = len(reports)

    delivered: Dict[str, Any] = {}
    failed: Dict[str, Any] = {}
    pending: Dict[str, Any] = {}
    for entry in journal:
        alert_id = str(entry.get("alert_id") or "")
        if not alert_id:
            continue
        status = str(entry.get("status") or "")
        ts = str(entry.get("ts") or "")
        if status in DELIVERED_DELIVERY_STATUSES:
            delivered[alert_id] = entry.get("message_id") or ts
        elif status in FAILED_DELIVERY_STATUSES:
            failed[alert_id] = status
        elif status in PENDING_DELIVERY_STATUSES:
            pending[alert_id] = status

    retryable = {a: s for a, s in pending.items() if s == "failed_retryable"}
    review = {a: s for a, s in pending.items() if s == "needs_analyst_review"}
    ambiguous = {
        a: s for a, s in pending.items() if s in AMBIGUOUS_DELIVERY_STATUSES
    }

    last_poll = ""
    last_capture = ""
    for record in triage:
        ts = str(record.get("collected_at") or "")
        if ts > last_capture:
            last_capture = ts
            last_poll = ts
    last_delivery = ""
    for entry in journal:
        if str(entry.get("status") or "") in DELIVERED_DELIVERY_STATUSES:
            ts = str(entry.get("ts") or "")
            if ts > last_delivery:
                last_delivery = ts
    last_investigation = ""
    for record in reports:
        ts = str(record.get("ts") or "")
        if ts > last_investigation:
            last_investigation = ts

    # --- Workstream K: the failure / staleness / orphan counters -------------
    # Every number below is derived from the persisted journals; nothing is
    # estimated and nothing is reset.
    latest_state: Dict[str, str] = {}
    for record in audit:
        if record.get("record_type") != RECORD_TYPE:
            continue
        alert_id = str(record.get("alert_id") or "")
        if alert_id:
            latest_state[alert_id] = str(record.get("state") or "")
    evidence_failures = sum(
        1 for state in latest_state.values() if state == EVIDENCE_COLLECTION_FAILED)
    report_failures = sum(
        1 for state in latest_state.values() if state == REPORT_GENERATION_FAILED)
    kb_failures = sum(
        1 for state in latest_state.values() if state == KNOWLEDGE_BASE_PENDING)
    ambiguous_pipeline = sum(
        1 for state in latest_state.values() if state == AMBIGUOUS_DELIVERY)
    delivery_in_progress = sum(
        1 for state in latest_state.values() if state == DELIVERY_IN_PROGRESS)

    # The oldest outstanding delivery obligation and its age.
    oldest_pending = ""
    for alert_id, status in pending.items():
        for entry in journal:
            if str(entry.get("alert_id") or "") != alert_id:
                continue
            if str(entry.get("status") or "") not in PENDING_DELIVERY_STATUSES:
                continue
            ts = str(entry.get("ts") or "")
            if ts and ts > oldest_pending:
                oldest_pending = ts
    oldest_pending_age_seconds = 0
    if oldest_pending:
        oldest_pending_age_seconds = max(
            0, int(time.time() - _parse_iso_epoch(oldest_pending)))

    # A lifecycle record that is still unfinished long after it was written.
    stale_seconds = 0
    stale_lifecycle = 0
    now = time.time()
    for record in audit:
        if record.get("record_type") != RECORD_TYPE:
            continue
        if str(record.get("state") or "") not in RESUMABLE_STATES:
            continue
        age = now - _parse_iso_epoch(str(record.get("collected_at") or ""))
        if age > stale_seconds:
            stale_seconds = age
        if age > 24 * 3600:
            stale_lifecycle += 1

    # Reports without a captured alert, and delivery rows without either.
    captured_ids = {
        str(r.get("alert_id") or "") for r in audit
        if r.get("record_type") == TRIAGE_RECORD_TYPE and r.get("alert_id")
    }
    indexed_ids = {
        str(r.get("alert_id") or "") for r in reports if r.get("alert_id")
    }
    orphaned_reports = len(indexed_ids - captured_ids)
    orphaned_delivery_jobs = len({
        str(e.get("alert_id") or "") for e in journal
        if e.get("alert_id") and str(e.get("alert_id")) not in captured_ids
        and str(e.get("alert_id")) not in indexed_ids
    })

    # The last successful local-model request (a triage record carries the
    # model and its verdict).
    last_ollama = ""
    for record in triage:
        triage_block = record.get("triage") if isinstance(record.get("triage"), dict) else {}
        if str(triage_block.get("model") or ""):
            ts = str(record.get("collected_at") or "")
            if ts > last_ollama:
                last_ollama = ts

    # The last Telegram activity the journal knows about (any attempt).
    last_telegram = ""
    for entry in journal:
        if str(entry.get("channel") or "") != "telegram":
            continue
        ts = str(entry.get("ts") or "")
        if ts > last_telegram:
            last_telegram = ts

    pipeline_states = [r for r in audit if r.get("record_type") == RECORD_TYPE]
    by_state: Dict[str, int] = {}
    for record in pipeline_states:
        state = str(record.get("state") or "")
        by_state[state] = by_state.get(state, 0) + 1

    return {
        "alerts_discovered": discovered,
        "alerts_captured": captured,
        "investigations_completed": investigations_completed,
        "investigations_awaiting_review": investigations_awaiting_review,
        "investigations_ai_review_required": len(reviews),
        "reports_generated": reports_generated,
        "notifications_pending": len(pending),
        "notifications_delivered": len(delivered),
        "notifications_failed": len(failed),
        "alerts_retryable_failures": len(retryable),
        "alerts_blocked_review": len(review),
        "notifications_ambiguous": len(ambiguous),
        "notification_records": len(notifications),
        "pipeline_state_records": len(pipeline_states),
        "pipeline_states": by_state,
        "evidence_failures": evidence_failures,
        "report_failures": report_failures,
        "kb_failures": kb_failures,
        "ambiguous_pipeline": ambiguous_pipeline,
        "delivery_in_progress": delivery_in_progress,
        "oldest_pending_age_seconds": oldest_pending_age_seconds,
        "stale_lifecycle_records": stale_lifecycle,
        "orphaned_reports": orphaned_reports,
        "orphaned_delivery_jobs": orphaned_delivery_jobs,
        "last_capture_utc": last_capture,
        "last_poll_utc": last_poll or last_capture,
        "last_investigation_utc": last_investigation,
        "last_delivery_utc": last_delivery,
        "last_ollama_request_utc": last_ollama,
        "last_telegram_attempt_utc": last_telegram,
        "last_kb_write_utc": last_investigation,
        "last_reconciliation_utc": _utc_now(),
        "delivered_message_ids": sorted(
            {str(v) for v in delivered.values() if v not in (None, "")}
        ),
    }


def stranded_alerts(
    audit_path: Optional[Path] = None,
    journal_path: Optional[Path] = None,
    report_index_path: Optional[Path] = None,
) -> List[AlertStatus]:
    """Alerts that were captured but never reported and never notified."""
    return [s for s in reconcile(audit_path, journal_path, report_index_path) if s.stranded]


def undelivered_alerts(
    audit_path: Optional[Path] = None,
    journal_path: Optional[Path] = None,
    report_index_path: Optional[Path] = None,
) -> List[AlertStatus]:
    """Alerts that are captured but not confirmed as delivered."""
    out = []
    for status in reconcile(audit_path, journal_path, report_index_path):
        if status.captured and status.delivery_status not in DELIVERED_DELIVERY_STATUSES:
            out.append(status)
    return out


def default_state_paths(state_dir: Optional[Path] = None) -> Dict[str, Path]:
    """Conventional durable-state paths for a given state directory."""
    base = Path(state_dir) if state_dir else Path(__file__).resolve().parent
    return {
        "audit": base / "audit.jsonl",
        "journal": base / "notify.delivery.jsonl",
        "report_index": base / "reports" / "report.index.jsonl",
        "state": base / "audit.state.json",
    }


__all__ = [
    "AlertStatus", "AMBIGUOUS_DELIVERY", "CAPTURED", "DELIVERED_DELIVERY_STATUSES",
    "DELIVERY_BLOCKED_REVIEW", "DELIVERY_FAILED", "DELIVERY_IN_PROGRESS",
    "DELIVERY_PENDING", "DELIVERY_RETRYING", "DISCOVERED",
    "EVIDENCE_COLLECTION_FAILED", "EVIDENCE_PENDING", "FAILED_DELIVERY_STATUSES",
    "FINAL_STATES", "INVESTIGATION_COMPLETED", "INVESTIGATION_INCONCLUSIVE",
    "INVESTIGATION_RUNNING", "KNOWLEDGE_BASE_PENDING", "KNOWLEDGE_BASE_SAVED",
    "NEVER_RETRY_STATES", "PENDING_DELIVERY_STATUSES", "PIPELINE_STATES",
    "PipelineEvent", "PipelineLedger", "QUEUED", "RECORD_TYPE", "REPORTS_READY",
    "REPORT_GENERATION_FAILED", "RESUMABLE_STATES", "TELEGRAM_SENT",
    "backoff_seconds", "default_state_paths", "next_attempt_utc",
    "pipeline_counters", "read_audit_records", "read_journal_records",
    "read_report_index", "reconcile", "stranded_alerts", "undelivered_alerts",
]
