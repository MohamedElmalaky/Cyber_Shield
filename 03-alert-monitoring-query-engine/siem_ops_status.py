#!/usr/bin/env python
"""Read-only operational status for the Cyber Shield alert pipeline.

Complements siem_status.ps1 (process/service health) with the metrics an
operator needs to answer "is the alert -> investigation -> report ->
notification chain actually flowing?" — discovery, queue, outcomes.

Prints: watermark/cursor, record counts, last discovered alert, last
notification outcome per recipient/channel (from the journal), retryable
backlog, last report and last investigation outcome. No secrets are read or
printed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

APP = Path(__file__).resolve().parent

# Rule-health vocabulary (single source of truth used by the pure classifier
# below and by the printed report):
#   HEALTHY                     — executed, no failures in the window
#   HEALTHY_WITH_TRANSIENT_GAPS — executed, failures are only "execution gap"
#                                 look-behind notices (self-healing, documented)
#   TRANSIENT_ISOLATED_FAILURE  — rare non-gap failure(s) whose LATEST execution
#                                 succeeded: the rule recovered by itself
#                                 (e.g. one clock-skew negative-duration error)
#   FAILING_PERSISTENT          — failures that are not gaps and the rule is
#                                 still failing (or has never succeeded)
#   NOT_EXECUTED                — no execution records in the window
RULE_HEALTH_VOCABULARY = (
    "HEALTHY",
    "HEALTHY_WITH_TRANSIENT_GAPS",
    "TRANSIENT_ISOLATED_FAILURE",
    "FAILING_PERSISTENT",
    "NOT_EXECUTED",
)


def _iter_jsonl(path: Path):
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def derive_alert_lifecycle(
    triage_seen: bool,
    report_seen: bool,
    statuses: Optional[List[str]] = None,
) -> str:
    """Map recorded journals/audit events onto the alert lifecycle states.

    Sources (all read-only): audit.jsonl ``siem_alert_triage`` records
    (discovery+triage performed), reports/report.index.jsonl rows (report
    generated), and notify.delivery.jsonl per-row statuses for this alert.

    State vocabulary and their meaning (read in precedence order):
      DELIVERED            — any accepted send exists for this alert (status
                             ``sent``; ``skipped_already_delivered`` implies an
                             earlier successful send, so later skip rows for
                             other recipients never mask the delivery).
      NEEDS_ANALYST_REVIEW — a permanent failure or a round-6 delivery-gate
                             hold (``failed_permanent`` /
                             ``needs_analyst_review``) without an accepted
                             send; analyst review required, no message sent.
      RETRY_WAIT           — latest attempt failed retryably; bounded retries
                             remain safe.
      JOURNALED_NONPROD    — only dry-run/non-deliverable attempts recorded
                             (production gate was not open at attempt time).
      NOTIFICATION_READY   — triage record and a completed report exist; no
                             delivery attempt recorded.
      TRIAGED              — audit triage record exists; no report indexed yet.
      UNRECORDED           — no durable record for this alert identity.
    """
    statuses = set(statuses or [])
    if "sent" in statuses:
        return "DELIVERED"
    if "skipped_already_delivered" in statuses:
        return "DELIVERED"
    if "failed_permanent" in statuses or "needs_analyst_review" in statuses:
        return "NEEDS_ANALYST_REVIEW"
    if "failed_retryable" in statuses:
        return "RETRY_WAIT"
    if statuses & {"dry_run", "skipped_channel_disabled", "skipped_not_configured",
                   "skipped_below_threshold", "skipped_recipient_disabled",
                   "skipped_no_contact"}:
        return "JOURNALED_NONPROD"
    if not triage_seen:
        return "UNRECORDED"
    if report_seen:
        return "NOTIFICATION_READY"
    return "TRIAGED"


# --------------------------------------------------------------------------- #
# Rule execution health (native-Elastic support: read-only --rule-health view)
# --------------------------------------------------------------------------- #

# The self-healing "execution gap" error Elastic writes when a look-behind
# window was not fully covered (e.g. after a machine suspend). Documented in
# OPERATIONS.md; it is transient and never indicates a broken rule.
_GAP_ERROR_PATTERN = "were not queried"


def classify_rule_execution_health(
    success: int,
    failure: int,
    alerts: int,
    gap_failures: int = 0,
    latest_outcome: Optional[str] = None,
) -> str:
    """Pure mapping of execution counters to one rule-health label.

    ``alerts`` is deliberately NOT part of the outcome: a rule that executes
    successfully and generates zero detections is still HEALTHY — zero alert
    volume is not an execution failure and must never be reported as one.
    ``gap_failures`` counts the subset of ``failure`` executions whose error
    is a documented transient look-behind gap notice; only failures outside
    that subset indicate a problem. When the gap subset is unknown the caller
    passes ``gap_failures=0`` and any failure marks the rule.

    ``latest_outcome`` is the ``event.outcome`` of the rule's MOST RECENT
    execution document ("success"/"failure"/None). It is the self-recovery
    evidence: rare non-gap failures followed by successful executions are an
    isolated transient event (documented live case: one negative-duration
    clock-skew error on 2026-10-31, all later executions succeeded), NOT a
    persistent failure. When the latest outcome is unknown (None) the
    classification stays conservative (FAILING_PERSISTENT).
    """
    success = int(success or 0)
    failure = int(failure or 0)
    gap_failures = int(gap_failures or 0)
    gap_failures = max(0, min(gap_failures, failure))
    if success == 0 and failure == 0:
        return "NOT_EXECUTED"
    if failure == 0:
        return "HEALTHY"
    if success == 0:
        return "FAILING_PERSISTENT"
    non_gap_failures = failure - gap_failures
    if non_gap_failures <= 0:
        return "HEALTHY_WITH_TRANSIENT_GAPS"
    if str(latest_outcome or "").strip().lower() == "success":
        return "TRANSIENT_ISOLATED_FAILURE"
    return "FAILING_PERSISTENT"


def _es_ssl_context() -> ssl.SSLContext:
    """TLS context for the read-only ES status query — always verified."""
    ca_path = (
        os.environ.get("ES_HTTP_CA_PATH")
        or os.environ.get("ES_CA_FILE")
        or str(Path.home() / ".cybershield" / "es_http_ca.crt")
    )
    if ca_path and Path(ca_path).is_file():
        return ssl.create_default_context(cafile=ca_path)
    return ssl.create_default_context()


def fetch_rule_health_14d(
    es_base: str = "",
    es_user: str = "",
    es_password: str = "",
    days: int = 14,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Aggregate per-rule execution outcomes from the ES event log (read-only).

    Returns ``(data, None)`` on success or ``(None, reason)`` when the query
    cannot run (missing credentials, unreachable stack, schema change). The
    reason is user-facing text; no secrets are echoed.
    """
    es_base = (es_base or os.environ.get("ES_URL") or "https://localhost:9200").rstrip("/")
    es_user = es_user or os.environ.get("ES_USER") or "elastic"
    es_password = es_password or os.environ.get("ES_PASSWORD") or os.environ.get("KIBANA_PASSWORD") or ""
    if not es_password:
        return None, (
            "no Elasticsearch credential in this process — bridge it first with "
            "$env:KIBANA_PASSWORD = [Environment]::GetEnvironmentVariable('KIBANA_PASSWORD','User')"
        )
    token = base64.b64encode(f"{es_user}:{es_password}".encode("utf-8")).decode("ascii")
    headers = {
        "Authorization": f"Basic {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    body = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"event.provider": "alerting"}},
                    {"range": {"@timestamp": {"gte": f"now-{int(days)}d"}}},
                ]
            }
        },
        "aggs": {
            "by_rule": {
                "composite": {
                    "size": 1000,
                    # Aggregate by rule UUID ONLY: a renamed rule (live case:
                    # "Entra ID Federated Identity Credential Issuer Modified"
                    # renamed to "…Credential Modified" on 2026-10-27) must stay
                    # ONE rule, not two name buckets.
                    "sources": [
                        {"rule_uuid": {"terms": {"field": "rule.uuid"}}},
                    ],
                },
                "aggs": {
                    "outcomes": {"terms": {"field": "event.outcome", "size": 5}},
                    "gap_failures": {
                        "filter": {
                            "bool": {
                                "should": [
                                    {"match_phrase": {"error.message": _GAP_ERROR_PATTERN}},
                                    {"match_phrase": {"message": _GAP_ERROR_PATTERN}},
                                ],
                                "minimum_should_match": 1,
                            }
                        }
                    },
                    "alerts_new": {
                        "max": {"field": "kibana.alert.rule.execution.metrics.alert_counts.new"}
                    },
                    "last_ts": {"max": {"field": "@timestamp"}},
                    "latest": {
                        "top_hits": {
                            "size": 1,
                            "_source": [
                                "event.outcome",
                                "rule.name",
                                "rule.category",
                                "error.message",
                                "message",
                            ],
                            "sort": [{"@timestamp": {"order": "desc"}}],
                        }
                    },
                },
            }
        },
    }
    rows: List[Dict[str, Any]] = []
    after: Any = None
    try:
        for _pass in range(3):  # bounded composite pagination
            if after:
                body["aggs"]["by_rule"]["composite"]["after"] = after
            request = urllib.request.Request(
                f"{es_base}/.kibana-event-log*/_search?expand_wildcards=hidden,open",
                data=json.dumps(body).encode("utf-8"),
                method="POST",
                headers=headers,
            )
            with urllib.request.urlopen(request, timeout=45, context=_es_ssl_context()) as response:
                parsed = json.loads(response.read().decode("utf-8"))
            agg = (parsed or {}).get("aggregations", {}).get("by_rule", {})
            for bucket in agg.get("buckets", []):
                key = bucket.get("key", {})
                outcomes = {s.get("key"): s.get("doc_count") for s in bucket.get("outcomes", {}).get("buckets", [])}
                latest_hits = (
                    bucket.get("latest", {}).get("hits", {}).get("hits", [])
                )
                latest_source = (latest_hits[0].get("_source", {}) or {}) if latest_hits else {}

                def _src(dotted: str, *path: str) -> Any:
                    """Raw event-log _source is a NESTED object (j403); the dotted
                    form also appears in some API responses — support both."""
                    value = latest_source.get(dotted)
                    if value is not None:
                        return value
                    node: Any = latest_source
                    for part in path:
                        if not isinstance(node, dict):
                            return None
                        node = node.get(part)
                    return node

                error_value = _src("error.message", "error", "message")
                last_error = (
                    error_value.get("message")
                    if isinstance(error_value, dict)
                    else error_value
                ) or _src("message") or ""
                rows.append(
                    {
                        "rule_uuid": key.get("rule_uuid"),
                        "rule_name": _src("rule.name", "rule", "name") or "",
                        "rule_category": _src("rule.category", "rule", "category") or "",
                        "success": int(outcomes.get("success", 0)),
                        "failure": int(outcomes.get("failure", 0)),
                        "gap_failures": int(bucket.get("gap_failures", {}).get("doc_count", 0)),
                        "alerts_last_window": bucket.get("alerts_new", {}).get("value") or 0,
                        "last_execution_ts_ms": bucket.get("last_ts", {}).get("value"),
                        "latest_outcome": _src("event.outcome", "event", "outcome"),
                        "last_error_message": str(last_error)[:220],
                    }
                )
            after = agg.get("after_key")
            if not rows or not after:
                break
    except urllib.error.HTTPError as exc:
        return None, f"Elasticsearch replied HTTP {exc.code} while reading rule executions"
    except Exception as exc:  # noqa: BLE001 - status tool must degrade gracefully
        return None, f"could not reach Elasticsearch ({type(exc).__name__})"
    return {"days": days, "rules": rows}, None


def print_rule_health() -> int:
    """Print the per-rule execution health report. Read-only; degrades gracefully."""
    data, reason = fetch_rule_health_14d()
    print("\n=== Rule execution health (--rule-health, last 14 days) ===")
    if data is None:
        print("unavailable:", reason)
        print("(graceful degradation: pipeline statuses above are still valid)")
        return 0
    rules = data.get("rules") or []
    health: Counter = Counter()
    category_health: Dict[str, Counter] = {}
    failing_persistent: List[Dict[str, Any]] = []
    zero_detection_healthy = 0
    for row in rules:
        label = classify_rule_execution_health(
            row.get("success"),
            row.get("failure"),
            row.get("alerts_last_window"),
            row.get("gap_failures"),
            row.get("latest_outcome"),
        )
        row["health"] = label
        health[label] += 1
        category = str(row.get("rule_category") or "other")
        category_health.setdefault(category, Counter())[label] += 1
        if label == "FAILING_PERSISTENT":
            failing_persistent.append(row)
        elif label == "HEALTHY" and not row.get("alerts_last_window"):
            zero_detection_healthy += 1
    print("rules executed in window:", len(rules))
    print("health counts:", dict(health))
    for category, counts in sorted(category_health.items()):
        print(f"  {category}: {dict(counts)}")
    print(f"healthy rules with zero detections in window: {zero_detection_healthy}"
          " (executed OK — zero detections is not an execution failure)")
    print("rules never executed in window: not shown (enable to schedule; see inventory report)")
    transient_isolated = [row for row in rules if row.get("health") == "TRANSIENT_ISOLATED_FAILURE"]
    if transient_isolated:
        print("TRANSIENT_ISOLATED_FAILURE rules (recovered by themselves; monitor only):")
        for row in transient_isolated[:20]:
            print(
                f"  - {row.get('rule_name')} ({row.get('rule_category')}) | "
                f"success={row.get('success')} failure={row.get('failure')}"
                f" (gap={row.get('gap_failures')}) | latest outcome={row.get('latest_outcome')}"
                " | isolated failure detail: see inventory CSV diagnosis column"
            )
    if failing_persistent:
        print("FAILING_PERSISTENT rules needing operator attention:")
        for row in failing_persistent[:20]:
            suffix = f" | last error: {row['last_error_message']}" if row.get("last_error_message") else ""
            print(
                f"  - {row.get('rule_name')} ({row.get('rule_category')}) | "
                f"success={row.get('success')} failure={row.get('failure')}"
                f" (gap={row.get('gap_failures')}){suffix}"
            )
    else:
        print("FAILING_PERSISTENT rules: none (all failures are transient gaps or absent)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="siem_ops_status.py",
        description="Read-only operational status for the Cyber Shield alert pipeline.",
    )
    parser.add_argument(
        "--rule-health",
        action="store_true",
        help="also print per-rule Elastic execution health (read-only ES event-log query)",
    )
    args = parser.parse_args()

    state_path = APP / "audit.state.json"
    audit_path = APP / "audit.jsonl"
    journal_path = APP / "notify.delivery.jsonl"
    index_path = APP / "reports" / "report.index.jsonl"

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception:
        state = {}

    print("=== Watermark / cursor (audit.state.json) ===")
    print("cursor:", json.dumps(state.get("cursor")))
    stats = state.get("stats") or {}
    print("stats:", json.dumps(stats))
    processed = state.get("processed_alert_ids") or []
    print("processed_alert_ids:", len(processed))

    ai_queue = state.get("ai_queue") or {}
    if ai_queue:
        queue_status: Counter = Counter(str(entry.get("status") or "?") for entry in ai_queue.values())
        print("ai_queue (durable AI-investigation retry state):", dict(queue_status))
        for alert_id, entry in sorted(ai_queue.items()):
            print(
                f"  {alert_id[:16]}… status={entry.get('status')} attempts={entry.get('attempts')}"
                f" next={entry.get('next_attempt_utc')} last_error={str(entry.get('last_error'))[:90]}"
            )
    else:
        print("ai_queue: empty (no alerts awaiting AI investigation)")

    print("\n=== Audit journal (audit.jsonl) ===")
    counts: Counter = Counter()
    last_triage = None
    last_notification = None
    triage_alerts: set = set()
    for rec in _iter_jsonl(audit_path) or []:
        counts[str(rec.get("record_type") or "unknown")] += 1
        if rec.get("record_type") == "siem_alert_triage":
            triage_alerts.add(str(rec.get("alert_id") or ""))
            last_triage = rec
        elif rec.get("record_type") == "siem_alert_notification":
            last_notification = rec
    print("record counts:", dict(counts))
    if last_triage:
        print(
            "last discovered alert:",
            str(last_triage.get("alert_timestamp")),
            "| rule:", str((last_triage.get("rule") or {}).get("name"))[:60],
            "| severity:", str((last_triage.get("rule") or {}).get("severity")),
        )
        print("  alert_id:", str(last_triage.get("alert_id"))[:16], "…")
    if last_notification:
        notif = last_notification.get("notification") or {}
        print(
            "last notification:", str(last_notification.get("alert_timestamp")),
            "| mode:", notif.get("mode"),
            "| report:", notif.get("report_id"),
            "| counts:", json.dumps(notif.get("counts")),
        )
        pipeline = last_notification.get("pipeline") or {}
        if pipeline:
            print(
                "  pipeline: evidence=", pipeline.get("evidence_status"),
                "| events=", pipeline.get("source_events_returned"),
                "| findings=", (pipeline.get("confirmed_findings") or 0) + (pipeline.get("suspicious_indicators") or 0),
                "| step_s=", pipeline.get("report_step_seconds"),
            )
        else:
            print("  pipeline: (pre-metrics notification record)")

    print("\n=== Notification journal ===")
    status_counts: Counter = Counter()
    latest_per_key: dict = {}
    latest_status_per_alert: dict = {}
    alert_last_seen: dict = {}
    journal_seq = 0
    for row in _iter_jsonl(journal_path) or []:
        journal_seq += 1
        status_counts[str(row.get("status") or "?")] += 1
        key = row.get("idempotency_key")
        if key:
            latest_per_key[key] = str(row.get("status") or "?")
        aid = str(row.get("alert_id") or "")
        if aid:
            latest_status_per_alert.setdefault(aid, []).append(str(row.get("status") or "?"))
            alert_last_seen[aid] = journal_seq
    latest_counts = Counter(latest_per_key.values())
    print("attempt records:", dict(status_counts))
    print("latest per idempotency key:", dict(latest_counts))
    failed_retryable = latest_counts.get("failed_retryable", 0)
    print("retryable backlog (awaiting replay):", failed_retryable)

    print("\n=== Incident reports ===")
    rows = list(_iter_jsonl(index_path) or [])
    print("reports indexed:", len(rows))
    report_alerts: set = set()
    for index_row in rows:
        aid = str(index_row.get("alert_id") or "")
        if aid:
            report_alerts.add(aid)
    if rows:
        last = rows[-1]
        print(
            "last report:", last.get("report_id"),
            "| analysis:", last.get("analysis_status"),
            "| report:", last.get("report_status"),
            "| investigation:", last.get("investigation_status"),
        )

    print("\n=== Alert lifecycle (derived from the durable records) ===")
    lifecycle: dict = {}
    known_alerts = set(triage_alerts) | set(report_alerts) | set(latest_status_per_alert)
    for aid in known_alerts:
        lifecycle[aid] = derive_alert_lifecycle(
            aid in triage_alerts,
            aid in report_alerts,
            latest_status_per_alert.get(aid) or [],
        )
    state_counts = Counter(lifecycle.values())
    print("state counts:", dict(state_counts))
    if lifecycle:
        recent = sorted(lifecycle.items(), key=lambda kv: alert_last_seen.get(kv[0], -1), reverse=True)
        for aid, state in recent[:8]:
            print(f"  {aid[:16]}\u2026 state={state}")
    print("(lifecycle map: DELIVERED / RETRY_WAIT / NEEDS_ANALYST_REVIEW / JOURNALED_NONPROD / NOTIFICATION_READY / TRIAGED / UNRECORDED)")

    if args.rule_health:
        print_rule_health()

    print("\n=== Queue model ===")
    print("in-flight: none persistent (poller processes one alert per audited hit)")
    print("permanent failures: see audit.jsonl 'siem_alert_notification' records with counts.error")
    print("operator next step: siem_status.ps1 (processes/health) + this file (journey)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
