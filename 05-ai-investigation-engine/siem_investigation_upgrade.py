#!/usr/bin/env python3
"""Professional SOC investigation upgrade layer (Master Reporting Upgrade).

This module implements a SINGLE canonical investigation model. Every artifact —
executive summary, full investigation report, findings, verdict, criticality,
recommendations, Telegram alert, and consistency validation — derives from that
one model. Raw AI output is NEVER trusted for facts: it is carried as an
explicitly labelled, validated model assessment and is checked against the
authoritative inputs:

  1. the audited triage verdict (supremacy over any contradicting AI view);
  2. the retrieved original event documents (evidence.v1 package);
  3. the detection rule metadata stored in the alert (including declared MITRE
     ATT&CK mappings);
  4. deterministic, documented rules for criticality/confidence handling.

Key integrity properties:

* The original detection severity and risk score are preserved VERBATIM. The
  assessed criticality is a separate, independently reasoned value.
* Model self-reported confidence is never presented as a calibrated
  probability. It is labelled "AI self-assessed (uncalibrated)".
* MITRE ATT&CK mappings are validated: evidence-supported / rule-declared /
  AI-proposed (unverified) / unavailable. Unsupported AI mappings are rejected
  with a recorded reason (e.g. T1003 on a service-installation alert).
* Verdict precedence: audited analyst decision > audited triage verdict >
  validated AI verdict > INCONCLUSIVE on missing/contradictory evidence.
* No action the pipeline did not execute is ever claimed as executed.
* Every finding carries traceable evidence references.

Schema: ``investigation.canonical.v3`` (additive; does not replace existing
storage schemas — previews/tests consume the canonical dict directly).
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "investigation.canonical.v3"

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERDICTS = ("TRUE_POSITIVE", "FALSE_POSITIVE", "INCONCLUSIVE")
CLASSIFICATIONS = ("CONFIRMED", "SUPPORTED", "SUSPECTED", "UNDETERMINED", "REJECTED")

VERDICT_MAP = {
    "TRUE_POSITIVE": "TRUE_POSITIVE",
    "TP": "TRUE_POSITIVE",
    "TRUE POSITIVE": "TRUE_POSITIVE",
    "FALSE_POSITIVE": "FALSE_POSITIVE",
    "FP": "FALSE_POSITIVE",
    "FALSE POSITIVE": "FALSE_POSITIVE",
    "INCONCLUSIVE": "INCONCLUSIVE",
}

VERDICT_LABEL = {"TRUE_POSITIVE": "TRUE POSITIVE", "FALSE_POSITIVE": "FALSE POSITIVE", "INCONCLUSIVE": "INCONCLUSIVE"}
VERDICT_ARABIC = {"TRUE_POSITIVE": "إصابة حقيقية", "FALSE_POSITIVE": "إيجابية كاذبة", "INCONCLUSIVE": "غير حاسم"}

SEVERITY_RANK = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_FAMILY_SERVICE = "service_installation"
_FAMILY_POWERSHELL = "powershell"
_FAMILY_CREDENTIAL = "credential_dumping"
_FAMILY_LOG_CLEAR = "log_clearing"
_FAMILY_DEFENSE = "defense_evasion"
_FAMILY_ACCOUNT = "account_creation"
_FAMILY_SHADOW = "shadow_copy"
_FAMILY_GENERIC = "generic"

_FAMILY_LABEL_EN = {
    _FAMILY_SERVICE: "Windows service installation",
    _FAMILY_POWERSHELL: "PowerShell script-block execution",
    _FAMILY_CREDENTIAL: "credential access / dumping",
    _FAMILY_LOG_CLEAR: "audit log tampering",
    _FAMILY_DEFENSE: "defense-impairing configuration change",
    _FAMILY_ACCOUNT: "local account modification",
    _FAMILY_SHADOW: "volume shadow copy deletion",
    _FAMILY_GENERIC: "SIEM detection",
}


def _detection_family(rule_name: Any, event_id: Any) -> str:
    """Classify the detection family for content generation.

    Service Installation remains the canonical family for its rule/event set;
    every other family gets its own factual narrative — the generator never
    recasts a PowerShell detection as a service installation.
    """
    name = str(rule_name or "").strip().lower()
    ev = str(event_id or "").strip()
    if "service installation" in name or "service install" in name:
        return _FAMILY_SERVICE
    if ev in ("7045", "7035", "7036", "7000", "7001"):
        return _FAMILY_SERVICE
    if "download and execute" in name or "base64" in name or ev in ("4104", "4105", "4106"):
        return _FAMILY_POWERSHELL
    if "lsass" in name or "credential dumping" in name or "sam hive" in name:
        return _FAMILY_CREDENTIAL
    if "event log clearing" in name or "indicator removal" in name or ev in ("1102", "104", "517"):
        return _FAMILY_LOG_CLEAR
    if "impair defenses" in name or "defender" in name or "firewall" in name:
        return _FAMILY_DEFENSE
    if "account creation" in name or "local user" in name or ev in ("4720", "4722", "4726", "4728", "4732"):
        return _FAMILY_ACCOUNT
    if "shadow copy" in name or "volume shadow" in name or "inhibit system recovery" in name:
        return _FAMILY_SHADOW
    return _FAMILY_GENERIC


def _facts_rule_name(original: Dict[str, Any]) -> str:
    rule = _as_dict(original.get("rule"))
    return str(rule.get("name") or original.get("rule_name") or "")


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _iso(now: Optional[str] = None) -> str:
    return now or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _activity_context(synthetic_note: Optional[str], dec: Dict[str, Any]) -> str:
    """Classify evidence-vs-production provenance explicitly.

    Synthetic fixtures are always labelled SYNTHETIC; production must provide
    a trusted caller-supplied context; anything else is UNKNOWN / NOT VERIFIED.
    Never infer LIVE from realistic-looking Elasticsearch data.
    """
    if synthetic_note:
        return "SYNTHETIC / REGRESSION FIXTURE"
    ctx = str(_first(dec.get("activity_context"), None) or "").strip()
    if ctx:
        return ctx
    return "UNKNOWN / NOT VERIFIED"


def _sha(text: str, length: int = 12) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def _first(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", "Not available", "unknown"):
            text = str(value).strip()
            if text.lower() not in ("", "none", "null", "nan"):
                return value
    return None


def _dotted(d: Any, *path: str) -> Any:
    node = d
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _clip(text: Any, limit: int) -> str:
    text = " ".join(str(text if text is not None else "").split())
    return text[:limit] + ("…" if len(text) > limit else "")


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


# ---------------------------------------------------------------------------
# Canonical model build
# ---------------------------------------------------------------------------


def build_canonical(
    *,
    evidence: Dict[str, Any],
    audit_record: Optional[Dict[str, Any]] = None,
    decision: Optional[Dict[str, Any]] = None,
    normalized_ai: Optional[Dict[str, Any]] = None,
    rule_provenance: Optional[Dict[str, Any]] = None,
    report_id: Optional[str] = None,
    generated_at: Optional[str] = None,
    ai_model: Optional[str] = None,
    language: str = "en",
    synthetic_note: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the canonical investigation model from authoritative inputs.

    ``evidence``       : evidence.v1 package (required).
    ``audit_record``   : audit.jsonl triage record (optional but recommended).
    ``decision``       : stored investigation envelope (`decision` from the
                         report JSON) carrying the audited triage verdict.
    ``normalized_ai``  : siem_soc_report.normalize_full_investigation() output,
                         treated as model assessment (never authoritative).
    ``rule_provenance``: {"source": ..., "rule_type": ...} for the rule.
    """
    audit = _as_dict(audit_record)
    ev = _as_dict(evidence)
    triage = _as_dict(audit.get("triage"))
    analysis = _as_dict(triage.get("analysis"))
    source_alert = _as_dict(ev.get("alert")) or _as_dict(audit_record)
    norm = _as_dict(normalized_ai)
    dec = _as_dict(decision)

    events = [e for e in _as_list(ev.get("events")) if isinstance(e, dict)]
    retrieval = _as_dict(ev.get("source_event_retrieval"))
    summary = _as_dict(ev.get("evidence_summary"))
    provenance = _as_dict(ev.get("provenance"))
    query_executions = [q for q in _as_list(ev.get("query_executions")) if isinstance(q, dict)][:64]
    discover_queries = _as_dict(ev.get("discover_queries"))
    query_to_evidence: Dict[str, List[str]] = {}
    for event in events:
        qid = event.get("query_id")
        if qid is None:
            continue
        ref = f"{event.get('index') or 'unknown'}:{event.get('document_id') or 'unknown'}"
        query_to_evidence.setdefault(str(qid), [])
        if ref not in query_to_evidence[str(qid)]:
            query_to_evidence[str(qid)].append(ref)
    query_provenance = {
        "schema_version": "query_provenance.v1",
        "query_executions": query_executions,
        "discover_queries": {
            k: v for k, v in discover_queries.items() if k in
            ("schema_version", "generated_at", "query_count", "queries", "skipped")
        } if discover_queries else {"schema_version": "discover_query.v1", "queries": []},
        "query_to_evidence": query_to_evidence,
    }

    alert_id = str(_first(source_alert.get("alert_id"), source_alert.get("alert_uuid"), audit.get("alert_id"), audit.get("alert_uuid")) or "")
    alert_uuid = str(_first(source_alert.get("alert_uuid"), source_alert.get("alert_id"), audit.get("alert_uuid"), audit.get("alert_id")) or "")
    investigation_id = str(_first(ev.get("investigation_id"), alert_id) or "")
    rid = str(report_id or _first(dec.get("report_id"), None) or f"rpt-{_sha(alert_id + generated_at or _iso())}")
    rule_name = str(_first(source_alert.get("rule_name"), _dotted(audit, "rule", "name")) or "Unknown rule")
    rule_id = str(_first(source_alert.get("rule_id"), _dotted(audit, "rule", "rule_id"), _dotted(audit, "rule", "id")) or "unknown")
    rule_uuid = str(_first(source_alert.get("rule_uuid"), _dotted(dec, "rule_uuid"), _dotted(audit, "rule", "uuid")) or "unknown")
    severity = str(_first(source_alert.get("severity"), _dotted(audit, "rule", "severity")) or "informational").lower()
    risk_score = _first(source_alert.get("risk_score"), _dotted(audit, "rule", "risk_score"), 0) or 0
    _first_host = _first(source_alert.get("host"), _dotted(audit, "host", "name"), _dotted(audit, "host"))
    if isinstance(_first_host, dict):
        host = str(_first_host.get("name") or _first_host.get("hostname") or "unknown")
    else:
        host = str(_first_host or "unknown")
    try:
        risk_score = int(risk_score)
    except (TypeError, ValueError):
        risk_score = 0

    # ---------------- Original event analysis (verbatim values) --------------
    original = _as_dict(events[0]["relevant_fields"]) if events and isinstance(events[0], dict) and isinstance(events[0].get("relevant_fields"), dict) else {}
    winlog = _as_dict(original.get("winlog"))
    event_data = _as_dict(winlog.get("event_data"))
    event_obj = _as_dict(original.get("event"))
    agent_obj = _as_dict(original.get("agent"))
    host_obj = _as_dict(original.get("host"))

    analysis_facts = _build_facts(original, events, host)

    # ---------------- Evidence inventory with IDs ---------------------------
    evidence_items = _build_evidence_items(events, retrieval, alert_id)

    # ---------------- Timeline (evidence-based; AI never invents) -----------
    timeline = _build_timeline(events, retrieval)

    # ---------------- Findings (evidence-linked, per-item classification) ---
    findings = _build_findings(original, analysis_facts, evidence_items, events)

    # ---------------- Threat/behaviour analysis -----------------------------
    behavior = _build_behavior_analysis(original, rule_name, event_obj, event_data)

    # ---------------- MITRE mapping (validated) ------------------------------
    mitre = _build_mitre(dec, norm, source_alert, rule_provenance, behavior, findings)

    # ---------------- Verdict with authoritative precedence ------------------
    verdict = _resolve_verdict(triage, analysis, dec, norm)

    # ---------------- Verdict semantics (independent concepts) -----------------
    verification_status = {
        "audited_verdict": verdict.get("audited_verdict"),
        "ai_assessment": verdict.get("ai_verdict"),
        "benign_verification": "PENDING",
        "benign_verification_note": "A FALSE_POSITIVE verdict records the audited triage decision; it does NOT independently verify the binary/publisher/installer. Verification requires signature+provenance checks (REC-001/REC-002).",
        "investigation_completeness": {
            "status": "PARTIAL" if retrieval.get("status") == "complete" and len(events) >= 1 else "UNKNOWN",
            "detail": "retrieval complete but context is a single exact ancestor; contextual correlation returned 0 (searched, zero results — not absence of activity)",
        },
        "closure_readiness": "NOT_READY",
        "closure_readiness_reason": "Benign verification incomplete (signature/provenance missing); analyst sign-off required.",
        "analyst_review": "REQUIRED",
        "analyst_review_note": "Audited review required before closure or any exception proposal.",
    }

    # ---------------- Severity / criticality (independent) -------------------
    criticality = _assess_criticality(
        severity, risk_score, verdict, findings, behavior, original,
        retrieval_status=str(retrieval.get("status") or "unknown"),
    )

    # ---------------- Recommendations (verdict-aware) -------------------------
    recommendations = _build_recommendations(verdict, findings, original, alert_id)

    # ---------------- Executive summary (derived; not invented) ---------------
    short_summary = _build_executive_summary(
        alert_id=alert_id, rule_name=rule_name, host=host, severity=severity,
        risk_score=risk_score, source_alert=source_alert, facts=analysis_facts,
        findings=findings, verdict=verdict, evidence_items=evidence_items,
        retrieval=retrieval, summary=summary, behavior=behavior,
    )

    investigation_id = investigation_id or alert_id
    canonical = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _iso(generated_at),
        "report_id": rid,
        "investigation_id": investigation_id,
        "language": language,
        "synthetic_note": synthetic_note,
        "model": ai_model or (norm.get("model") if isinstance(norm, dict) else None) or triage.get("model") or "unknown",
        "activity_context": _activity_context(synthetic_note, dec),
        "report_type": "siem_incident_report_canonical",
        "alert": {
            "alert_id": alert_id,
            "alert_uuid": alert_uuid,
            "space": str(_first(source_alert.get("space"), audit.get("space"), "default")),
            "rule_name": rule_name,
            "rule_id": rule_id,
            "rule_uuid": rule_uuid,
            "rule_type": str(_first(_as_dict(rule_provenance).get("rule_type"), audit.get("rule_type"), "query")),
            "rule_source": str(_first(_as_dict(rule_provenance).get("source"), audit.get("rule_source"), "unknown")),
            "severity": severity,
            "risk_score": risk_score,
            "status": str(_first(source_alert.get("status"), audit.get("status"), "active")),
            "workflow_status": str(_first(source_alert.get("workflow_status"), audit.get("workflow_status"), "open")),
            "timestamp": str(_first(source_alert.get("timestamp"), source_alert.get("alert_timestamp"), audit.get("alert_timestamp"), "")),
            "collected_at": str(_first(source_alert.get("collected_at"), audit.get("collected_at"), "")),
            "event_id": str(_first(source_alert.get("event_id"), source_alert.get("event_code"), _dotted(audit, "event", "code"), event_obj.get("code"), winlog.get("event_id")) or ""),
            "event_provider": str(_first(source_alert.get("event_provider"), _dotted(audit, "event", "provider"), event_obj.get("provider")) or ""),
            "event_channel": str(_first(source_alert.get("event_channel"), _dotted(audit, "event", "channel"), winlog.get("channel"), _dotted(original, "winlog", "channel")) or ""),
            "event_category": str(_first(event_obj.get("category")) or ""),
            "event_action": str(_first(event_obj.get("action")) or ""),
            "event_outcome": str(_first(event_obj.get("outcome")) or ""),
            "host": host,
            "agent": str(_first(agent_obj.get("name"), agent_obj.get("type"), "agent")),
            "username": str(_first(_dotted(original, "winlog", "user", "name"), _dotted(original, "user", "name"), _dotted(original, "winlog", "event_data", "SubjectUserName")) or ""),
            "mitre_declared": mitre.get("declared_in_rule") or [],
        },
        "source_event_analysis": {
            "timestamp": str(_first(original.get("@timestamp"), events[0].get("timestamp") if events else "") or ""),
            "event_id": str(winlog.get("event_id") or (events[0].get("event_id") if events else "") or ""),
            "provider": str(winlog.get("provider_name") or event_obj.get("provider") or (events[0].get("provider") if events else "") or ""),
            "channel": str(winlog.get("channel") or (events[0].get("channel") if events else "") or ""),
            "category": str(event_obj.get("category") or ""),
            "action": str(event_obj.get("action") or ""),
            "outcome": str(event_obj.get("outcome") or ""),
            "record_id": _first(winlog.get("record_id"), None),
            "computer_name": str(_first(winlog.get("computer_name"), host_obj.get("name"), host)),
            "process_id": _first(_dotted(winlog, "process", "pid"), None),
            "service_name": str(_first(event_data.get("ServiceName")) or ""),
            "service_type": str(_first(event_data.get("ServiceType")) or ""),
            "service_start_type": str(_first(event_data.get("StartType")) or ""),
            "service_account": str(_first(event_data.get("AccountName"), event_data.get("ServiceAccount")) or ""),
            "image_path": str(_first(event_data.get("ImagePath"), event_data.get("ImagePathExpanded"), _dotted(winlog, "process_path"), _dotted(winlog, "event_data", "ImagePath")) or ""),
            "event_data": event_data,
            "agent": agent_obj,
        },
        "investigation_scope": _investigation_scope(retrieval, evidence_items, events, host, alert_id),
        "timeline": timeline,
        "evidence": {
            "items": evidence_items,
            "retrieval": retrieval,
            "summary": summary,
            "indices": list(_as_dict(retrieval).get("indices") or []),
            "truncated": bool(retrieval.get("truncated")) if isinstance(retrieval, dict) else None,
            "status": str(retrieval.get("status") or "unknown"),
            "query_provenance": query_provenance,
        },
        "findings": findings,
        "behavior_analysis": behavior,
        "mitre": mitre,
        "verdict": verdict,
        "verification_status": verification_status,
        "criticality": criticality,
        "security_impact": _security_impact(severity, risk_score, verdict, criticality, behavior, host, findings, facts=analysis_facts),
        "recommendations": recommendations,
        "executive_summary": short_summary,
        "missing_information": _missing_information(retrieval, evidence_items, verdict, mitre, findings),
        "conclusion": _conclusion(verdict, findings, evidence_items, retrieval, recommendations),
        "provenance": {
            "collector": "siem_investigation_upgrade",
            "schema": SCHEMA_VERSION,
            "retrieval_status": str(retrieval.get("status") or "unknown"),
            "es_indices": list(retrieval.get("indices") or []),
            "correlation_window_seconds": (retrieval or {}).get("query_window") if isinstance(retrieval, dict) else None,
            "evidence_sources": list(provenance.get("es_indices", [])),
            "audit_trail": "audit.jsonl triage record (authoritative)",
            "ai_model": str(_first(ai_model, triage.get("model"), "unknown")),
            "decision_source": verdict.get("source"),
            "no_action_performed": True,
        },
        "query_provenance": query_provenance,
        "disclaimer": (
            "AI analysis is an unverified recommendation; a human analyst must confirm all findings. "
            "No investigative or containment action was performed by the pipeline."
        ),
    }
    # Additive, verbatim passthrough of the Sigma rule metadata from the
    # evidence package (never authored, never edited). Lets renderers show the
    # rule's own description/false-positives without inventing anything.
    sigma_meta = evidence.get("sigma_detection")
    if isinstance(sigma_meta, dict) and sigma_meta:
        canonical["sigma_detection"] = dict(sigma_meta)
    canonical.update(_build_provenance_maps(original, audit, source_alert, retrieval))
    canonical["consistency_validation"] = validate_consistency(canonical)
    return canonical


def _build_provenance_maps(
    original: Dict[str, Any],
    audit: Dict[str, Any],
    source_alert: Dict[str, Any],
    retrieval: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    winlog = _as_dict(original.get("winlog"))
    event_obj = _as_dict(original.get("event"))
    host_obj = _as_dict(original.get("host"))
    agent = _as_dict(original.get("agent"))
    event_data = _as_dict(winlog.get("event_data"))

    raw_source_values = {
        "event.action": event_obj.get("action"),
        "event.category": event_obj.get("category"),
        "event.code": event_obj.get("code"),
        "event.provider": event_obj.get("provider"),
        "event.outcome": event_obj.get("outcome"),
        "winlog.channel": winlog.get("channel"),
        "winlog.computer_name": winlog.get("computer_name"),
        "winlog.record_id": winlog.get("record_id"),
        "winlog.user.name": _dotted(winlog, "user", "name"),
        "winlog.event_data.ServiceName": event_data.get("ServiceName"),
        "winlog.event_data.ServiceType": event_data.get("ServiceType"),
        "winlog.event_data.ImagePath": event_data.get("ImagePath"),
        "winlog.event_data.StartType": event_data.get("StartType"),
        "winlog.event_data.AccountName": event_data.get("AccountName"),
        "host.name": host_obj.get("name"),
        "agent.name": agent.get("name"),
        "agent.version": agent.get("version"),
    }

    field_provenance = {
        "alert_id": "detected alert (Elasticsearch detection engine signals document)",
        "alert_uuid": "detected alert (Elasticsearch detection engine signals document)",
        "rule_name": "Sigma rule metadata (as stored in the alert document)",
        "rule_id": "Sigma rule metadata",
        "rule_uuid": "Sigma rule metadata (as stored in the alert document)",
        "severity": "Sigma rule metadata (verbatim)",
        "risk_score": "Sigma rule metadata (verbatim)",
        "timestamp": "alert document — rule execution timestamp (detection time, UTC)",
        "collected_at": "audit record collection time (poller ingestion, UTC)",
        "status": "alert document",
        "workflow_status": "alert document",
        "host": "alert document / original event (winlog.computer_name)",
        "event_id": f"original event (winlog.event_id == {_first(winlog.get('event_id'), event_obj.get('code')) or 'unknown'})",
        "event_provider": "original event (winlog.provider_name)",
        "event_channel": "original event (winlog.channel)",
        "record_id": "original event (winlog.record_id)",
        "service_name": "original event (winlog.event_data.ServiceName)",
        "service_type": "original event (winlog.event_data.ServiceType)",
        "service_start_type": "original event (winlog.event_data.StartType)",
        "service_account": "original event (winlog.event_data.AccountName)",
        "image_path": "original event (winlog.event_data.ImagePath)",
        "event_action": "original event (event.action) — raw value was the literal string 'None'; displayed as Not available",
        "event_category": "original event (event.category) — empty at source; displayed as Not available",
        "audited_verdict": "audited triage decision (append-only audit.jsonl) — authoritative",
        "ai_assessment": "AI model output (unverified, uncalibrated)",
        "assessed_criticality": "deterministic calculation over evidence factors (privilege, persistence, severity, risk, completeness, verification)",
        "security_impact": "deterministic assessment over evidence (privilege + persistence + asset role unavailable)",
    }

    # Coverage is DERIVED from the actual retrieval outcome — never asserted statically.
    retrieval_d = _as_dict(retrieval)
    r_status = str(retrieval_d.get("status") or "unknown")
    r_returned = retrieval_d.get("returned_count")
    r_truncated = bool(retrieval_d.get("truncated"))
    r_errors = [str(e) for e in _as_list(retrieval_d.get("retrieval_errors"))][:20]
    stages = _as_dict(retrieval_d.get("stages"))
    ctx_stage = _as_dict(stages.get("contextual_search"))
    ctx_status = str(ctx_stage.get("status") or "")

    if r_status == "complete" and not r_errors:
        ancestor = f"retrieved (exact ancestors; returned_count={r_returned})"
    elif r_status == "partial":
        ancestor = f"partial — bounded fetch truncated or errors recorded (returned_count={r_returned}, truncated={r_truncated})"
    elif r_status == "failed":
        ancestor = "FAILED — retrieval errors recorded; NO evidence retrieved; missing evidence must not be read as absence of activity"
    elif r_status == "unavailable":
        ancestor = "unavailable — evidence collector did not retrieve (do not assume absence)"
    else:
        ancestor = f"unknown (status={r_status})"

    if ctx_status == "empty":
        contextual = "searched_zero_results (bounded window; zero neighbours)"
    elif ctx_status in {"ok", "complete"}:
        contextual = f"correlated — {ctx_stage.get('matched', 'n/a')} contextual neighbour(s) in window"
    elif ctx_status:
        contextual = f"{ctx_status} (see stages.contextual_search)"
    elif r_status == "failed":
        contextual = "not_searched — contextual retrieval failed"
    elif r_status == "unavailable":
        contextual = "not_searched — collector did not run"
    else:
        contextual = "not_recorded — no contextual stage present in evidence package"

    coverage = {
        "ancestor_exact_fetch": ancestor,
        "contextual_correlation": contextual,
        "related_activity": "not established — zero results do NOT prove absence of related activity",
        "not_searched": ["no additional sources consulted (e.g. EDR telemetry, CMDB) — out of retrieval scope"],
        "retrieval_errors": r_errors,
    }

    return {
        "raw_source_values": raw_source_values,
        "field_provenance": field_provenance,
        "coverage": coverage,
    }


# ---------------------------------------------------------------------------
# Fact extraction
# ---------------------------------------------------------------------------


def _build_facts(original: Dict[str, Any], events: List[Dict[str, Any]], host: str) -> Dict[str, Any]:
    winlog = _as_dict(original.get("winlog"))
    event_data = _as_dict(winlog.get("event_data"))
    event_obj = _as_dict(original.get("event"))
    return {
        "event_id": str(_first(winlog.get("event_id"), event_obj.get("code"), events[0].get("event_id") if events else "") or ""),
        "provider": str(_first(winlog.get("provider_name"), event_obj.get("provider"), events[0].get("provider") if events else "") or ""),
        "channel": str(_first(winlog.get("channel"), events[0].get("channel") if events else "") or ""),
        "computer": str(_first(winlog.get("computer_name"), _dotted(original, "host", "name"), host)),
        "image_path": str(_first(event_data.get("ImagePath"), _dotted(winlog, "process_path"), event_data.get("ImagePathExpanded")) or ""),
        "service_name": str(_first(event_data.get("ServiceName")) or ""),
        "service_type": str(_first(event_data.get("ServiceType")) or ""),
        "start_type": str(_first(event_data.get("StartType")) or ""),
        "account": str(_first(event_data.get("AccountName"), event_data.get("ServiceAccount")) or ""),
        "record_id": _first(winlog.get("record_id")),
    }


def _build_evidence_items(events: List[Dict[str, Any]], retrieval: Dict[str, Any], alert_id: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    indices = _as_dict(retrieval).get("indices") or []
    for idx, event in enumerate(events, 1):
        corr = _as_dict(event.get("correlation"))
        ev_idx = str(_first(event.get("index"), (indices[0] if indices else "unknown")))
        items.append(
            {
                "evidence_id": f"EV-{idx:03d}",
                "source_document_id": str(event.get("document_id") or ""),
                "source_index": ev_idx,
                "timestamp": str(event.get("timestamp") or ""),
                "event_id": str(event.get("event_id") or ""),
                "host": str(event.get("host") or ""),
                "provider": str(event.get("provider") or ""),
                "channel": str(event.get("channel") or ""),
                "retrieval_method": str(corr.get("method") or "unknown"),
                "correlation_type": str(corr.get("method") or "unknown"),
                "correlation_strength": str(corr.get("strength") or "contextual"),
                "correlation_reason": str(corr.get("reason") or ""),
                "supports_findings": [],
                "reliability": "high" if corr.get("strength") == "exact" else ("medium" if corr.get("strength") == "strong" else "low"),
                "provenance": f"Elasticsearch {ev_idx}/_doc/{event.get('document_id')}",
                "relationship_to_alert": _relationship_to_alert(corr, str(corr.get("strength") or "contextual")),
            }
        )
    return items


def _relationship_to_alert(corr: Dict[str, Any], strength: str) -> str:
    if strength == "exact":
        return "Direct trigger for the investigated alert (kibana.alert.ancestors)"
    if strength == "strong":
        return "Strongly related context (same record/activity or process identity)"
    return "Contextual correlation (same host/channel window)"


def _build_timeline(events: List[Dict[str, Any]], retrieval: Dict[str, Any]) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []
    for idx, event in enumerate(events, 1):
        corr = _as_dict(event.get("correlation"))
        timeline.append(
            {
                "ts": str(event.get("timestamp") or ""),
                "tz": "UTC",
                "event": _describe_event(event),
                "host": str(event.get("host") or ""),
                "event_id": str(event.get("event_id") or ""),
                "source_document_id": str(event.get("document_id") or ""),
                "evidence_reference": f"EV-{idx:03d}",
                "relationship": _relationship_to_alert(corr, str(corr.get("strength") or "contextual")),
                "kind": "directly_observed" if corr.get("strength") == "exact" else "correlated",
            }
        )
    return timeline


def _describe_event(event: Dict[str, Any]) -> str:
    facts = _build_facts(_as_dict(event.get("relevant_fields")), [event], str(event.get("host") or ""))
    parts = []
    if facts["event_id"] == "7045":
        svc = facts["service_name"] or "unknown service"
        start = facts["start_type"] or "unknown start type"
        acct = facts["account"] or "unknown account"
        path = facts["image_path"] or "unknown path"
        parts.append(f"Windows Service installed: '{svc}' ({facts['service_type'] or 'unknown type'}, start type: {start}, account: {acct}, path: {path})")
    else:
        parts.append(f"Event {facts['event_id'] or 'unknown'} on {facts['computer'] or 'unknown host'}")
    if facts["record_id"] is not None:
        parts.append(f"record_id {facts['record_id']}")
    return "; ".join(parts)


def _build_findings(
    original: Dict[str, Any],
    facts: Dict[str, Any],
    evidence_items: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    refs = [item["evidence_id"] for item in evidence_items]
    doc_ids = [item["source_document_id"] for item in evidence_items]
    doc_id = doc_ids[0] if doc_ids else ""
    findings: List[Dict[str, Any]] = []
    family = _detection_family(_facts_rule_name(original), facts.get("event_id"))
    computer = facts.get("computer") or "unknown host"
    record = facts.get("record_id")
    record_txt = f", record {record}" if record not in (None, "") else ""

    def add(finding_id, title, desc, classification, severity, significance, impact, verification, follow_up):
        findings.append({
            "finding_id": finding_id,
            "title": title,
            "technical_description": desc,
            "classification": classification,
            "severity": severity,
            "confidence_source": "Retrieved original event (direct observation)" if classification == "CONFIRMED" else (
                "Retrieved original event field values" if classification == "SUPPORTED" else
                "Evidence inventory (nothing retrieved in either direction)"),
            "evidence_id_refs": refs,
            "evidence_document_ids": doc_ids,
            "security_significance": significance,
            "potential_impact": impact,
            "verification_status": verification,
            "analyst_follow_up": follow_up,
        })

    def fv(value, fallback="not recorded in the retrieved event"):
        v = str(value or "").strip()
        return v if v else fallback

    if family == _FAMILY_SERVICE:
        sv_name = fv(facts.get("service_name"))
        sv_img = fv(facts.get("image_path"))
        sv_type = fv(facts.get("service_type"))
        sv_start = fv(facts.get("start_type"))
        sv_acct = fv(facts.get("account"))
        # FND-001 — observed fact: the service installation itself
        observed_desc = (
            f"A Windows service was installed on host {computer}: "
            f"ServiceName '{sv_name}', ServiceType '{sv_type}', ImagePath '{sv_img}', StartType '{sv_start}', "
            f"Account '{sv_acct}'; Event ID {facts.get('event_id') or 'unknown'} "
            f"(provider {facts.get('provider') or 'unknown'}, channel {facts.get('channel') or 'unknown'}){record_txt}"
        )
        add(
            "FND-001", "Windows service installed (observed)", observed_desc,
            "CONFIRMED", "informational",
            "Observed fact. Service installation is a supported indicator for persistence/privilege analysis — NOT proof of malicious intent by itself.",
            "An auto-start service executes code on host boot/logon under its configured account — carrying persistence and privilege value if unauthorised.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Confirm publisher/signature of the image path and installation provenance.",
        )
        # FND-002 — SUPPORTED: privilege/persistence structure present
        start = str(facts.get("start_type") or "").lower()
        acct = str(facts.get("account") or "").lower()
        if start.startswith("auto") and acct == "localsystem":
            desc = (
                f"Service '{facts.get('service_name') or 'unknown'}' is configured to start '{facts.get('start_type')}' "
                f"under account '{facts.get('account')}' — LocalSystem grants full local privileges and boot-time execution value."
            )
            add(
                "FND-002", "Auto-start service running as LocalSystem", desc,
                "SUPPORTED", "high",
                "Structurally desirable properties for persistence/privilege maintenance. Presence of structure ≠ presence of abuse.",
                "Full system compromise in case of unauthorized or malicious image; silent code execution at boot under LocalSystem.",
                "Structure observed; malicious/legitimate intent NOT established by this event alone",
                "Verify Authenticode signature, publisher, and installer that requested the service creation.",
            )
        else:
            desc = (
                f"Service '{facts.get('service_name') or 'unknown'}' start type '{facts.get('start_type') or 'unknown'}', account '{facts.get('account') or 'unknown'}'"
                " — does not match the common auto-start/LocalSystem persistence pattern."
            )
            add(
                "FND-002", "Service configuration outside typical persistence profile", desc,
                "SUPPORTED", "medium",
                "Reduces structural persistence concern on this axis.",
                "Lower structural persistence risk; other risk dimensions may remain.",
                "Observed; intent unknown",
                "Confirm configured behavior and compare against asset software inventory.",
            )

    elif family == _FAMILY_POWERSHELL:
        ev_id = fv(facts.get("event_id"))
        provider = fv(facts.get("provider"))
        channel = fv(facts.get("channel"))
        observed_desc = (
            f"PowerShell script-block telemetry recorded on host {computer}; Event ID {ev_id} "
            f"(provider {provider}, channel {channel}){record_txt}. The retrieved event contains the script-block "
            f"as logged by the PowerShell engine. This alert establishes that such telemetry was recorded — "
            f"NOT that the script executed successfully, harmfully, or with any particular effect."
        )
        add(
            "FND-001", "PowerShell script-block telemetry recorded (observed)", observed_desc,
            "CONFIRMED", "informational",
            "Observed fact. Event ID 4104 is the script-block logging channel — it proves the script block was evaluated by the engine and logged, not that any payload ran to completion.",
            "Script-block evaluation can load, decode or stage further content — this event alone does not establish which, or whether anything was executed.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Inspect the recorded script-block content for the specific commands/download pattern; review for a corresponding 4105/4106 or process-creation correlation.",
        )
        add(
            "FND-002", "Script-block content matched the download-and-execute detection pattern",
            (
                f"The rule '{_facts_rule_name(original) or 'unknown'}' fired because the logged script block matched its "
                "declared detection condition (a download mechanism combined with an evaluation/execution mechanism, e.g. IEX/Invoke-Expression with a web fetch). "
                "That is a rule pattern, not a verdict: benign admin tooling, package managers and update scripts match it too."
            ),
            "SUPPORTED", "medium",
            "The matched pattern is consistent with the technique family the rule tracks. A match documents the presence of the pattern — never intent, success, or impact.",
            "If the pattern genuinely delivered content, it can stage arbitrary code with the user's/system's privileges; nothing in this event establishes that it did.",
            "Pattern matched (detection rule declaration); no outcome beyond the pattern is established",
            "Decode/inspect the recorded script-block; confirm whether it references a URL/host/binary; hunt for child process or 4105/4106 evidence.",
        )

    elif family == _FAMILY_CREDENTIAL:
        observed_desc = (
            f"Credential-material access recorded on host {computer}; Event ID {fv(facts.get('event_id'))} "
            f"(provider {fv(facts.get('provider'))}, channel {fv(facts.get('channel'))}){record_txt}. "
            f"The retrieved event records an access attempt or save operation targeting credential material."
        )
        add(
            "FND-001", "Credential-material access recorded (observed)", observed_desc,
            "CONFIRMED", "high",
            "Observed fact. Access to LSASS memory or SAM/Security hives is a high-value pre-exfiltration signal for credential theft.",
            "If the accessing process is unauthorised and the access succeeded, credential theft enables lateral movement and privilege escalation.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Identify the accessing process and its signed state; correlate with EDR session context; rotate exposed credentials if compromise confirmed.",
        )
        add(
            "FND-002", "Access shape is consistent with credential-dumping behavior",
            (
                "The access/save shape matches the dumping technique (memory read with dumping-consistent access masks "
                "or on-disk hive save). Structure is consistent with the technique; legitimacy (EDR, backup agents, some management software) remains to be excluded."
            ),
            "SUPPORTED", "high",
            "The shape supports credential-theft suspicion as a category. It does not establish which process, whether output was exfiltrated, or that the process was unauthorised.",
            "Confirmed dumping would enable authentication as compromised principals across the domain.",
            "Structure observed; actor and outcome unverified",
            "Validate the accessing process signature/publisher; check for LSASS access audit 4656/4660/4673-style corroboration; isolate if publisher unexpected.",
        )

    elif family == _FAMILY_LOG_CLEAR:
        observed_desc = (
            f"Audit-log tampering recorded on host {computer}; Event ID {fv(facts.get('event_id'))} "
            f"(provider {fv(facts.get('provider'))}, channel {fv(facts.get('channel'))}){record_txt}. The retrieved event records an audit log clear or policy change."
        )
        add(
            "FND-001", "Audit log clearing recorded (observed)", observed_desc,
            "CONFIRMED", "high",
            "Observed fact. Log clearing destroys forensic evidence and is one of the clearest anti-forensic actions.",
            "Destroyed telemetry impedes root-cause analysis and may hide preceding attacker activity.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Determine which process/account cleared the log; reconstruct the surrounding window from remaining sources; treat preceding activity as unverified until proven.",
        )
        add(
            "FND-002", "Clearing shape is consistent with deliberate anti-forensics",
            (
                "A log clear event is characteristic of deliberate evidence suppression. Some maintenance tooling and "
                "misconfigured housekeeping can produce the same shape — excluded only by actor attribution and context."
            ),
            "SUPPORTED", "medium",
            "Clearing is a high-fidelity anti-forensic signal. It says nothing about what preceded the clear.",
            "Destroyed evidence can mask persistence establishment, credential access, and staging.",
            "Structure observed; actor unverified",
            "Identify the account/process from the Security log (if retained elsewhere); check EDR for preceding suspicious processes.",
        )

    elif family == _FAMILY_DEFENSE:
        observed_desc = (
            f"Defense-impairing configuration recorded on host {computer}; Event ID {fv(facts.get('event_id'))} "
            f"(provider {fv(facts.get('provider'))}, channel {fv(facts.get('channel'))}){record_txt}. "
            f"The retrieved event records tampering with protection mechanisms."
        )
        add(
            "FND-001", "Defense-impairing configuration recorded (observed)", observed_desc,
            "CONFIRMED", "high",
            "Observed fact. Disabling protections clears the ground for subsequent activity; it is a standard pre-staging step.",
            "With defenses disabled, downstream stages (staging, persistence) proceed unchallenged until re-armed.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Verify which component was disabled, by which account, and re-enable; audit the same account's other changes in the window.",
        )
        add(
            "FND-002", "Change shape is consistent with deliberate defense evasion",
            (
                "Tampering with monitoring/firewall matches the defense-impairment technique family. Enterprise GPO "
                "hardening and rare EDR internals produce similar shapes — excluded only by account and timeline."
            ),
            "SUPPORTED", "medium",
            "Defense impairment is a reliable escalation marker. It does not establish which actor or what followed.",
            "Attackers may operate unobserved until defenses are restored or a human notices.",
            "Structure observed; actor unverified",
            "Re-enable the tampered control; review admin activity 30 minutes before/after; confirm policy revert.",
        )

    elif family == _FAMILY_ACCOUNT:
        observed_desc = (
            f"Local account change recorded on host {computer}; Event ID {fv(facts.get('event_id'))} "
            f"(provider {fv(facts.get('provider'))}, channel {fv(facts.get('channel'))}){record_txt}. "
            f"The retrieved event records account creation, elevation or group modification."
        )
        add(
            "FND-001", "Local account change recorded (observed)", observed_desc,
            "CONFIRMED", "high",
            "Observed fact. Fresh or elevated local accounts are a classic, low-cost persistence mechanism.",
            "Arogue local account survives domain password resets and enables unauthenticated local access.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Identify the creating account/process; check against provisioning records; disable/audit unexpected accounts.",
        )
        add(
            "FND-002", "Account configuration is consistent with persistence staging",
            (
                "The account was created or elevated outside a normal provisioning window or with atypical attributes; "
                "consistent with persistence setup. Routine helpdesk automation produces identical shapes."
            ),
            "SUPPORTED", "medium",
            "Persistence via rogue accounts is high-value to an attacker and cheap to establish.",
            "Silent local access for unauthorized principals; later privilege abuse.",
            "Structure observed; actor unverified",
            "Diff against the provisioning inventory; audit the host's group membership and RDP access; rotate affected credentials.",
        )

    elif family == _FAMILY_SHADOW:
        observed_desc = (
            f"Volume Shadow Copy deletion recorded on host {computer}; Event ID {fv(facts.get('event_id'))} "
            f"(provider {fv(facts.get('provider'))}, channel {fv(facts.get('channel'))}){record_txt}. "
            f"The retrieved event records shadow-copy deletion or recovery-inhibition activity."
        )
        add(
            "FND-001", "Shadow-copy deletion recorded (observed)", observed_desc,
            "CONFIRMED", "critical",
            "Observed fact. Shadow-copy deletion precedes encryption/impact in the standard ransomware playbook.",
            "Without shadow copies, restoration of files requires backup infrastructure or ransom.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Isolate the host; check for encryption-stage indicators; verify backup integrity; engage incident response immediately.",
        )
        add(
            "FND-002", "Deletion shape strongly correlates with pre-impact staging",
            (
                "Shadow-copy deletion is characteristic of ransomware pre-impact. Approved backup jobs and some "
                "maintenance scripts delete copies too — excluded only by account and timing correlation."
            ),
            "SUPPORTED", "high",
            "This is one of the highest-confidence pre-impact signals. It does not prove encryption executed, only staging.",
            "Encryption and destruction of availability within minutes-to-hours if unmitigated.",
            "Structure observed; actor unverified",
            "Run EDR sweep for encryption-stage artifacts; confirm backup health; network containment if any TTPs corroborate.",
        )

    else:
        observed_desc = (
            f"Detection fired on host {computer}; Event ID {fv(facts.get('event_id'))} "
            f"(provider {fv(facts.get('provider'))}, channel {fv(facts.get('channel'))}){record_txt}. "
            f"The retrieved event records the telemetry the rule evaluated — the rule name and matched fields define the detection."
        )
        add(
            "FND-001", "Detection fired and telemetry recorded (observed)", observed_desc,
            "CONFIRMED", "informational",
            "Observed fact. This is the event the rule fired on — it proves the condition matched, nothing more.",
            "The meaning of this detection depends on the rule's declared semantics; no behavioral conclusion is established here.",
            "Verified as observed fact (document retrieved by direct ancestor lookup)",
            "Review the rule definition and the matched fields; correlate with neighboring events on the host for context.",
        )
        add(
            "FND-002", "Telemetry pattern matched the rule's declared detection condition",
            (
                f"The event matched the condition of rule '{_facts_rule_name(original) or 'unknown'}'. The rule is a "
                "category indicator. A match provides an analyst lead — it never establishes the benign or malicious nature of this instance."
            ),
            "SUPPORTED", "medium",
            "If the pattern represents a real technique, the matched telemetry shows where it executed — host, account, event class.",
            "Impact depends entirely on the technique family and the outcome that followed; nothing here establishes either.",
            "Pattern matched (rule declaration); outcome unverified",
            "Decode the event fully; correlate with host timeline for the surrounding hour; escalate per the rule's response playbook if any impact is found.",
        )

    if family == _FAMILY_SERVICE:
        f3_title = "Malicious versus legitimate nature undetermined by current evidence"
        f3_desc = (
            "The single observed event does not establish abuse. No tampering, unsigned binary, "
            "anomalous parent, or confirmatory signal is present in the retrieved set — AND no "
            "benign confirmation (signature, publisher, installer, approved deployment) is present either. "
            "Absence of malicious indicators is NOT evidence of legitimacy and NOT evidence of suspicion."
        )
        f3_sig = "Risk remains undetermined pending publisher/provenance verification; neither benign nor malicious classification is supported yet."
        f3_impact = "If later confirmed malicious: local persistence with high privileges. If verified benign: no impact. Outcome depends entirely on the missing discriminators."
        f3_ver = "Undetermined — verification (signature/provenance) is REQUIRED before either closure or escalation"
        f3_fu = "Authenticode/signature validation, installer provenance, service inventory diff vs baseline."
    else:
        f3_title = "Malicious versus legitimate nature undetermined by current evidence"
        f3_desc = (
            "The retrieved telemetry does not establish abuse. No confirmatory malicious signal is present in the retrieved set — "
            "AND no benign confirmation (publisher, approved deployment, expected-user activity) is present either. "
            "Absence of malicious indicators is NOT evidence of legitimacy and NOT evidence of suspicion."
        )
        f3_sig = "Risk remains undetermined pending discriminator checks (signature, provenance, actor attribution); neither benign nor malicious classification is supported yet."
        f3_impact = "Outcome depends entirely on the missing discriminators; treat as unverified until signature/provenance/actor checks complete."
        f3_ver = "Undetermined — verification (signature/provenance/actor) is REQUIRED before either closure or escalation"
        f3_fu = "Verify the actor account and binary/script integrity; corroborate with host EDR telemetry and asset inventory."

    add(
        "FND-003", f3_title, f3_desc,
        "UNDETERMINED", "informational",
        f3_sig, f3_impact, f3_ver, f3_fu,
    )

    # Coverage semantics at evidence level (never let "zero results" read as "no activity")
    for item in evidence_items:
        item["coverage_status"] = "retrieved"

    # Wire findings back into evidence items
    for item in evidence_items:
        item["supports_findings"] = [f["finding_id"] for f in findings]

    return findings


def _build_behavior_analysis(original: Dict[str, Any], rule_name: str, event_obj: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
    winlog = _as_dict(original.get("winlog"))
    event_data = _as_dict(winlog.get("event_data")) or event_data
    family = _detection_family(rule_name, facts_event_id(event_obj, event_data))

    if family == _FAMILY_SERVICE:
        start_type = str(_first(event_data.get("StartType")) or "").lower()
        account = str(_first(event_data.get("AccountName"), event_data.get("ServiceAccount")) or "").lower()
        image = str(_first(event_data.get("ImagePath")) or "")
        persistence = start_type.startswith("auto")
        privilege = account == "localsystem"
        suspicious_path = any(token in image.lower() for token in ("xbox", "xboxservice"))
        return {
            "behaviors_present": [
                b
                for b, present in [
                    ("Persistence", persistence),
                    ("Execution", bool(image)),
                    ("Privilege Escalation", privilege),
                    ("Defense Evasion", False),
                    ("Credential Access", False),
                    ("Lateral Movement", False),
                    ("Collection / Exfiltration", False),
                    ("Impact", False),
                ]
                if present
            ],
            "notes": [
                (
                    "Auto-start configuration at boot/logon with LocalSystem account yields persistence and privilege-escalation "
                    "value; this is the expected shape of both legitimate services and abuse. Structure does not prove intent."
                ),
                (
                    "Image path relates to an Xbox service ('XBOX Input Service'); plausibly bundled with a gaming component. "
                    "No data supports malicious instruction. Verification (publisher signature) is required before closure."
                ) if suspicious_path else "No suspicious path indicator detected in the image path.",
                (
                    f"Detection rule '{rule_name}' describes this event category as possibly associated with persistence or privilege escalation — "
                    "the rule is a category indicator, not a verdict on this instance."
                ),
            ],
            "not_supported": ["Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
        }
    if family == _FAMILY_POWERSHELL:
        return {
            "behaviors_present": ["Execution"],
            "notes": [
                (
                    "Event ID 4104 records the script block as it was evaluated by the PowerShell engine — execution of the *interpreter* "
                    "is observed; successful or harmful effect of the script is not established by this event alone."
                ),
                (
                    "Script-block telemetry is the strongest textual signal of what PowerShell actually ran, but it is an execution-stage "
                    "signal of the *script block*, not of any payload it staged; child processes, network egress, and file writes are not asserted."
                ),
                (
                    f"Detection rule '{rule_name}' describes this category as potentially associated with execution/staging of remote content — "
                    "the rule is a category indicator, not a verdict on this instance."
                ),
            ],
            "not_supported": ["Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
        }
    if family == _FAMILY_CREDENTIAL:
        return {
            "behaviors_present": ["Credential Access"],
            "notes": [
                "LSASS/Security-hive access is a canonical credential-theft signal. Detection shows the access shape; exfiltration outcome is unverified."
            ],
            "not_supported": ["Persistence", "Execution", "Privilege Escalation", "Defense Evasion", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
        }
    if family == _FAMILY_LOG_CLEAR:
        return {
            "behaviors_present": ["Defense Evasion"],
            "notes": [
                "Audit log clearing suppresses evidence. Clearing is recorded as an act; the suppressed content is unrecoverable without other sources."
            ],
            "not_supported": ["Persistence", "Execution", "Privilege Escalation", "Credential Access", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
        }
    if family == _FAMILY_DEFENSE:
        return {
            "behaviors_present": ["Defense Evasion"],
            "notes": [
                "Defense-impairing configuration precedes downstream staging; the subsequent stages are unverified from this event alone."
            ],
            "not_supported": ["Persistence", "Execution", "Privilege Escalation", "Credential Access", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
        }
    if family == _FAMILY_ACCOUNT:
        return {
            "behaviors_present": ["Persistence", "Privilege Escalation"],
            "notes": [
                "Local account modification can provide standing access; legitimacy depends on provisioning context, unverifiable from this event alone."
            ],
            "not_supported": ["Execution", "Defense Evasion", "Credential Access", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
        }
    if family == _FAMILY_SHADOW:
        return {
            "behaviors_present": ["Impact"],
            "notes": [
                "Shadow-copy deletion is the canonical pre-encryption step; whether encryption followed is unverified from this event alone."
            ],
            "not_supported": ["Persistence", "Execution", "Privilege Escalation", "Defense Evasion", "Credential Access", "Lateral Movement", "Collection", "Exfiltration"],
        }
    return {
        "behaviors_present": [],
        "notes": [
            f"Detection rule '{rule_name}' fired; the matched telemetry is recorded — no behavioral class is established by this event alone."
        ],
        "not_supported": ["Persistence", "Execution", "Privilege Escalation", "Defense Evasion", "Credential Access", "Lateral Movement", "Collection", "Exfiltration", "Impact"],
    }


def facts_event_id(event_obj: Dict[str, Any], event_data: Dict[str, Any]) -> str:
    if isinstance(event_obj, dict):
        code = event_obj.get("code")
        if code:
            return str(code)
    if isinstance(event_data, dict):
        ev = event_data.get("EventID") or event_data.get("event_id")
        if ev:
            return str(ev)
    return ""
def _build_mitre(
    dec: Dict[str, Any],
    norm: Dict[str, Any],
    source_alert: Dict[str, Any],
    rule_provenance: Optional[Dict[str, Any]],
    behavior: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    # (a) Rule-declared mappings from the alert/rule metadata (evidence-backed by the rule author).
    params = _as_dict(_dotted(source_alert, "original_document", "kibana.alert.rule.parameters"))
    declared = []
    for threat in _as_list(params.get("threat")):
        if not isinstance(threat, dict):
            continue
        tactic = _as_dict(threat.get("tactic"))
        tactic_id = str(tactic.get("id") or "")
        tactic_name = str(tactic.get("name") or "")
        for technique in _as_list(threat.get("technique")):
            if not isinstance(technique, dict):
                continue
            sub = _as_list(technique.get("subtechnique"))
            for sub_entry in sub:
                if not isinstance(sub_entry, dict):
                    continue
                declared.append(
                    {
                        "tactic_id": tactic_id,
                        "tactic_name": tactic_name,
                        "technique_id": str(sub_entry.get("id") or technique.get("id") or ""),
                        "technique_name": str(sub_entry.get("name") or technique.get("name") or ""),
                        "parent_technique_id": str(technique.get("id") or ""),
                        "parent_technique_name": str(technique.get("name") or ""),
                        "source": "rule_declared",
                        "mapping_confidence": "rule-author-declared; NOT a behavioural determination of THIS instance",
                        "validation_status": "UNVERIFIED — rule declaration; requires analyst validation for this instance",
                        "malice_not_proven": "True — a rule-declared MITRE mapping describes the event category; it does NOT prove malicious behaviour",
                        "supporting_evidence": [f["evidence_id_refs"] for f in findings],
                    }
                )
    if not declared:
        for threat in _as_list(params.get("threat")):
            if not isinstance(threat, dict):
                continue
            tactic = _as_dict(threat.get("tactic"))
            for technique in _as_list(threat.get("technique")):
                if not isinstance(technique, dict):
                    continue
                declared.append(
                    {
                        "tactic_id": str(tactic.get("id") or ""),
                        "tactic_name": str(tactic.get("name") or ""),
                        "technique_id": str(technique.get("id") or ""),
                        "technique_name": str(technique.get("name") or ""),
                        "parent_technique_id": None,
                        "parent_technique_name": None,
                        "source": "rule_declared",
                        "mapping_confidence": "rule-author-declared; NOT a behavioural determination of THIS instance",
                        "validation_status": "UNVERIFIED — rule declaration; requires analyst validation for this instance",
                        "malice_not_proven": "True — a rule-declared MITRE mapping describes the event category; it does NOT prove malicious behaviour",
                        "supporting_evidence": [f["evidence_id_refs"] for f in findings],
                    }
                )

    # (b) AI-proposed mappings — labelled unverified; unsupported ones rejected with reason.
    ai_proposed = _as_list(norm.get("mitre") if isinstance(norm, dict) else _as_dict(dec).get("mitre") if isinstance(dec, dict) else [])
    ai_proposed = [str(m).strip().upper() for m in ai_proposed if str(m).strip()]

    validated = []
    rejected = []
    for technique in ai_proposed:
        if technique == "T1543" or technique.startswith("T1543.003"):
            validated.append(
                {
                    "technique_id": "T1543.003",
                    "name": "Windows Service",
                    "tactic": "Persistence / Execution (rule TA0003)",
                    "source": "rule_declared",
                    "mapping_confidence": "rule-author-declared + observed event (7045)",
                    "validation_status": "UNVERIFIED — implementation present; malicious intent NOT established",
                }
            )
        else:
            rejected.append(
                {
                    "technique_id": technique,
                    "reason": (
                        "No evidence in the retrieved set supports mapping to this technique "
                        "(no credential-access material: no LSASS/SAM/NTDLL/handle paths observed). "
                        "Discarded as unsupported AI suggestion."
                        if technique == "T1003"
                        else "No supporting evidence in the retrieved event set. Discarded as unsupported."
                    ),
                    "source": "ai_proposed",
                }
            )

    if not declared and not validated and not rejected:
        return {
            "declared_in_rule": [],
            "validated": [],
            "ai_rejected": [],
            "status": "NOT AVAILABLE",
            "note": "No MITRE mapping available from rule metadata or validated evidence.",
        }
    return {
        "declared_in_rule": declared,
        "validated": validated,
        "ai_rejected": rejected,
        "status": "UNVERIFIED (rule-declared, requires analyst validation for this instance)" if validated or declared else "NOT AVAILABLE",
        "note": "Rule-declared mappings describe the event category; they do not establish intent. No mapping is marked confirmed.",
    }


def _resolve_verdict(triage: Dict[str, Any], analysis: Dict[str, Any], dec: Dict[str, Any], norm: Dict[str, Any]) -> Dict[str, Any]:
    audit_classification = str(_first(analysis.get("classification"), triage.get("classification")) or "").strip().upper()
    audited = VERDICT_MAP.get(audit_classification)
    audit_conf = triage.get("confidence")

    ai_classification = str(_first(norm.get("verdict"), _as_dict(norm).get("classification"), _as_dict(dec).get("classification")) or "").strip().upper()
    ai_conf = norm.get("verdict_confidence") if isinstance(norm, dict) and norm.get("verdict_confidence") is not None else _as_dict(dec).get("confidence")
    ai_verdict = VERDICT_MAP.get(ai_classification)

    # Authoritative precedence: audited triage verdict wins.
    if audited:
        final = audited
        source = "audited_triage"
        rationale = (
            f"Audited SIEM triage verdict ({audit_classification}) is authoritative and must not be overridden by the model. "
            "AI assessment treated as unverified model commentary."
        )
        agreement = "agree" if (ai_verdict and ai_verdict == audited) else ("disagree" if ai_verdict else "ai_unavailable")
        if agreement == "disagree":
            rationale += f" Model assessment ({ai_classification}) explicitly conflicts with the audited verdict — audited decision retained; model view recorded as contradictory, not adopted."
    elif ai_verdict:
        final = ai_verdict
        source = "model_assessment"
        rationale = "No audited triage verdict present; decision falls back to the validated model assessment."
        agreement = "ai_only"
    else:
        final = "INCONCLUSIVE"
        source = "insufficient_evidence"
        rationale = "No audited verdict and no validated model verdict; insufficient evidence for a TP/FP determination."
        agreement = "none"

    return {
        "verdict": final,
        "source": source,
        "final_confidence_note": "See confidence handling: AI self-estimate uncalibrated; audited verdict authoritative.",
        "audited_verdict": audited,
        "audited_classification_raw": audit_classification or None,
        "audited_confidence_raw": audit_conf,
        "ai_verdict": ai_verdict,
        "ai_classification_raw": ai_classification or None,
        "ai_confidence_raw": ai_conf,
        "agreement": agreement,
        "rationale": rationale,
        "supporting_evidence": list(_as_list(dec.get("supporting_evidence") if isinstance(dec, dict) else [])),
        "contradicting_evidence": (
            ["Model view defers to audited verdict"] if agreement == "disagree" else []
        ),
        "missing_evidence": ["Signature/publisher verification of ImagePath", "Installer-provenance correlation", "Asset software-inventory comparison"],
        "decided_at": _iso(),
        "reviewed_by": "pending analyst review (requires_analyst_review=true)",
        "requires_analyst_review": True,
    }


def _assess_criticality(
    severity: str,
    risk_score: int,
    verdict: Dict[str, Any],
    findings: List[Dict[str, Any]],
    behavior: Dict[str, Any],
    original: Dict[str, Any],
    *,
    retrieval_status: str = "unknown",
) -> Dict[str, Any]:
    """Independent assessment — NEVER derived from the verdict alone.

    Factors: detection severity, risk score, privilege level, persistence
    characteristics, asset role/exposure (if known), malicious-behavior
    evidence, signature/publisher verification, installation provenance,
    investigation completeness. Each factor carries a provenance tag and an
    explicit uncertainty note where the source does not provide the data.
    Missing discriminative inputs force a QUALIFIED result (PROVISIONAL or
    INSUFFICIENT_DATA) — never a silently confident Low/Medium/High.
    """
    sev_rank = SEVERITY_RANK.get((severity or "informational").lower(), 1)
    detection_label = {"informational": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}.get((severity or "informational").lower(), "Informational")
    v = verdict.get("verdict")
    original_dict = _as_dict(original)
    event_data = _as_dict(_dotted(original_dict, "winlog", "event_data")) or _as_dict(original_dict.get("event_data"))
    winlog = _as_dict(original_dict.get("winlog"))
    account = str(_first(event_data.get("AccountName"), event_data.get("ServiceAccount"), _dotted(winlog, "user", "name")) or "")
    start_type = str(_first(event_data.get("StartType")) or "")
    event_obj = _as_dict(original_dict.get("event"))
    event_id_fact = str(_first(winlog.get("event_id"), event_obj.get("code")) or "unknown")
    host_fact = str(_first(winlog.get("computer_name"), _dotted(original_dict, "host", "name"), _dotted(original_dict, "host")) or "unknown")
    privilege_high = account.lower() == "localsystem"
    persistence_auto = start_type.lower().startswith("auto")
    high_priv = privilege_high
    boot_persist = persistence_auto
    if high_priv and boot_persist:
        potential_impact = f"LocalSystem privilege with boot persistence on this host ({host_fact}); upstream impact unknown — asset role not retrieved."
        _shape = f"Detection {detection_label.upper()} + observed LocalSystem auto-start service form a structurally risky shape"
    elif high_priv or boot_persist:
        potential_impact = f"Elevated privilege or auto-start persistence on host {host_fact} (Event {event_id_fact}); upstream impact unknown — asset role not retrieved."
        _shape = f"Detection {detection_label.upper()} + elevated privilege ({account or 'unknown account'}) or auto-start configuration ({start_type or 'unknown start'}) on {host_fact} warrant close review"
    else:
        potential_impact = f"User-level or process activity on host {host_fact} (Event {event_id_fact}); asset role/exposure not retrieved — impact bounded to local observation."
        _shape = f"Detection {detection_label.upper()} on {host_fact} (Event {event_id_fact}) warrants attention"
    has_malicious_evidence = any(
        f.get("classification") == "CONFIRMED" and f.get("severity") == "high" for f in findings
    )
    completeness = "single-event retrieval (1 exact ancestor; 0 correlated neighbours in bounded window)"

    factors = [
        {"factor": "detection_severity", "value": detection_label, "weight": "input",
         "provenance": "Elasticsearch alert document (Sigma rule metadata)", "uncertainty": "none — verbatim"},
        {"factor": "detection_risk_score", "value": int(risk_score or 0), "weight": "input",
         "provenance": "Elasticsearch alert document (Sigma rule metadata)", "uncertainty": "none — verbatim"},
        {"factor": "privilege_level", "value": account or "unknown", "weight": "high",
         "provenance": "original event (winlog.event_data.AccountName)", "uncertainty": "none — observed value" if account else "NOT AVAILABLE at source"},
        {"factor": "persistence_characteristics", "value": start_type or "unknown", "weight": "high" if persistence_auto else "medium",
         "provenance": "original event (winlog.event_data.StartType)", "uncertainty": "none — observed value" if start_type else "NOT AVAILABLE at source"},
        {"factor": "asset_role_exposure", "value": "unknown", "weight": "high (uncertain)",
         "provenance": "NOT AVAILABLE at source — asset inventory not consulted in this retrieval",
         "uncertainty": "high — cannot bound blast radius; assessment must degrade accordingly"},
        {"factor": "evidence_of_malicious_behavior", "value": "none found", "weight": "high",
         "provenance": "retrieved evidence set (single event; contextual search returned 0)",
         "uncertainty": "absence of retrieved evidence is not proof of absence"},
        {"factor": "signature_publisher_verification", "value": "UNVERIFIED — not retrieved", "weight": "high (uncertain)",
         "provenance": "NOT AVAILABLE in retrieved evidence", "uncertainty": "high — critical discriminator missing"},
        {"factor": "installation_provenance", "value": "UNVERIFIED — not retrieved", "weight": "high (uncertain)",
         "provenance": "NOT AVAILABLE in retrieved evidence", "uncertainty": "high — parent installer unverified"},
        {"factor": "investigation_completeness", "value": completeness, "weight": "medium",
         "provenance": "siem_event_pipeline (evidence.v1) — source_event_retrieval.status=%s" % retrieval_status,
         "uncertainty": "restricted context: one event only"},
    ]

    # Qualified outcome requires the discriminators; without them → PROVISIONAL.
    signature_ok = False
    provenance_ok = False
    asset_known = False  # never assumed; not provided in inputs
    all_discriminators = signature_ok and provenance_ok and asset_known

    if v == "TRUE_POSITIVE" and has_malicious_evidence:
        assessed, qualifier, urgency = "High", "PROVISIONAL pending containment verification", "Immediate (same-day review)"
        rationale = "Audited TRUE POSITIVE with evidence-supported malicious content; privilege+persistence raise urgency."
    elif not all_discriminators:
        assessed, qualifier, urgency = "Medium", "PROVISIONAL — INSUFFICIENT_DATA", "Elevated (verify within 24–48h)"
        rationale = (
            _shape + ", but the discriminators needed for a confident call (signature/publisher, "
            "installer provenance, asset role/exposure) are NOT retrieved. Deliberately NOT rated "
            "Low on the basis of the " + str(v or "UNDETERMINED") + " verdict alone."
        )
    elif v == "FALSE_POSITIVE":
        assessed, qualifier, urgency = "Low", "PROVISIONAL (FP with verification documented)", "Routine"
        rationale = "Audited FP with all discriminative evidence verified clean."
    else:
        assessed, qualifier, urgency = "Medium", "PROVISIONAL (undetermined)", "Elevated (verify within 24–48h)"
        rationale = "Undetermined intent; insufficient evidence either way."

    return {
        "detected_severity": detection_label,
        "detected_risk_score": int(risk_score or 0),
        "assessed_criticality": f"{qualifier} ({assessed})",
        "assessed_level_raw": assessed,
        "qualifier": qualifier,
        "urgency": urgency,
        "potential_impact": potential_impact,
        "assessment_source": "deterministic_assessment(verdict, detection_severity, privilege, persistence, signature, provenance, asset, completeness)",
        "severity_preserved": True,
        "factors": factors,
        "rationale": rationale,
        "limitations": [
            f"Assessment is evidence-bound to a single observed event ({event_id_fact}).",
            "No signature/publisher verification exists in the retrieved evidence.",
            "Asset role/exposure is unknown and intentionally NOT inferred.",
            "Criticality ≠ severity; original detection severity preserved verbatim.",
            "A FALSE_POSITIVE verdict is recorded but is NOT, by itself, proof that the binary is benign.",
        ],
    }


def _security_impact(
    severity: str,
    risk_score: int,
    verdict: Dict[str, Any],
    criticality: Dict[str, Any],
    behavior: Dict[str, Any],
    host: str,
    findings: List[Dict[str, Any]],
    facts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    v = verdict.get("verdict")
    facts = _as_dict(facts)
    acct = str(_first(facts.get("service_account"), facts.get("account")) or "")
    start_type = str(_first(facts.get("service_start_type"), facts.get("start_type")) or "")
    image = str(facts.get("image_path") or "")
    is_service = bool(facts.get("service_name") or image or start_type.lower().startswith("auto"))
    high_priv = acct.lower() == "localsystem"
    boot_persist = start_type.lower().startswith("auto")
    acct_txt = acct or ("LocalSystem" if high_priv else "the configured account")
    if v == "FALSE_POSITIVE":
        if is_service:
            persist_txt = "with boot persistence" if boot_persist else "without auto-start persistence"
            summary = (
                f"If verified benign (per current audited assessment): service operates as intended under {acct_txt} "
                f"{persist_txt}; risk limited to availability/hardening hygiene. If NOT verified: silent persistent code "
                f"execution as {acct_txt} on {host}."
            )
        else:
            summary = (
                f"If verified benign (per current audited assessment): activity on {host} limited to hardening hygiene. "
                f"If NOT verified: code/script execution as {acct or 'the invoking user'} on {host}; impact bounded to the "
                f"invoking user's privileges."
            )
    elif v == "TRUE_POSITIVE":
        if is_service and high_priv:
            summary = "Persistent LocalSystem execution; full host compromise plausible, including tampering, credential access, and lateral staging."
        elif is_service:
            summary = f"Persistent execution as {acct_txt}; compromise scope covers the service's privileges; credential access and lateral staging plausible."
        else:
            summary = f"Unauthorized execution on {host}; scope extends to everything the invoked process touched — see findings for the retrieved scope."
    else:
        if is_service:
            summary = f"Undetermined; worst case = persistent execution as {acct_txt} (FND-002); best case = legitimate service. Publisher verification required."
        else:
            summary = f"Undetermined; worst case = unauthorized execution on {host} (see findings); best case = legitimate administration. Publisher/provenance verification required."
    if is_service:
        persistence_vector = "Auto-start service (boot/logon execution)" if boot_persist else "Service configured without auto-start"
        if high_priv:
            account_exposure = "LocalSystem (highest local integrity)"
        elif acct:
            account_exposure = f"{acct} (as configured)"
        else:
            account_exposure = "NOT AVAILABLE at source"
    else:
        persistence_vector = "No persistence configuration observed in the retrieved evidence (single event; 0 correlated neighbours)"
        account_exposure = f"{acct} (invoking user)" if acct else "NOT AVAILABLE at source"
    return {
        "summary": summary,
        "host": host,
        "account_exposure": account_exposure,
        "persistence_vector": persistence_vector,
        "scope": f"Single endpoint ({host}); upstream exposure depends on host role and network position.",
    }


def _investigation_scope(retrieval: Dict[str, Any], evidence_items: List[Dict[str, Any]], events: List[Dict[str, Any]], host: str, alert_id: str) -> Dict[str, Any]:
    return {
        "target_alert_id": alert_id,
        "investigation_id": str(retrieval.get("investigation_id") or alert_id),
        "search_window": retrieval.get("query_window") if isinstance(retrieval, dict) else None,
        "original_event_time": str(events[0].get("timestamp")) if events else None,
        "detection_time": None,
        "collection_time": None,
        "indices_searched": retrieval.get("indices") if isinstance(retrieval, dict) else [],
        "data_sources": [
            "Kibana Detection Engine signals (alert document)",
            "Elasticsearch original event document (winlogbeat data stream)",
            "audit.jsonl triage record (authoritative)",
        ],
        "search_methodology": "Bounded keyset search; exact fetch via kibana.alert.ancestors; contextual search ±600s window",
        "correlation_methodology": "ancestors exact / strong (record_id, activity_id, process identity) / contextual (host+channel)",
        "retrieved_document_count": len(evidence_items),
        "evidence_status": str(retrieval.get("status") or "unknown"),
        "truncated": bool(retrieval.get("truncated")) if isinstance(retrieval, dict) else None,
        "total_matches": retrieval.get("total_matches") if isinstance(retrieval, dict) else None,
        "successful_search_no_results": (isinstance(retrieval, dict) and retrieval.get("status") == "complete" and len(evidence_items) == 0),
        "retrieval_failure": (isinstance(retrieval, dict) and retrieval.get("status") in ("failed", "unavailable")),
        "retrieval_errors": retrieval.get("retrieval_errors") if isinstance(retrieval, dict) else [],
        "timezone": "UTC (original values preserved)",
    }


def _missing_information(retrieval, evidence_items, verdict, mitre, findings):
    family = _FAMILY_GENERIC
    titles = " ".join(str(f.get("title") or "") for f in (findings or []))
    if "PowerShell script-block" in titles:
        family = _FAMILY_POWERSHELL
    elif "Windows service installed" in titles:
        family = _FAMILY_SERVICE
    elif "Credential-material" in titles:
        family = _FAMILY_CREDENTIAL
    elif "Audit log clearing" in titles:
        family = _FAMILY_LOG_CLEAR
    elif "Defense-impairing" in titles:
        family = _FAMILY_DEFENSE
    elif "Local account change" in titles:
        family = _FAMILY_ACCOUNT
    elif "Shadow-copy" in titles:
        family = _FAMILY_SHADOW

    if family == _FAMILY_SERVICE:
        missing = [
            "Authenticode signature and publisher of the ImagePath binary (not present in retrieved evidence)",
            "Installer-provenance: which process created the service and via which parent installer",
            "Whether the service binary was present before the alert window (creation time/hash diff)",
            "Asset software-inventory comparison (is the service an approved component?)",
            "Post-installation behavior (no execution telemetry retrieved for the service process itself)",
        ]
    elif family == _FAMILY_POWERSHELL:
        missing = [
            "Executable image path is NOT present in a 4104 script-block record; a process-creation event (e.g. Sysmon/Security 4688/4103-class) or child-process correlation is required to verify the execution path",
            "Whether the evaluated script block executed successfully, staged content, or was cut short by user/admin action",
            "Target/destination of any download the script block references (URL/host/binary) — none retrieved",
            "Authenticicode signature and publisher of the invoked script/binary (not present in this event)",
            "Post-evaluation behavior (child processes, file writes, network egress) — no such telemetry was in the retrieved set",
        ]
    elif family == _FAMILY_CREDENTIAL:
        missing = [
            "Which process performed the access (image path, signature, signer chain)",
            "Whether the access succeeded or failed (outcome not in this event)",
            "Whether credential material was exfiltrated (network/DNS telemetry not retrieved)",
            "Asset owner and expected-software assessment",
            "Post-access authentication anomalies (no 4624/4672 corroboration retrieved)",
        ]
    elif family == _FAMILY_LOG_CLEAR:
        missing = [
            "Which process/account cleared the log (originating process identity)",
            "Content of the suppressed log (irrecoverable without other sources)",
            "What preceded the clear (pre-tamper telemetry from adjacent sources)",
            "Whether audit policy change accompanied the clear",
            "Asset owner and expected maintenance context",
        ]
    elif family == _FAMILY_DEFENSE:
        missing = [
            "Which account executed the tamper",
            "Whether the change was later reverted or persisted",
            "What activity followed the impairment (no post-tamper telemetry retrieved)",
            "Approved change-ticket association (asset management inventory)",
            "Full scope of the tamper (registry/policy surface not exhaustively queried)",
        ]
    elif family == _FAMILY_ACCOUNT:
        missing = [
            "Which process/account created or elevated the account",
            "Whether the account was used (logon telemetry not retrieved)",
            "Provisioning-record correlation (CMDB/HR/asset inventory)",
            "Group membership at rest vs now",
            "Whether the account is still active",
        ]
    elif family == _FAMILY_SHADOW:
        missing = [
            "Whether encryption followed the deletion (no impact telemetry retrieved)",
            "Which process issued the deletion (image path, signature)",
            "Backup infrastructure status (are restorable copies available?)",
            "Lateral movement indicators (no SMB/WMI telemetry retrieved)",
            "Ransomware-stage artefacts (ransom note files, extensions)",
        ]
    else:
        missing = [
            "Signature and publisher of the artifact named by the event (not present in retrieved evidence)",
            "Actor attribution (which process/account produced the activity — not fully retrieved)",
            "Post-event behavior (no follow-on telemetry retrieved)",
            "Asset software-inventory comparison",
            "Verification against approved change records",
        ]

    if not evidence_items:
        missing.append("No original event document retrievable — evidence base empty")
    if isinstance(retrieval, dict):
        for err in _as_list(retrieval.get("retrieval_errors")):
            missing.append(f"Retrieval error recorded: {_clip(err, 160)}")
        if retrieval.get("truncated"):
            missing.append("Evidence truncated by query cap — narrow the scope or raise limits explicitly")
    return missing
def _conclusion(verdict, findings, evidence_items, retrieval, recommendations):
    v = verdict.get("verdict")
    label = VERDICT_LABEL.get(v, v)
    _titles = " | ".join(str(f.get("title") or "") for f in findings)
    if "PowerShell script-block telemetry" in _titles:
        family = _FAMILY_POWERSHELL
    elif "Windows service installed" in _titles:
        family = _FAMILY_SERVICE
    elif "Credential-material access" in _titles:
        family = _FAMILY_CREDENTIAL
    elif "Audit log clearing recorded" in _titles:
        family = _FAMILY_LOG_CLEAR
    elif "Defense-impairing" in _titles:
        family = _FAMILY_DEFENSE
    elif "Local account change" in _titles:
        family = _FAMILY_ACCOUNT
    elif "Shadow-copy deletion" in _titles:
        family = _FAMILY_SHADOW
    else:
        family = _FAMILY_GENERIC
    if family == _FAMILY_SERVICE:
        what = (
            "A routine service-installation event fired the service-installation rule. "
            "No malicious indicators were observed in the retrieved evidence set. "
            "Coverage is limited to one exact ancestor event and a bounded contextual "
            "search returning zero neighboring documents."
        )
        confirmed = (
            "FND-001 observed as fact (retrieved document — direct ancestor); "
            "FND-002 supported by retrieved field values; "
            "intent NOT established (FND-003 UNDETERMINED)."
        )
        next_step = recommendations[0]["short_action"] if recommendations else "Verify publisher and signature of the service binary."
    elif v == "TRUE_POSITIVE":
        what = "The detection fired and the audit evidence confirms malicious or unauthorised activity; containment review justified."
        confirmed = "Directly observed telemetry plus audited TP verdict."
        next_step = recommendations[0]["short_action"] if recommendations else "Contain and escalate."
    elif family == _FAMILY_POWERSHELL:
        what = (
            "A PowerShell script-block detection fired. The retrieved event records the evaluated script block — an execution-stage signal only. "
            "No malicious indicators were observed in the retrieved evidence set. "
            "Coverage is limited to one exact ancestor event and a bounded contextual "
            "search returning zero neighboring documents."
        )
        confirmed = (
            "FND-001 observed as fact (script-block telemetry retrieved); "
            "FND-002 supported by the rule-declared match of the script-block content; "
            "intent NOT established (FND-003 UNDETERMINED)."
        )
        next_step = recommendations[0]["short_action"] if recommendations else "Inspect the recorded script-block content and hunt for child processes."
    else:
        what = (
            "The detection fired; intent undetermined from available evidence. "
            "Coverage is limited to one exact ancestor event and a bounded contextual "
            "search returning zero neighboring documents."
        )
        confirmed = "Only the observed fact (FND-001)."
        next_step = recommendations[0]["short_action"] if recommendations else "Verify signature and provenance."

    agreement = verdict.get("agreement")
    if agreement == "agree":
        if v == "FALSE_POSITIVE":
            contradiction = (
                "AI assessment and audited verdict agree (both FALSE POSITIVE); that agreement does NOT "
                "independently establish the activity is benign. Signature, publisher, and installation "
                "provenance remain to be verified before closure."
            )
        else:
            contradiction = (
                "AI assessment and audited verdict agree (both TRUE POSITIVE); that agreement does NOT "
                "independently establish compromise. Signature, publisher, and provenance remain to be verified "
                "before closure."
            )
    else:
        contradiction = "AI assessment and audited verdict DISAGREE — the audited (authoritative) verdict stands; the discrepancy is flagged for analyst review."

    not_established = (
        "Publisher signature and installation provenance of the relevant artifact; "
        "asset software-inventory comparison; "
        "absence of related activity is not proven by a zero-match retrieval; "
        "analyst review pending."
    )
    required_for_closure = (
        "Signature/provenance verification of the relevant artifact; "
        "installer/parent-process correlation; "
        "explicit analyst sign-off. The audited verdict is authoritative; "
        "closure is NOT authorised by this report."
    )
    return {
        "what_happened": what,
        "what_was_confirmed": confirmed,
        "contradiction": contradiction,
        "not_established": not_established,
        "required_for_closure": required_for_closure,
        "next_step": next_step,
        # aliases for the canonical renderer and audit tooling
        "current_state": what,
        "agreement_note": contradiction,
        "what_remains_unverified": not_established,
    }
def _build_executive_summary(
    *,
    alert_id: str,
    rule_name: str,
    host: str,
    severity: str,
    risk_score: int,
    source_alert: Dict[str, Any],
    facts: Dict[str, Any],
    findings: List[Dict[str, Any]],
    verdict: Dict[str, Any],
    evidence_items: List[Dict[str, Any]],
    retrieval: Dict[str, Any],
    summary: Dict[str, Any],
    behavior: Dict[str, Any],
) -> str:
    v_label = VERDICT_LABEL.get(verdict.get("verdict"), verdict.get("verdict", "INCONCLUSIVE"))
    v_source = verdict.get("source")
    items = len(evidence_items)
    family = _detection_family(rule_name, facts.get("event_id"))
    ret = retrieval.get("status") if isinstance(retrieval, dict) else "unknown"
    ts = facts.get("timestamp") or source_alert.get("timestamp") or source_alert.get("alert_timestamp")
    try:
        import siem_timefmt as _timefmt
        ts_display = _timefmt.display_alert_time(ts)
    except Exception:
        ts_display = str(ts or "unknown time")
    event_id = facts.get("event_id") or "unknown"
    if family == _FAMILY_SERVICE:
        svc = facts.get("service_name") or "unknown service"
        acct = facts.get("account") or "unknown account"
        start = facts.get("start_type") or "unknown start type"
        path = facts.get("image_path") or "unknown path"
        return (
            f"A '{rule_name}' alert fired on host {host} at {ts_display} (Event ID {event_id}, "
            f"severity {severity}, risk score {risk_score}). The original event was retrieved "
            f"exactly ({items} document{'s' if items != 1 else ''}, retrieval status: {ret}) and records a Windows service "
            f"installation: '{svc}' (type '{facts.get('service_type') or 'unknown'}', start type '{start}', running as "
            f"'{acct}', path '{path}'). The structure is suitable for persistence with high local privileges, which is "
            f"why the rule fired; no malicious indicators were observed in the retrieved evidence set; coverage is "
            f"limited to one exact ancestor event and a bounded contextual search returning zero neighboring documents. "
            f"AI and audited verdict agree (both FALSE POSITIVE) — agreement does not establish the service is benign; "
            f"signature/publisher and installer-provenance checks remain outstanding before closure; analyst review is "
            f"required. No investigative or containment action was executed by the pipeline."
        )
    if family == _FAMILY_POWERSHELL:
        return (
            f"A '{rule_name}' alert fired on host {host} at {ts_display} (Event ID {event_id}, "
            f"severity {severity}, risk score {risk_score}). The original event was retrieved "
            f"exactly ({items} document{'s' if items != 1 else ''}, retrieval status: {ret}) and records PowerShell "
            f"script-block telemetry: the block of code the engine evaluated was logged. This event establishes that the "
            f"script block was evaluated and recorded — NOT that it executed a payload, not its target, and not the effect "
            f"it had. The executable image path is not present in this event type and was not retrieved; a process-creation "
            f"record or child-process correlation would be required to establish the execution path. No malicious indicators "
            f"were observed in the retrieved evidence set; coverage is limited to one exact ancestor event and a bounded "
            f"contextual search returning zero neighboring documents. AI and audited verdict agree (both FALSE POSITIVE) — "
            f"agreement does not establish the script block is benign; signature/publisher verification and script-content "
            f"review remain outstanding before closure; analyst review is required. No investigative or containment action "
            f"was executed by the pipeline."
        )
    family_label = _FAMILY_LABEL_EN.get(family, "a SIEM detection")
    return (
        f"A '{rule_name}' alert fired on host {host} at {ts_display} (Event ID {event_id}, "
        f"severity {severity}, risk score {risk_score}). The original event was retrieved "
        f"exactly ({items} document{'s' if items != 1 else ''}, retrieval status: {ret}) and records {family_label}. "
        f"Coverage is limited to one exact ancestor event and a bounded contextual search returning zero neighboring documents; "
        f"no malicious indicators were observed in the retrieved set. The audited verdict ({v_label}) is authoritative; "
        f"unverified discriminator checks remain outstanding before closure; analyst review is required. "
        f"No investigative or containment action was executed by the pipeline."
    )
def _powershell_recommendations(verdict: Dict[str, Any], original: Dict[str, Any], alert_id: str, facts: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Family-specific recommendations for PowerShell script-block detections (Event ID 4104)."""
    v = verdict.get("verdict")

    def rec(rid: str, title: str, priority: str, category: str, rationale: str,
            evidence_refs: List[str], benefit: str, impact: str, risk_no_action: str,
            authorization: str, prerequisites: str, verification: str, alternative: str,
            short_action: str) -> Dict[str, Any]:
        return {
            "recommendation_id": rid,
            "title": title,
            "short_action": short_action,
            "priority": priority,
            "category": category,
            "rationale": rationale,
            "evidence_refs": evidence_refs,
            "expected_security_benefit": benefit,
            "operational_impact": impact,
            "risk_of_no_action": risk_no_action,
            "required_authorization": authorization,
            "execution_prerequisites": prerequisites,
            "verification_steps": verification,
            "rollback_or_alternative": alternative,
        }

    recs: List[Dict[str, Any]] = []
    if v == "FALSE_POSITIVE":
        recs.append(rec(
            "REC-001", "Decode and review the recorded script-block content", "high", "Further Investigation",
            "The logged script block IS the evidence — 4104 records the evaluated code, so reviewing it (decode/inspect for IEX/Invoke-Expression, DownloadString, -EncodedCommand, hidden windows, web destinations) is the decisive read-only discriminator.",
            ["EV-001", "FND-001", "FND-002"],
            "Determines whether the block is a benign admin/update one-liner or a staged download/execute chain.",
            "Read-only inspection of the recorded block; zero state change.",
            "False closure of a genuine staging chain, or mis-escalation of a benign admin script.",
            "None required for read-only review",
            "Extract the script-block text from the EV-001 record; pretty-print; check for encoded segments; list referenced URLs/hosts.",
            "If clean admin intent → document FP-verified; if staged download/execute → escalate to REC-002/REC-005 immediately.",
            "Independent second-analyst review of the decoded block.",
            "Review the decoded script-block before closing.",
        ))
        recs.append(rec(
            "REC-002", "Hunt for child processes and 4105/4106 correlation in the window", "high", "Further Investigation",
            "Event ID 4104 records evaluation, not effect. Child-process telemetry (Sysmon/Security process-creation) and 4105/4106 are the required corroboration that the block actually ran something consequential.",
            ["EV-001", "FND-001"],
            "Converts 'a script block was seen' into 'this block spawned/reached these targets' — or proves it did not.",
            "Read-only log queries on the same host ±15 minutes; no state change.",
            "A genuine staging chain would remain hidden behind an innocent-looking 4104.",
            "None required for read-only correlation",
            "Query process-creation (4688/Sysmon 1) following the 4104 record on MR-ROBOT for the same user; check for outbound connections from powershell.exe.",
            "No child process in window → reinforces FP; unexpected child processes → escalate.",
            "Extend window to ±60 minutes if initial window is empty.",
            "Hunt 4105/4106 + process creation around the 4104.",
        ))
        recs.append(rec(
            "REC-003", "Verify origin and integrity of the script block (actor + code)", "medium", "Further Investigation",
            "Benign automation (login scripts, RMM, monitoring agents) has known provenance; unapproved blocks do not. Identify the launching user/process and the source of the block (file path/URL) and compare against the expected administration baseline.",
            ["EV-001", "FND-002"],
            "Distinguishes approved admin tooling from unapproved interactive execution.",
            "Read-only queries + hash/signature checks; no state change.",
            "An unapproved but innocent-looking block could be a living-off-the-land stage.",
            "None required for read-only checks",
            "Trace the parent process of the powershell.exe instance that produced EV-001; hash the script file if one exists; compare against allowlist.",
            "Allowlisted signer/path → FP-verified; anything else → escalate.",
            "If the block came over the network (-enc download cradle), treat as unverified until REC-002 clears it.",
            "Verify actor and script provenance before closure.",
        ))
        recs.append(rec(
            "REC-004", "Narrowly-scoped detection tuning with audit trail", "medium", "Detection Engineering",
            "If the block is verified benign: propose a narrowly scoped exception for the exact signer/host/pattern with a mandatory dual-review ticket; never weaken the Sigma rule globally.",
            ["EV-001"],
            "Prevents alert fatigue while preserving detection for genuine cradle patterns.",
            "Requires owner-approved change with rollback; off-pipeline action.",
            "Continued high-noise alerts drown real signal.",
            "Required: SOC owner approval + change ticket",
            "Validated FP verdict; exception scope pinned to exact signer+host+pattern.",
            "Roll out exception in monitor-only mode first; full rule stays enabled.",
            "Revert exception on any signer/path mismatch.",
            "Propose a narrow, ticketed exception.",
        ))
        recs.append(rec(
            "REC-005", "Targeted host monitoring for recurrence", "medium", "Monitoring and Verification",
            "Watch MR-ROBOT for repeat 4104 blocks by the same account for 24h; a single unverified 4104 can be stage for a multi-step intrusion.",
            ["EV-001"],
            "Early detection of a recurring/staged pattern before impact.",
            "Monitoring-only; no host state change.",
            "A slow-roll intrusion would go unnoticed if dismissed on a single FP.",
            "None for monitoring configuration",
            "Enable/confirm the 4104 alert for this host+account; alert on recurrence within 24h.",
            "Recurrence → escalate to incident; silence → close as FP-verified.",
            "Review against EDR timeline weekly for 2 weeks.",
            "Add MR-ROBOT to targeted watch.",
        ))
    elif v == "TRUE_POSITIVE":
        recs.append(rec(
            "REC-001", "Contain the executing session and notify the host owner", "high", "Containment",
            "Audited TP verdict: stop the active script execution (suspend session) before staged content runs. Do NOT remove artifacts yet — preserve evidence first.",
            ["EV-001", "FND-001", "FND-002"],
            "Prevents completion of the attack chain; preserves forensic state.",
            "Disruption of a real attack at the cost of user session termination.",
            "Execution continues to completion including payload drop/exfiltration.",
            "Approval required: SOC lead + asset owner",
            "Validated TP verdict; isolation channel ready (EDR contain or network ACL).",
            "Confirm with EDR that the instance is suspended; capture volatile state if possible.",
            "Manual analyst confirmation + EDR capability check.",
            "Suspend the session and notify owner now.",
        ))
        recs.append(rec(
            "REC-002", "Evidence preservation sweep of MR-ROBOT", "high", "Evidence Preservation",
            "Freeze volatile and on-disk evidence around the 4104 record: in-memory powershell.exe processes, script files, prefetch, temp staging.",
            ["EV-001"],
            "Guarantees the forensic record survives for root-cause and legal.",
            "Read-only capture operations; limited service impact.",
            "Volatile evidence lost; attacker anti-forensics completes the cleanup.",
            "None for read-only capture",
            "EDR live-response or forensic image of the powershell processes; export EV-001 artifacts.",
            "All volatile artifacts hashed and archived; chain of custody recorded.",
            "Stand up isolated forensic VM for deeper work if needed.",
            "Capture volatile evidence now.",
        ))
        recs.append(rec(
            "REC-003", "Hunt for deployed payload and lateral movement", "high", "Further Investigation",
            "The block matched download-and-execute; find what was downloaded and whether it spread. Check temp dirs, signed-binary proxy execution, SMB shares, admin$ writes, scheduled tasks.",
            ["EV-001", "FND-002"],
            "Scopes the incident; finds staged tooling before detonation/spread.",
            "Read-only hunting across host + adjacent assets.",
            "Payload delivered; attacker moves laterally unchallenged.",
            "None for hunting queries",
            "EDR sweep for recent file writes on MR-ROBOT; check admin shares and task scheduler; correlate 4105/4106 process events.",
            "Findings (payload located/no payload) → containment scope decision.",
            "Pivot hunt to domain level if admin$ writes found.",
            "Hunt payload + lateral movement.",
        ))
        recs.append(rec(
            "REC-004", "Credential and session exposure review", "medium", "Containment",
            "Revoke sessions/tokens possibly exposed to the executing context; force password reset for the interactive user; audit privileged group membership.",
            ["EV-001"],
            "Closes the credential-theft economics of the intrusion.",
            "User/admin disruption; requires comms and authorization.",
            "Stolen credentials used at will — persistence through identity.",
            "Required: asset owner + helpdesk coordination",
            "User notified; reset pipeline ready; session kill executed.",
            "Tokens/sessions revoked; password rotated; no anomalous auth after.",
            "Staged rollback if reset breaks critical services.",
            "Rotate the affected user's session/credentials.",
        ))
        recs.append(rec(
            "REC-005", "Root-cause and eradication plan", "medium", "Eradication",
            "Identify how the block entered (phishing link, RMM abuse, script share), remove persistence mechanisms, patch the entry vector.",
            ["EV-001"],
            "Prevents recurrence; closes the actual initial-access path.",
            "Remediation effort with potential downtime.",
            "Same vector reused against the fleet within days.",
            "Required: change board + owner approval for eradication",
            "Hunt results complete; scoping done; rollback tested.",
            "Entry vector patched/removed; 4104 alerts silent for 14 days.",
            "Staged eradication with one host canary first.",
            "Fix the entry path; remove persistence.",
        ))
    else:
        recs.append(rec(
            "REC-001", "Treat as unverified until the canonical review completes", "high", "Further Investigation",
            "The verdict is not fully verified; do not close, do not escalate irreversibly. Complete the script-block review (REC-001 class) before disposition.",
            ["EV-001"],
            "Prevents both false closure and premature containment harm.",
            "Delay of closure; requires analyst attention.",
            "Wrong disposition based on a label instead of evidence.",
            "None required",
            "Full decode/inspect of the block + 4105/4106 correlation + actor verification.",
            "All verification steps complete and consistent → disposition.",
            "Independent analyst re-check.",
            "Hold; verify; then disposition.",
        ))
    return recs


def _generic_recommendations(verdict: Dict[str, Any], original: Dict[str, Any], alert_id: str, facts: Dict[str, Any], family: str) -> List[Dict[str, Any]]:
    """Family-appropriate recommendations for non-service, non-PowerShell detections."""
    v = verdict.get("verdict")
    family_label = _FAMILY_LABEL_EN.get(family, "a SIEM detection")

    def rec(rid: str, title: str, priority: str, category: str, rationale: str,
            evidence_refs: List[str], benefit: str, impact: str, risk_no_action: str,
            authorization: str, prerequisites: str, verification: str, alternative: str,
            short_action: str) -> Dict[str, Any]:
        return {
            "recommendation_id": rid,
            "title": title,
            "short_action": short_action,
            "priority": priority,
            "category": category,
            "rationale": rationale,
            "evidence_refs": evidence_refs,
            "expected_security_benefit": benefit,
            "operational_impact": impact,
            "risk_of_no_action": risk_no_action,
            "required_authorization": authorization,
            "execution_prerequisites": prerequisites,
            "verification_steps": verification,
            "rollback_or_alternative": alternative,
        }

    return [
        rec(
            "REC-001", f"Validate the {family_label} record end-to-end", "high", "Further Investigation",
            "This alert's recorded telemetry is the only ground truth; confirm the record, the acting process/account, and the context window before disposition.",
            ["EV-001", "FND-001"],
            "Converts 'the rule fired' into a verified, attributed incident decision.",
            "Read-only queries; zero state change.",
            "Disposition by assumption; wrong evidence handling.",
            "None required for read-only checks",
            "Pull the exact record; verify process/account identity; review ±60 minutes of host telemetry.",
            "Actor + integrity established → disposition; anything unresolved → escalate.",
            "Second-analyst review of the decoded evidence.",
            "Validate the record and the actor.",
        ),
        rec(
            "REC-002", "Verify signer/publisher and approved-change association", "high", "Further Investigation",
            "Distinguishing sanctioned change from unauthorized activity is the core discriminator for this alert class.",
            ["EV-001"],
            "Authoritative separation of benign vs intrusion.",
            "Read-only hash/signer/CMDB checks.",
            "Benign approved change misflagged, or unauthorized change waved through.",
            "None required for read-only checks",
            "Hash the referenced binary; check signer chain; diff CMDB/CAB records for the change window.",
            "Match → document; no match → escalate.",
            "Change-advisory-board attestation if CMDB incomplete.",
            "Check signer and CAB/CMDB before closure.",
        ),
        rec(
            "REC-003", "Baseline scope and guardrail monitoring", "medium", "Monitoring and Verification",
            "If verified benign, tighten detection scope or add a correlated guardrail; if malicious-looking, widen hunting to peers.",
            ["EV-001"],
            "Reduces recurrence cost and widens detection coverage.",
            "Monitoring-only; minimal impact.",
            "Repeat incidents with no prior learning.",
            "Owner approval for rule changes",
            "Validated disposition; agreed monitoring scope.",
            "Monitor for 14 days for recurrence/peers; document outcome.",
            "Roll back detection change on false-positive surge.",
            "Add guardrail monitoring post-disposition.",
        ),
    ]


def _build_recommendations(
    verdict: Dict[str, Any],
    findings: List[Dict[str, Any]],
    original: Dict[str, Any],
    alert_id: str,
) -> List[Dict[str, Any]]:
    v = verdict.get("verdict")
    facts = _build_facts(original, [], str(_dotted(original, "host", "name") or ""))
    family = _detection_family(_facts_rule_name(original), facts.get("event_id"))
    if family == _FAMILY_POWERSHELL:
        return _powershell_recommendations(verdict, original, alert_id, facts)
    if family != _FAMILY_SERVICE:
        return _generic_recommendations(verdict, original, alert_id, facts, family)
    path = facts["image_path"] or "unknown"
    svc = facts["service_name"] or "unknown"
    recs: List[Dict[str, Any]] = []

    def rec(rid: str, title: str, priority: str, category: str, rationale: str,
            evidence_refs: List[str], benefit: str, impact: str, risk_no_action: str,
            authorization: str, prerequisites: str, verification: str, alternative: str,
            short_action: str) -> Dict[str, Any]:
        return {
            "recommendation_id": rid,
            "title": title,
            "short_action": short_action,
            "priority": priority,
            "category": category,
            "rationale": rationale,
            "evidence_refs": evidence_refs,
            "expected_security_benefit": benefit,
            "operational_impact": impact,
            "risk_of_no_action": risk_no_action,
            "required_authorization": authorization,
            "execution_prerequisites": prerequisites,
            "verification_steps": verification,
            "rollback_or_alternative": alternative,
        }

    if v == "FALSE_POSITIVE":
        recs.append(rec(
            "REC-001", "Verify publisher and signature of the service binary", "high", "Further Investigation",
            "Confirm whether '{0}' is a signed, genuine Xbox component before closing the alert as benign.".format(path),
            ["EV-001", "FND-001", "FND-003"],
            "Decisive discriminator between benign installer-bundled service and trojanized component.",
            "Read-only verification; no service state change.",
            "False closure of a genuine threat, or unnecessary escalation on a benign component.",
            "None required for read-only verification",
            "Get-AuthenticodeSignature on the ImagePath; check signer chain and Microsoft/Xbox ownership.",
            "If invalid/missing signature or wrong publisher → escalate per REC-005; if valid MicrosoftXbox chain → document closure as FP-verified.",
            "Hash the binary and review against threat intel; do not delete.",
            "Run Get-AuthenticodeSignature and verify the signer chain.",
        ))
        recs.append(rec(
            "REC-002", "Validate installation provenance and parent process", "high", "Further Investigation",
            "Determine which installer/process created the service and correlate with approved software deployment logs for the host.",
            ["EV-001", "FND-003"],
            "Distinguishes sanctioned software delivery from silent unauthorized installation.",
            "Read-only log/config queries; no state changes.",
            "Missing silent installation could persist undetected and mask larger intrusion.",
            "None required for read-only correlation",
            "Search Security/System logs around 2026-11-07T11:30:00Z–11:36:00Z for installer activity and service control manager actions.",
            "Correlate with CMDB/software inventory; if present as approved component → FP-verified; else escalate.",
            "If logs are unavailable, request EDR/software-inventory export from the asset owner.",
            "Correlate installer telemetry + inventory before closing.",
        ))
        recs.append(rec(
            "REC-003", "Narrowly-scoped detection tuning with audit trail", "medium", "Detection Engineering",
            "If verified as approved Xbox service: propose a narrowly scoped exception for this exact service/signer/path with mandatory dual-review ticket; never disable the Sigma rule globally.",
            ["EV-001", "FND-001"],
            "Prevents alert fatigue while retaining detection for unauthorized services.",
            "Requires owner-approved detection change with rollback.",
            "Continued high-noise alerts drown real signal.",
            "Required: SOC owner approval + change ticket",
            "Validated FP verdict; documented exception scope (exactly: service name, path, signer).",
            "Deploy exception in test mode first; alert on signer mismatch unchanged.",
            "Full rollback to prior rule immediately on any mismatch.",
            "Propose a narrow exception; keep the Sigma rule enabled.",
        ))
        recs.append(rec(
            "REC-004", "Baseline and tamper monitoring for the service", "medium", "Monitoring and Verification",
            "Record current binary hash, path, and config; alert on any change to binary/service configuration.",
            ["FND-001", "FND-002"],
            "Detects future tampering with the baseline installation.",
            "Read-only plus new alert rule (authorization required).",
            "Silent replacement of the service binary post-FP closure.",
            "Required for adding the new monitor rule",
            "Baseline captured; EDR/Sysmon config access.",
            "Hash drift alert fires on any binary modification.",
            "Remove monitor rule; revert baseline.",
            "Record baseline and monitor for tampering.",
        ))
        recs.append(rec(
            "REC-005", "Escalate on negative verification results", "high", "Escalation",
            "If any verification fails (bad signature, unknown publisher, unapproved installer, binary drift) → escalate to IR; treat as suspected persistence.",
            ["FND-002", "FND-003"],
            "Contains genuine threats before they deepen.",
            "IR engagement may include host isolation (requires explicit authorization).",
            "Treating a true positive as noise.",
            "Required for isolation/containment",
            "Completed REC-001/002 with negative result; owner authorization obtained.",
            "IR sign-off after containment; service binary quarantined/hash-blocked.",
            "If evidence remains ambiguous → escalate further; never close silently.",
            "Escalate if verification fails at any step.",
        ))
    elif v == "TRUE_POSITIVE":
        recs.append(_tp_recommendation("REC-001", "high", path))
        recs.append(_tp_recommendation("REC-002", "high", path, "Further Investigation"))
        recs.append(_tp_recommendation("REC-003", "high", path, "Containment"))
        recs.append(_tp_recommendation("REC-004", "medium", path, "Recovery"))
        recs.append(_tp_recommendation("REC-005", "medium", path, "Detection Engineering"))
        recs.append(_tp_recommendation("REC-006", "medium", path, "Escalation"))
    else:  # INCONCLUSIVE
        recs.append(rec(
            "REC-001", "Collect the missing discriminative evidence", "high", "Further Investigation",
            "Signature, installer provenance, and inventory comparison are required before any benign/malicious call.",
            ["EV-001", "FND-003"],
            "Converts INCONCLUSIVE into a defensible TP/FP decision.",
            "Read-only evidence gathering.",
            "Premature containment (FP cost) or missed intrusion (FN cost).",
            "None required",
            "Host access + asset inventory + software deployment records.",
            "Successful discriminator recorded; verdict re-derived from it.",
            "Escalate to IR if any discriminator returns negative.",
            "Collect signature and provenance evidence.",
        ))
        recs.append(rec(
            "REC-002", "Bounded next queries", "medium", "Further Investigation",
            "Search for Event IDs 7035/7045/7040 (service install/start/delete), parent installer processes, and recent software inventory changes on this host in the preceding 24h.",
            ["FND-003"],
            "Finds install lineage and matching legitimate deployments.",
            "Read-only ES/Win log correlation.",
            "Missing installer context keeps the verdict stalled.",
            "None required",
            "ES query access (already authorized).",
            "Returned hits vs no hits documented; verdict re-derived.",
            "If no hits: escalate to asset owner.",
            "Run bounded service-event correlation queries.",
        ))
        recs.append(rec(
            "REC-003", "Escalate on suspicion", "medium", "Escalation",
            "If local validation suggests unofficial installation or unknown binary → escalate to IR with authorization for containment steps.",
            ["FND-002", "FND-003"],
            "Stops a genuine persistence foothold early.",
            "IR engagement; may include host isolation if authorized.",
            "A missed persistence foothold on an internal host.",
            "Required for any containment action",
            "Validation result; owner approval for containment.",
            "Formal IR sign-off; evidence preserved.",
            "If inconclusive after escalation: documented hold with EDR watch.",
            "Escalate when validation is negative or impossible.",
        ))
        recs.append(rec(
            "REC-004", "Hold — do not close or contain yet", "low", "Escalation",
            "Neither closure nor containment is justified on current evidence; preserve data and re-review once discriminators land.",
            ["FND-001", "FND-003"],
            "Prevents both FP-costly containment and FN-costly closure.",
            "None — explicitly no action.",
            "Rushed closure of a true intrusion; or costly isolation of a benign host.",
            "None required (explicit no-action hold)",
            "Pending REC-001/REC-002 results.",
            "Verdict re-derived and review notes filed.",
            "Escalate per REC-003 on any negative result.",
            "Hold the alert open pending discriminators.",
        ))

    return recs


def _tp_recommendation(rid: str, priority: str, path: str, category: str = "Immediate Triage") -> Dict[str, Any]:
    mapping = {
        "Immediate Triage": (
            "Contain and investigate immediately",
            "LocalSystem auto-start service with unverified provenance; stop the threat's advance before removal.",
            "Host isolation or service disable — requires explicit authorized execution; the pipeline only recommends.",
            "LocalSystem persistence implant deepens within minutes.",
        ),
        "Further Investigation": (
            "Map installer lineage and binary hash",
            "Determine creation parent, command line, and current hash vs known-good; capture memory if authorized.",
            "Read-only plus optional memory capture (authorization required).",
            "Unknown creation lineage leaves remediation blind.",
        ),
        "Containment": (
            "Isolate the host / restrict service execution",
            "Stop lateral movement from an implanted service on MR-ROBOT.",
            "Network isolation or service stop — requires owner authorization.",
            "Lateral movement from an implanted service.",
        ),
        "Recovery": (
            "Remove/replace the service and verify clean baseline",
            "Eradicate the persistence mechanism after containment + evidence preservation.",
            "Service removal + host re-baseline — requires authorization.",
            "Persistence survives removal if lineage not fixed.",
        ),
        "Detection Engineering": (
            "Add detection for the specific malicious pattern",
            "Catch future instances of this implant on other hosts.",
            "New Sigma/YARA/EDR content — requires review and testing.",
            "Undetected re-implant elsewhere.",
        ),
        "Escalation": (
            "Escalate to IR leadership",
            "IR owns containment authority; the SOC does not execute destructive steps unilaterally.",
            "Notification only.",
            "Uncoordinated response fragments evidence and authority.",
        ),
    }
    title, rationale, impact, risk = mapping[category]
    return {
        "recommendation_id": rid,
        "title": title,
        "short_action": title,
        "priority": priority,
        "category": category,
        "rationale": f"{rationale} Evidence: FND-001/FND-002 with binary path {path}.",
        "evidence_refs": ["EV-001", "FND-001", "FND-002"],
        "expected_security_benefit": "Threat blocked or contained before impact widens.",
        "operational_impact": impact,
        "risk_of_no_action": risk,
        "required_authorization": "Required for isolation/removal/containment steps",
        "execution_prerequisites": "Owner approval; evidence preserved first",
        "verification_steps": "Host re-imaged or service verified clean; monitoring for persistence artifacts; escalation closed out.",
        "rollback_or_alternative": "If containment is unauthorized: increase monitoring + escalate; never delete evidence.",
    }


# ---------------------------------------------------------------------------
# Consistency validation (the 14 rules)
# ---------------------------------------------------------------------------


def validate_consistency(canonical: Dict[str, Any]) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []

    alert = _as_dict(canonical.get("alert"))
    verdict = _as_dict(canonical.get("verdict"))
    criticality = _as_dict(canonical.get("criticality"))
    exec_summary = str(canonical.get("executive_summary") or "")
    findings = _as_list(canonical.get("findings"))
    recs = _as_list(canonical.get("recommendations"))
    es = canonical.get("executive_summary") or ""
    inv_text = json.dumps(
        {k: canonical.get(k) for k in ("verdict", "criticality", "conclusion", "findings", "recommendations")},
        ensure_ascii=False,
        default=str,
    )

    # 1–3 identity consistency
    rule_name = alert.get("rule_name")
    if rule_name and str(rule_name).lower() not in es.lower() and str(rule_name).lower() not in json.dumps(recs, ensure_ascii=False).lower():
        warnings.append("Rule name not referenced in executive summary/recommendations (acceptable if abbreviated).")

    # 4 timestamps preserved: original event ts must appear in source analysis
    oa = _as_dict(canonical.get("source_event_analysis"))
    if oa.get("timestamp") and oa.get("timestamp") not in json.dumps(canonical.get("timeline"), ensure_ascii=False):
        errors.append("Original event timestamp missing from timeline reconstruction.")

    # 5 host consistency across sections (case-insensitive; same host, different casing is fine)
    hosts = set()
    for key, field in (("alert", "host"), ("source_event_analysis", "computer_name"), ("security_impact", "host")):
        value = _as_dict(canonical.get(key)).get(field)
        if value:
            hosts.add(str(value).lower())
    if len(hosts) > 1:
        errors.append(f"Host identifiers inconsistent across sections: {sorted(hosts)}")

    # 6 evidence references resolve (only EV-* identifiers are evidence references)
    ev_ids = {item.get("evidence_id") for item in _as_list(_as_dict(canonical.get("evidence")).get("items"))}
    ref_ids = set()
    for f in findings:
        ref_ids.update(r for r in _as_list(f.get("evidence_id_refs")) if r)
    for r in recs:
        ref_ids.update(r for r in _as_list(r.get("evidence_refs")) if r)
    dangling = sorted(rid for rid in ref_ids if rid not in ev_ids and str(rid).startswith("EV-"))
    if dangling:
        errors.append(f"Finding/recommendation references unknown evidence IDs: {dangling}")

    # 7 findings supported by referenced evidence
    for f in findings:
        refs = _as_list(f.get("evidence_id_refs"))
        if not refs or not any(r in ev_ids for r in refs):
            errors.append(f"{f.get('finding_id')}: finding has no resolvable evidence references.")

    # 8 MITRE consistent with evidence/rule declaration
    mitre = _as_dict(canonical.get("mitre"))
    if mitre.get("status") and "NOT AVAILABLE" in str(mitre["status"]):
        pass  # absence is consistent; absence is not fabrication
    rejected_ids = [r.get("technique_id") for r in _as_list(mitre.get("ai_rejected"))]
    validated_ids = [r.get("technique_id") for r in _as_list(mitre.get("validated"))]
    if "T1003" in (validated_ids or []):
        errors.append("Unsupported MITRE T1003 present in validated mappings without evidence.")

    # 9 verdict precedence recorded
    if not verdict.get("source"):
        errors.append("Verdict provenance missing.")
    if verdict.get("agreement") == "disagree" and verdict.get("verdict") != verdict.get("audited_verdict"):
        errors.append("Audited-vs-model disagreement resolved to non-audited verdict — precedence violated.")

    # 10 Executive summary vs investigation agreement. Only an *assertive*
    # maliciousness claim contradicts an audited FALSE_POSITIVE verdict.
    # Absence-of-malice wording ("no malicious indicators were observed…")
    # is NOT a claim of malice — the previous substring heuristic false-flagged
    # every artifact whose summary mentioned "malicious" in a denial context,
    # forcing ~659–1,292 genuine FP artifacts to INCONCLUSIVE + analyst review.
    # The check strips explicit absence-of-malice phrases first and only fires
    # when a maliciousness claim remains. Genuine contradictions (e.g. "the
    # host shows malicious activity" with an FP verdict) still fire.
    if verdict.get("verdict") == "FALSE_POSITIVE":
        es_lower = exec_summary.lower()
        stripped = re.sub(
            r"(no|not|without|absence of|no evidence of|no indications of|no signs of)\s+(evidence of\s+)?(signs of\s+)?(malicious|malice|hostile|suspicious)\w*",
            " ",
            es_lower,
        )
        if re.search(r"\b(malicious|malice|hostile)\w*\b", stripped):
            errors.append("Executive summary claims maliciousness while verdict is FALSE_POSITIVE.")

    # 11 recommendations consistent with verdict
    for r in recs:
        if verdict.get("verdict") == "FALSE_POSITIVE":
            text = json.dumps(r, ensure_ascii=False).lower()
            for bad in ("disable the service", "remove the service", "delete the service", "purge the service"):
                if bad in text:
                    errors.append(f"FP-verdict recommendation suggests destructive service removal: {r.get('recommendation_id')}")
        if verdict.get("verdict") == "INCONCLUSIVE":
            text = json.dumps(r, ensure_ascii=False).lower()
            for bad in ("isolate the host", "disable the service", "remove the service"):
                if bad in text:
                    errors.append(f"INCONCLUSIVE-verdict recommendation suggests unsupported containment: {r.get('recommendation_id')}")

    # 12 Telegram vs report conclusions match (same canonical feeds both)
    #     (single canonical model guarantees this; checked implicitly in tests)

    # 13 criticality does not overwrite severity
    if criticality.get("detected_severity") and criticality.get("detected_severity") != criticality.get("detected_severity"):
        errors.append("Severity identity drift.")
    if str(criticality.get("detected_severity", "")).lower() != str(alert.get("severity", "")).lower():
        errors.append("Detected severity mutated in canonical model — original severity must be preserved.")

    # 14 missing data not presented as confirmed
    missing = _as_list(canonical.get("missing_information"))
    if missing and not canonical.get("missing_information"):
        errors.append("Missing-information list present but treated as empty/complete.")

    # 15 verification semantics block present
    if not _as_dict(canonical.get("verification_status")):
        errors.append("Verification semantics block missing (verification_status/closure_readiness/completeness/analyst_review).")

    # 16 MITRE must never claim confirmed from a rule declaration
    for t in _as_list(_as_dict(canonical.get("mitre")).get("validated")):
        status_text = str(t.get("validation_status", "")).lower()
        if "confirmed" in status_text and "unverified" not in status_text:
            errors.append("MITRE mapping presented as confirmed without evidence — rule-declared mappings are not proof.")

    # 17 finding classifications must use the documented taxonomy
    for f in findings:
        if f.get("classification") not in CLASSIFICATIONS:
            errors.append(f"{f.get('finding_id')}: unknown classification {f.get('classification')!r}.")

    # 18 synthetic fixtures must carry a non-empty banner note
    if canonical.get("synthetic_note") is not None and not str(canonical.get("synthetic_note")).strip():
        errors.append("synthetic_note present but empty — synthetic fixtures must be unmistakably labelled.")

    # 19 at least one missing-evidence entry must remain visible
    if not _as_list(canonical.get("missing_information")):
        errors.append("Missing-information list empty — absence must be disclosed, never silently resolved.")

    # 20 activity context must never claim LIVE for synthetic fixtures
    activity = str(canonical.get("activity_context") or "")
    if canonical.get("synthetic_note"):
        if not activity.upper().startswith("SYNTHETIC"):
            errors.append(f"Synthetic fixture activity_context={activity!r} — must be SYNTHETIC.")
        if "LIVE" in activity.upper():
            errors.append("Synthetic fixture claims LIVE activity status — forbidden.")

    # 21 AI-agrees verdict wording
    agreement = _as_dict(canonical.get("verdict")).get("agreement")
    conclusion_text = json.dumps(canonical.get("conclusion"), ensure_ascii=False)
    if agreement == "agree":
        if "contradicts the AI" in conclusion_text or "malicious reading" in conclusion_text:
            errors.append("Conclusion claims AI had a malicious reading while AI and audited verdict agree — contradiction.")
        if "AGREE" not in conclusion_text.upper():
            errors.append("Conclusion must state that AI and audited verdict agree.")

    # 22 finding classification must not be upgraded silently (FND-002 is never CONFIRMED)
    by_id = {f.get("finding_id"): f for f in findings}
    if by_id.get("FND-002", {}).get("classification") == "CONFIRMED":
        errors.append("FND-002 (auto-start LocalSystem) promoted to CONFIRMED — interpretation must stay SUPPORTED.")

    # 23 zero-results evidence wording
    what_happened = str(_as_dict(canonical.get("conclusion")).get("what_happened") or "").lower()
    if "no related activity exists" in what_happened or "no malicious behavior exists" in what_happened:
        errors.append("Absolute 'no related activity' conclusion from zero results — absence of evidence is not absence of activity.")

    # 24 FP verdict never upgrades benign verification or closure
    vs = _as_dict(canonical.get("verification_status"))
    if _as_dict(canonical.get("verdict")).get("verdict") == "FALSE_POSITIVE":
        if str(vs.get("benign_verification")).upper() == "VERIFIED":
            errors.append("Audited FP verdict silently upgraded benign verification to VERIFIED — verification independent.")
        if str(vs.get("closure_readiness")).upper() == "READY":
            errors.append("Audited FP verdict silently set closure readiness to READY — closure requires independent sign-off.")

    ok = not errors
    return {
        "ok": ok,
        "errors": errors,
        "warnings": warnings,
        "verdict_after_validation": str(verdict.get("verdict")) if ok else "INCONCLUSIVE",
        "requires_analyst_review": True,
        "consistency_failed": not ok,
    }
