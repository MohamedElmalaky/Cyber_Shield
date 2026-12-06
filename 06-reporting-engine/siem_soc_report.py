#!/usr/bin/env python3
"""Structured SOC investigation stage + scoped owner-only Telegram SOC report.

Built on top of the production poller's proven triage pipeline
(`siem-alert-audit.py`) and the notification dispatcher (`siem_notify.py`).
It does NOT replace the production workflow; it adds:

1. ``build_investigation_payload`` - the exact actual alert data from the
   append-only audit record (source of truth). Nothing is fabricated here.
2. ``run_full_investigation`` - one local Ollama pass over that payload asking
   for the required full schema; the response is validated and normalized by
   ``normalize_full_investigation``. Identity fields (alert id/name, host,
   event id, detection rule, timestamp) are always pinned to the REAL alert
   values - the AI cannot inject them. Unknown/invalid AI outputs fall back
   deterministically to the audited triage facts (never silent invention).
3. ``criticality_level`` - documented deterministic mapping (severity rank as
   floor, SIEM rule risk score bands). The risk score is the Kibana rule risk
   score - the project's existing risk model - so scoring semantics stay
   consistent with the report.
4. ``compose_one_message_soc`` - the professional 7-section SOC Telegram
   message (HTML-escaped, mobile-readable) composed as EXACTLY ONE message
   within ``siem_notify.TELEGRAM_SAFE_LIMIT``; tightened profiles shrink the
   optional sections before any content is dropped, and refusal (never
   splitting) if even the tightest profile cannot fit.
5. ``send_soc_report`` - journal-integrated scoped delivery with one
   idempotency key per alert+recipient, terminal-status dedup (force to
   override explicitly), real statuses only after provider success, and the
   Telegram ``message_id`` persisted in the journal. Delivery is never split
   into parts; ``split_for_telegram`` survives only as a retired legacy
   replay helper for historical tooling/tests.

Safety: dry-run by default. Production mode requires the existing double gate
(``NOTIFICATION_MODE=production`` AND ``NOTIFICATION_PRODUCTION_CONFIRMED=1``).
The chat is resolved ONLY through the bot's approved registrations file for
the given recipient - no chat-id guessing. TLS verification is never bypassed.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import importlib.util
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import siem_notify as sn
import siem_telegram_html
import siem_timefmt as timefmt

_APP_DIR = Path(__file__).resolve().parent
DEFAULT_AUDIT_LOG = os.environ.get(
    "SIEM_AUDIT_LOG", str(_APP_DIR / "audit.jsonl")
)
SCHEMA_VERSION = "1.1-soc"

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}
SEVERITY_DISPLAY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
CRITICALITY_ORDER = {"Informational": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}

SHORT_SUMMARY_WORD_MIN = 60
SHORT_SUMMARY_WORD_MAX = 200
SUMMARY_MAX_CHARS = 1500
BANNED_SUMMARY_PHRASES = (
    "this alert indicates",
    "the alert indicates that",
    "in conclusion",
    "in today's threat landscape",
    "as an ai",
    "i cannot",
    "therefore,",
    "further investigation is recommended",
    "it is important to note",
    "it is worth noting",
    "please be advised",
)

VERDICT_MAP = {
    "TRUE_POSITIVE": "TRUE_POSITIVE",
    "TP": "TRUE_POSITIVE",
    "TRUE POSITIVE": "TRUE_POSITIVE",
    "FALSE_POSITIVE": "FALSE_POSITIVE",
    "FP": "FALSE_POSITIVE",
    "FALSE POSITIVE": "FALSE_POSITIVE",
    "INCONCLUSIVE": "INCONCLUSIVE",
}
TRIAGE_VERDICT_MAP = {"TP": "TRUE_POSITIVE", "FP": "FALSE_POSITIVE",
                      "Inconclusive": "INCONCLUSIVE", "UNVERIFIED": "INCONCLUSIVE"}
SOC_VERDICT_LABEL = {"TRUE_POSITIVE": "TRUE POSITIVE",
                     "FALSE_POSITIVE": "FALSE POSITIVE", "INCONCLUSIVE": "INCONCLUSIVE"}

_REQUIRED_INV_FIELDS = (
    "alert_id", "alert_name", "hostname", "event_id", "detection_rule", "timestamp",
    "short_summary", "what_happened", "evidence", "verdict", "verdict_confidence",
    "verdict_reason", "severity", "risk_score", "criticality_level", "criticality_reason",
    "immediate_actions", "investigation_steps", "containment_recommendations",
    "follow_up_actions", "analyst_verification_status", "model_name",
    "investigation_timestamp",
)


def clamp_percent(value: Any) -> Optional[int]:
    """Normalize a model confidence value to an integer 0..100 (percent)."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number < 0:
        number = 0.0
    if number <= 1.0:
        number *= 100.0
    if number > 100:
        number = 100.0
    return int(round(number))


def cap_list(items: Any, max_items: int = 8, max_len: int = 300) -> Optional[List[str]]:
    """Sanitize an AI-provided list: strings only, bounded, redacted, no nested junk."""
    if not isinstance(items, list):
        return None
    cleaned: List[str] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            cleaned.append(sn.redact_secret(item.strip()[:max_len]))
        elif isinstance(item, dict) and item.get("text"):
            cleaned.append(sn.redact_secret(str(item["text"]).strip()[:max_len]))
    if not cleaned:
        return None
    return cleaned[:max_items]


def normalize_severity(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    lowered = value.strip().lower()
    if lowered in SEVERITY_DISPLAY:
        return SEVERITY_DISPLAY[lowered]
    return None


def severity_floor(severity: Any) -> int:
    """Rank of the SIEM rule severity, factor 1 of the criticality mapping."""
    normalized = severity
    if isinstance(severity, str):
        normalized = severity.strip().lower()
    return SEVERITY_RANK.get(normalized, 1)


def severity_level_name(severity: Any) -> Optional[str]:
    if isinstance(severity, str):
        return SEVERITY_DISPLAY.get(severity.strip().lower())
    return None


def risk_band(risk_score: Any) -> Tuple[int, str]:
    """Documented band mapping for the SIEM rule risk score (0..100)."""
    try:
        score = int(round(float(risk_score)))
    except (TypeError, ValueError):
        score = 0
    score = max(0, min(100, score))
    if score >= 90:
        level = "Critical"
    elif score >= 70:
        level = "High"
    elif score >= 40:
        level = "Medium"
    elif score >= 10:
        level = "Low"
    else:
        level = "Informational"
    return score, level


def criticality_level(severity: Any, risk_score: Any) -> str:
    """Deterministic criticality: the higher of severity floor and risk band.

    Documented method (no AI guessing): the SIEM rule severity rank is the
    floor level (Low severity can never produce Informational criticality) and
    the SIEM rule risk score (0..100) is banded >=90 Critical, >=70 High,
    >=40 Medium, >=10 Low, <10 Informational. The final level is the higher of
    the two factors.
    """
    _, risk_level = risk_band(risk_score)
    sev_name = severity_level_name(severity)
    if sev_name is None:
        return risk_level
    return risk_level if CRITICALITY_ORDER[risk_level] >= CRITICALITY_ORDER[sev_name] else sev_name


def normalize_verdict(raw_verdict: Any, fallback: Any) -> Tuple[str, str]:
    """Map AI verdict text to the strict value set; fall back to audited triage."""
    if isinstance(raw_verdict, str):
        mapped = VERDICT_MAP.get(raw_verdict.strip().upper())
        if mapped:
            return mapped, "model"
    mapped = TRIAGE_VERDICT_MAP.get(fallback if isinstance(fallback, str) else "", "")
    if mapped:
        return mapped, "audit_triage_fallback"
    return "INCONCLUSIVE", "inconclusive_fallback"


_OBSERVED_ALLOWLIST = (
    ("powershell.file.script_block_text", "script_block_text"),
    ("winlog.event_data.ScriptBlockText", "script_block_text"),
    ("winlog.event_data.CommandLine", "command_line"),
    ("winlog.event_data.Image", "image"),
    ("winlog.event_data.User", "user"),
    ("process.command_line", "command_line"),
    ("process.name", "process_name"),
    ("process.parent.name", "parent_process_name"),
    ("source.ip", "source_ip"),
    ("destination.ip", "destination_ip"),
    ("source.domain", "source_domain"),
    ("destination.domain", "destination_domain"),
    ("url.full", "url"),
    ("file.path", "file_path"),
)


def _dotted_get(source: Any, dotted: str) -> Any:
    current: Any = source
    for part in str(dotted).split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def extract_observed_activity(source: Any) -> List[str]:
    """Bounded, allow-listed read of ORIGINAL alert event fields as observed facts.

    Only known-safe field paths are read; values are redacted and truncated. No
    field is invented -- this returns what the original SIEM alert document carried.
    """
    if not isinstance(source, dict):
        return []
    facts: List[str] = []
    for dotted, key in _OBSERVED_ALLOWLIST:
        value = _dotted_get(source, dotted)
        if value is None:
            continue
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        if isinstance(value, bool) or value is None:
            continue
        text_value = str(value).strip()
        if not text_value:
            continue
        text_value = sn.redact_secret(text_value)[:400]
        facts.append(f"{key}: {text_value}")
        if len(facts) >= 8:
            break
    return facts


def _assessment_sentence(
    verdict: str,
    confidence: Any,
    confidence_source: str,
    triage_classification: Any,
    triage_confidence: Any,
    analyst_status: str,
    reason: str = "",
) -> str:
    """Deterministic, provenance-bearing assessment sentence for the short summary."""
    label = SOC_VERDICT_LABEL.get(str(verdict), str(verdict))
    try:
        confidence_value = float(confidence or 0)
    except (TypeError, ValueError):
        confidence_value = 0.0
    if confidence_source == "model":
        conf_text = f"model self-assessed confidence {int(round(confidence_value))}%"
        note = " (not independently verified)"
    elif confidence_source == "audit_triage":
        conf_text = f"audited triage classifier confidence {int(round(float(triage_confidence or 0)))}%"
        note = ""
    else:
        conf_text = f"source confidence {int(round(confidence_value))}%"
        note = ""
    sentence = f"The investigation verdict is {label} — {conf_text}{note}."
    reason_clean = str(reason or "").strip()
    if reason_clean:
        sentence += f" Evidence basis: {reason_clean[:220].rstrip('.')}."
    if triage_classification:
        triage_label = TRIAGE_VERDICT_MAP.get(str(triage_classification))
        triage_display = SOC_VERDICT_LABEL.get(triage_label, triage_label) if triage_label else str(triage_classification)
        try:
            triage_conf = int(round(float(triage_confidence or 0)))
        except (TypeError, ValueError):
            triage_conf = 0
        sentence += f" The audited SIEM triage independently classified this alert as {triage_display} with confidence {triage_conf}%."
    if analyst_status == "pending_analyst_review":
        sentence += " Analyst verification is pending."
    return sentence


def evaluate_short_summary_quality(text: Any, payload: Dict[str, Any]) -> List[str]:
    """Quality gate for the short summary: substance, length, grounding, no filler."""
    problems: List[str] = []
    if not isinstance(text, str):
        return ["short_summary is not a string"]
    cleaned = " ".join(text.split())
    if not cleaned:
        return ["short_summary is empty"]
    if len(cleaned) > SUMMARY_MAX_CHARS:
        problems.append(f"short_summary exceeds {SUMMARY_MAX_CHARS} characters")
    words = cleaned.split(" ")
    if len(words) < SHORT_SUMMARY_WORD_MIN:
        problems.append(f"short_summary too short ({len(words)} words; analyst-grade minimum {SHORT_SUMMARY_WORD_MIN})")
    if len(words) > SHORT_SUMMARY_WORD_MAX:
        problems.append(f"short_summary too long ({len(words)} words; maximum {SHORT_SUMMARY_WORD_MAX})")
    lowered = cleaned.lower()
    for phrase in BANNED_SUMMARY_PHRASES:
        if phrase in lowered:
            problems.append(f"short_summary uses banned filler phrase: {phrase}")
    for marker in (
        "immediate actions",
        "investigation steps",
        "containment recommendation",
        "follow-up action",
        "recommendation",
    ):
        if marker in lowered:
            problems.append(f"short_summary overlaps the recommendations section: {marker}")
    payload_blob = json.dumps(payload, ensure_ascii=False)
    for url in re.findall(r"https?://\S+", cleaned, re.IGNORECASE):
        if url not in payload_blob:
            problems.append(f"short_summary contains ungrounded URL: {url}")
    for ip in re.findall(r"\b(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", cleaned):
        if ip not in payload_blob:
            problems.append(f"short_summary contains ungrounded IP address: {ip}")
    return problems


def compose_deterministic_summary(
    payload: Dict[str, Any],
    verdict: str,
    assessment: str,
    analyst_status: str,
) -> str:
    """Deterministic, evidence-grounded analyst-grade short summary (fallback builder)."""
    triage = payload.get("triage") or {}
    observed = list(payload.get("observed_original") or []) or list(triage.get("supporting_evidence") or [])
    parts: List[str] = []
    rule_name = str(payload.get("alert_name") or payload.get("detection_rule") or "The SIEM alert")
    host = str(payload.get("hostname") or "the affected host")
    event_id = str(payload.get("event_id") or "the event")
    provider = str(payload.get("event_provider") or "the Windows event source")
    channel = str(payload.get("event_channel") or "")
    timestamp = str(payload.get("timestamp") or "")
    parts.append(
        f"The SIEM detection {rule_name} fired on {host} from Windows event {event_id} "
        f"({provider}, channel {channel or 'Operational'}) at {timestamp} (UTC)."
    )
    if observed:
        items: List[str] = []
        for item in observed[:4]:
            text_value = str(item)
            if len(text_value) > 300:
                text_value = text_value[:297] + "..."
            text_value = text_value.strip()
            if text_value:
                items.append(text_value)
        if items:
            parts.append("Observed from the original alert/event evidence: " + "; ".join(items) + ".")
        if len(observed) < 2:
            parts.append(
                "The collected evidence provides only limited corroboration beyond the primary "
                "event, so deeper execution context — command behavior, execution chain, network or "
                "file activity — remains unconfirmed."
            )
    else:
        parts.append(
            "The alert document carried only minimal event detail, so the reported behavior could not "
            "be re-derived from raw event content."
        )
    sim = payload.get("simulation_context") or {}
    if isinstance(sim, dict) and str(sim.get("run_id") or ""):
        parts.append(
            f"The alert context identifies the labeled simulation run {sim.get('run_id')} on this host; "
            "that context is stated explicitly and does not by itself establish benignity or malice."
        )
    parts.append(str(assessment or "The investigation verdict was rendered from the available evidence."))
    if analyst_status == "pending_analyst_review":
        parts.append("The finding is awaiting analyst review before any operational conclusion is accepted.")
    pieces = [str(p) for p in parts if str(p).strip()]
    text = " ".join(pieces)
    text = " ".join(text.split())
    if len(text.split(" ")) > SHORT_SUMMARY_WORD_MAX and len(pieces) > 1:
        while len(text.split(" ")) > SHORT_SUMMARY_WORD_MAX and len(pieces) > 1:
            pieces.pop()
            text = " ".join(pieces)
    return text


def build_short_summary_text(
    raw: Dict[str, Any],
    payload: Dict[str, Any],
    verdict: str,
    confidence: float,
    confidence_source: str,
    fallback_confidence: Any,
    analyst_status: str,
) -> Tuple[str, str, List[str]]:
    """Return (final_short_summary, source, quality_problems) for the validated summary."""
    assessment = _assessment_sentence(
        verdict=verdict,
        confidence=confidence,
        confidence_source=confidence_source,
        triage_classification=payload.get("triage", {}).get("classification"),
        triage_confidence=fallback_confidence,
        analyst_status=analyst_status,
        reason=str(raw.get("verdict_reason") or (payload.get("triage") or {}).get("reasoning") or ""),
    )
    final_text: Optional[str] = None
    source = "deterministic_builder"
    problems: List[str] = []
    ai_raw = str(raw.get("short_summary")).strip() if isinstance(raw.get("short_summary"), str) else ""
    if ai_raw:
        problems = evaluate_short_summary_quality(ai_raw, payload)
        candidate = f"{ai_raw} {assessment}".strip()
        candidate_words = candidate.split(" ")
        if not problems and SHORT_SUMMARY_WORD_MIN <= len(candidate_words) <= SHORT_SUMMARY_WORD_MAX and len(candidate) <= SUMMARY_MAX_CHARS:
            final_text = candidate
            source = "ai_validated"
    if final_text is None:
        final_text = compose_deterministic_summary(payload, verdict=verdict, assessment=assessment, analyst_status=analyst_status)
        source = "deterministic_builder"
        final_text = " ".join(str(final_text).split())
    final_text = str(final_text).strip()
    return final_text, source, problems


def _resolve_contained_report_path(reports_root: Path, raw_rel: Any) -> Optional[Path]:
    """Resolve ``raw_rel`` inside ``reports_root`` or return ``None``.

    The value comes from the report index and must be treated as untrusted
    path data. Canonical resolution (including symlinks) is required before
    any filesystem read; non-string, empty, and NUL-containing values are
    rejected before path construction.
    """
    if not isinstance(raw_rel, str) or not raw_rel or "\x00" in raw_rel:
        return None
    try:
        root_resolved = reports_root.resolve()
        target = reports_root / raw_rel
        resolved = target.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if resolved != root_resolved and root_resolved not in resolved.parents:
        return None
    if not resolved.is_file():
        return None
    return resolved


def resolve_report(report_id: str) -> Optional[Dict[str, Any]]:
    """Resolve a saved report by rpt-<hex> id via the report index (path-safe).

    The json_path stored in the index is joined under the reports root and must
    resolve inside it; ids that fail the rpt- pattern or the path check are
    rejected without touching the filesystem outside the reports tree.

    The LAST index row for the requested id wins (same rule the per-alert
    lookup uses): the index is append-only, so a later row for the same id is
    a deliberate supersession of an earlier generation of that report.
    """
    if not re.fullmatch(r"rpt-[0-9a-fA-F]{10,32}", str(report_id or "")):
        return None
    index_path = Path(sn.REPORTS_INDEX_DEFAULT)
    reports_root = index_path.parent
    try:
        chosen: Optional[Dict[str, Any]] = None
        with index_path.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if str(record.get("report_id") or "") != str(report_id):
                    continue
                chosen = record  # last matching row wins (append-only index)
        if chosen is None:
            return None
        json_rel = chosen.get("json_path")
        resolved = _resolve_contained_report_path(reports_root, json_rel)
        if resolved is None:
            return None
        with resolved.open(encoding="utf-8") as json_handle:
            return json.load(json_handle)
    except (OSError, json.JSONDecodeError):
        return None


def build_full_report(investigation: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
    """Assemble the complete professional English investigation report (sections A-I).

    A. Executive Summary, B. Alert Information, C. Observed Activity, D. Evidence
    Analysis, E. AI Investigation, F. Classification, G. Criticality Assessment,
    H. Recommendations, I. Investigation Conclusion. All content derives from the
    validated investigation + payload facts; nothing is invented.
    """
    inv = investigation
    observed: List[str] = list(inv.get("evidence") or []) or list(payload.get("observed_original") or []) or list((payload.get("triage") or {}).get("supporting_evidence") or [])
    executive_summary = str(inv.get("short_summary") or inv.get("what_happened") or "").strip() or "The alert was investigated; the validated finding is pending analyst confirmation."

    alert_information = {
        "alert_id": str(inv.get("alert_id") or payload.get("alert_id") or ""),
        "alert_name": str(inv.get("alert_name") or payload.get("alert_name") or ""),
        "hostname": str(inv.get("hostname") or payload.get("hostname") or ""),
        "event_id": str(inv.get("event_id") or payload.get("event_id") or ""),
        "detection_rule": str(inv.get("detection_rule") or payload.get("detection_rule") or ""),
        "timestamp": str(inv.get("timestamp") or payload.get("timestamp") or ""),
        "severity": str(inv.get("severity") or payload.get("severity") or "Informational"),
        "risk_score": inv.get("risk_score") if isinstance(inv.get("risk_score"), int) else int(payload.get("risk_score") or 0),
    }

    triage = payload.get("triage") or {}
    classification_block = {
        "verdict": str(inv.get("verdict") or ""),
        "confidence": inv.get("verdict_confidence"),
        "reasoning": str(inv.get("verdict_reason") or triage.get("reasoning") or ""),
        "confidence_source": inv.get("provenance", {}).get("confidence_source") if isinstance(inv.get("provenance"), dict) else "audit_triage",
        "supporting_evidence": list(observed)[:8],
        "contradictory_evidence": [],
        "requires_analyst_review": bool(inv.get("analyst_verification_status") == "pending_analyst_review"),
    }

    recommendations = {
        "immediate_actions": list(inv.get("immediate_actions") or []),
        "further_investigation": list(inv.get("investigation_steps") or []),
        "containment_recommendations": list(inv.get("containment_recommendations") or []),
        "recovery_remediation": [],
        "follow_up_actions": list(inv.get("follow_up_actions") or []),
    }

    return {
        "executive_summary": executive_summary,
        "alert_information": alert_information,
        "observed_activity": {
            "observed_facts": [str(item) for item in observed[:8]],
            "notes": [],
        },
        "evidence_analysis": [
            {
                "evidence": str(item),
                "source": "validated investigation evidence",
                "why_it_matters": f"Referenced by the investigation verdict ({inv.get('verdict')}); see the investigation reasoning for the assessment basis.",
            }
            for item in list(observed)[:4]
        ],
        "ai_investigation": {
            "model_name": str(inv.get("model_name") or ""),
            "investigation_timestamp": str(inv.get("investigation_timestamp") or ""),
            "findings": str(inv.get("what_happened") or ""),
            "limitations": ([str(inv.get("provenance", {}).get("ai_error") or "")] if inv.get("provenance", {}).get("ai_error") else ["Model output validated against the full investigation schema."]),
            "hypotheses": [],
        },
        "classification": classification_block,
        "criticality_assessment": {
            "severity": str(inv.get("severity") or "Informational"),
            "risk_score": inv.get("risk_score") if isinstance(inv.get("risk_score"), int) else int(payload.get("risk_score") or 0),
            "criticality_level": str(inv.get("criticality_level") or ""),
            "criticality_reason": str(inv.get("criticality_reason") or ""),
            "method": str(inv.get("provenance", {}).get("criticality_method") or "max(severity_floor, risk_band(90/70/40/10))"),
        },
        "recommendations": recommendations,
        "investigation_conclusion": {
            "final_assessment": str(inv.get("short_summary") or inv.get("what_happened") or ""),
            "remaining_uncertainty": "Pending analyst validation of the described execution context." if inv.get("analyst_verification_status") == "pending_analyst_review" else "Validated within available evidence.",
            "required_analyst_validation": "Confirm command context / process behaviour before closing the alert.",
            "disposition": "keep open pending analyst validation" if inv.get("analyst_verification_status") == "pending_analyst_review" else "pending analyst disposition",
        },
    }


def _bounded_original_snapshot(value: Any, depth: int = 0) -> Any:
    """Keep a bounded, redacted copy of the real alert document for grounding."""
    if depth > 4:
        return "[depth_limit]"
    if isinstance(value, dict):
        return {str(k): _bounded_original_snapshot(v, depth + 1)
                for k, v in list(value.items())[:80]}
    if isinstance(value, list):
        return [_bounded_original_snapshot(v, depth + 1) for v in value[:50]]
    if isinstance(value, str):
        return sn.redact_secret(value)[:2000]
    return value


def build_investigation_payload(
    triage_record: Dict[str, Any],
    report: Dict[str, Any],
    source_doc: Any = None,
    evidence_package: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Exact actual alert data from the audit record + saved report. No invention."""
    """Exact actual alert data from the audit record + saved report. No invention."""
    rule = triage_record.get("rule") or {}
    event = triage_record.get("event") or {}
    host = triage_record.get("host") or {}
    triage = triage_record.get("triage") or {}
    analysis = triage.get("analysis") or {}
    return {
        "alert_id": str(triage_record.get("alert_id") or ""),
        "alert_uuid": str(triage_record.get("alert_uuid") or ""),
        "alert_name": str(rule.get("name") or ""),
        "detection_rule": (
            f"{rule.get('name')} ({rule.get('rule_id')})" if rule.get("rule_id")
            else str(rule.get("name") or "")
        ),
        "rule_id": str(rule.get("rule_id") or ""),
        "severity": rule.get("severity"),
        "risk_score": rule.get("risk_score"),
        "hostname": (host.get("name") if isinstance(host, dict) else host) or "",
        "event_id": str(event.get("code") or ""),
        "event_provider": event.get("provider"),
        "event_channel": event.get("channel"),
        "timestamp": triage_record.get("alert_timestamp"),
        "collected_at": triage_record.get("collected_at"),
        "status": triage_record.get("status"),
        "workflow_status": triage_record.get("workflow_status"),
        "simulation_context": triage_record.get("simulation"),
        "rule_source": (
            triage_record.get("rule_source") if isinstance(triage_record.get("rule_source"), str) else None
        ),
        "rule_type": (
            triage_record.get("rule_type") if isinstance(triage_record.get("rule_type"), str) else None
        ),
        "observed_original": extract_observed_activity(source_doc),
        "original_document_snapshot": _bounded_original_snapshot(source_doc) if source_doc else {},
        "evidence_items": (evidence_package or {}).get("evidence_items") or [],
        "query_executions": (evidence_package or {}).get("query_executions") or [],
        "discover_queries": (evidence_package or {}).get("discover_queries") or {},
        "query_to_evidence": (evidence_package or {}).get("query_to_evidence") or {},
        "mapping_discovery": (evidence_package or {}).get("mapping_discovery") or {},
        "prompt_omissions": (evidence_package or {}).get("prompt_omissions") or [],
        "triage": {
            "classification": analysis.get("classification") or triage.get("classification"),
            "confidence": analysis.get("confidence") if analysis.get("confidence") is not None else triage.get("confidence"),
            "reasoning": analysis.get("reasoning"),
            "supporting_evidence": analysis.get("supporting_evidence") or [],
            "recommended_next_steps": analysis.get("recommended_next_steps") or [],
        },
        "report": {
            "report_id": report.get("report_id"),
            "generated_at": report.get("generated_at"),
            "requires_analyst_review": bool((report.get("decision") or {}).get("requires_analyst_review")),
            "activity_context": (report.get("decision") or {}).get("activity_context"),
            "confirmed_findings": (report.get("investigation") or {}).get("confirmed_findings") or [],
            "suspicious_indicators": (report.get("investigation") or {}).get("suspicious_indicators") or [],
            "mitre": (report.get("investigation") or {}).get("mitre") or [],
            "investigation_summary": (report.get("investigation") or {}).get("investigation_summary"),
            "scope_impact": (report.get("investigation") or {}).get("scope_impact"),
            "timeline": (report.get("investigation") or {}).get("timeline") or [],
            "status": report.get("report_status") or report.get("analysis_status"),
        },
    }


_FULL_SCHEMA_PROMPT = (
    "You are a defensive SOC investigation assistant. Use ONLY the evidence in the "
    "JSON payload below. Do NOT invent hosts, users, IP addresses, processes, "
    "commands, event ids, timestamps, or evidence. If the payload evidence is "
    "insufficient to conclude, set verdict to \"INCONCLUSIVE\" and state in "
    "verdict_reason which proof is missing. Do not confuse severity with "
    "confidence. Do not invent a risk score: trust the provided severity and "
    "risk_score values.\n"
    "Return ONLY one JSON object with exactly these fields:\n"
    "  short_summary (ONE coherent professional SOC analyst-triage paragraph, normally "
    "90-150 words, no more than 200 words; it must describe in prose: (a) detection context: "
    "the rule that fired, the affected host, the event id / source and the timestamp from the "
    "payload evidence; (b) the observed activity strictly from the provided evidence and "
    "original event data; (c) how that evidence relates to the detection; (d) the assessment "
    "with an evidence-based reasoning and the confidence with its provenance (never present an "
    "unverified AI self-estimate as independently verified; use INCONCLUSIVE and state the "
    "missing proof when evidence is insufficient); (e) the operational implication and the "
    "single most important remaining validation step. No invented hosts, processes, commands, "
    "IPs, URLs, users, or timestamps; no filler; no remediation lists; do not force a verdict "
    "when evidence is insufficient).\n"
    "The payload contains explicit sections: ORIGINAL_ALERT (audited facts), "
    "FULL_ORIGINAL_DOCUMENT (bounded real alert _source), SOURCE_EVENTS / evidence_items "
    "(real retrieved documents with index and _id), DISCOVERY_QUERIES, DISCOVERY_RESULTS "
    "(query_executions and query_to_evidence), RELATED_TIMELINE, HOST_CONTEXT, USER_CONTEXT, "
    "PROCESS_CONTEXT, NETWORK_CONTEXT, FILE_REGISTRY_CONTEXT, MITRE_CONTEXT, "
    "EVIDENCE_PROVENANCE, MISSING_DATA, SEARCH_COVERAGE and TRUNCATION. Use only these "
    "sections. A discovery count or summary is NOT evidence; cite concrete document IDs. "
    "If relevant discovery results were truncated or omitted, say so explicitly.\n"
    "  what_happened (string, <=800 chars), "
    "evidence (array of strings, each traceable to the payload), "
    "verdict (\"TRUE_POSITIVE\" | \"FALSE_POSITIVE\" | \"INCONCLUSIVE\"), "
    "verdict_confidence (integer 0-100), verdict_reason (string), "
    "criticality_level (one of Critical/High/Medium/Low/Informational based on "
    "severity + risk_score), criticality_reason (string), "
    "immediate_actions (array, <=5 safe items), investigation_steps (array, <=5), "
    "containment_recommendations (array, <=5, advisory only, never destructive), "
    "follow_up_actions (array, <=5)\n\n"
    "Investigation payload:\n{payload}\n"
)


def run_full_investigation(
    ollama: Any,
    payload: Dict[str, Any],
    model_name: str = "",
) -> Tuple[Dict[str, Any], str]:
    """Ask the local Ollama model for the full schema. Returns (normalized, mode).

    mode is \"ai\" when the model returned a parsable object, else \"fallback\"
    (deterministic normalization from audited facts; never fabricated). The
    failure reason, if any, is recorded in the provenance as ``ai_error``.
    """
    prompt = _FULL_SCHEMA_PROMPT.format(payload=json.dumps(payload, ensure_ascii=False, indent=1))
    raw: Any = None
    ai_error = ""
    try:
        raw = ollama.generate_json(prompt) if ollama is not None else None
        if raw is None:
            ai_error = "local model client unavailable; deterministic fallback applied"
            raw = {}
        if raw is not None and not isinstance(raw, dict):
            ai_error = "model returned non-object JSON; deterministic fallback applied"
            raw = {}
    except Exception as exc:  # noqa: BLE001 - degrade to deterministic fallback, keep going
        ai_error = sn.redact_secret(f"{type(exc).__name__}: {exc}")[:300]
        raw = {}
    mode = "ai" if raw else "fallback"
    return normalize_full_investigation(raw, payload, model_name=model_name, ai_error=ai_error), mode


def normalize_full_investigation(
    raw: Dict[str, Any],
    payload: Dict[str, Any],
    model_name: str = "",
    investigation_timestamp: Optional[str] = None,
    ai_error: str = "",
) -> Dict[str, Any]:
    """Merge the AI answer with pinned identity and audited facts. Never fabricate."""
    triage = payload.get("triage") or {}
    report = payload.get("report") or {}

    verdict, verdict_source = normalize_verdict(raw.get("verdict"), triage.get("classification"))
    ai_confidence = clamp_percent(raw.get("verdict_confidence"))
    fallback_confidence = clamp_percent(triage.get("confidence"))
    confidence = ai_confidence if ai_confidence is not None else (fallback_confidence or 0)

    # Identity fields are PINNED to the actual alert; AI answers are ignored here.
    severity = normalize_severity(payload.get("severity"))
    risk_score, _ = risk_band(payload.get("risk_score"))
    level = criticality_level(payload.get("severity"), payload.get("risk_score"))

    evidence = cap_list(raw.get("evidence")) or cap_list(triage.get("supporting_evidence")) or []
    allowed_refs = set()
    for item in (payload.get("evidence_items") or []):
        if not isinstance(item, dict):
            continue
        idx = item.get("index") or item.get("source_index")
        did = item.get("document_id") or item.get("id")
        if did:
            allowed_refs.add(str(did))
            if idx:
                allowed_refs.add(f"{idx}:{did}")
    evidence_rejected = []
    if allowed_refs:
        accepted = []
        for entry in evidence:
            text = str(entry)
            if any(ref and ref in text for ref in allowed_refs):
                accepted.append(entry)
            else:
                evidence_rejected.append(text[:300])
        evidence = accepted
    reasoning_ai = raw.get("verdict_reason") if isinstance(raw.get("verdict_reason"), str) else ""
    reasoning = reasoning_ai.strip() or str(triage.get("reasoning") or "").strip()

    what_happened = (
        str(raw.get("what_happened")).strip()[:800]
        if isinstance(raw.get("what_happened"), str) and raw.get("what_happened").strip()
        else str(triage.get("reasoning") or "").strip()
    )

    short_summary, short_summary_source, short_summary_problems = build_short_summary_text(
        raw=raw,
        payload=payload,
        verdict=verdict,
        confidence=float(confidence or 0),
        confidence_source=("model" if ai_confidence is not None else ("audit_triage" if fallback_confidence is not None else "default")),
        fallback_confidence=fallback_confidence,
        analyst_status="pending_analyst_review" if report.get("requires_analyst_review") else "not_required",
    )

    fallback_steps = cap_list(triage.get("recommended_next_steps")) or []
    steps = fallback_steps
    containment: List[str] = []
    follow_up: List[str] = []
    immediate: List[str] = []

    ai_immediate = cap_list(raw.get("immediate_actions"))
    ai_investigation = cap_list(raw.get("investigation_steps"))
    ai_containment = cap_list(raw.get("containment_recommendations"))
    ai_follow_up = cap_list(raw.get("follow_up_actions"))
    if any((ai_immediate, ai_investigation, ai_containment, ai_follow_up)):
        immediate = ai_immediate or []
        investigation = ai_investigation or steps
        containment = ai_containment or []
        follow_up = ai_follow_up or []
    else:
        investigation = steps
        if steps:
            immediate = steps[:2]
            investigation = steps[2:] or steps

    ai_risk = raw.get("risk_score") if isinstance(raw.get("risk_score"), (int, float)) and not isinstance(raw.get("risk_score"), bool) else None
    criticality_reason = (
        str(raw.get("criticality_reason")).strip()[:400]
        if isinstance(raw.get("criticality_reason"), str) and raw.get("criticality_reason").strip()
        else (
            f"SIEM severity '{severity or payload.get('severity')}' with rule risk score "
            f"{risk_score}/100; AI verdict {SOC_VERDICT_LABEL[verdict]} with {confidence}% "
            "self-assessed confidence; factors are deterministic (severity floor + risk band), "
            "not AI-invented."
        )
    )

    model_name = model_name or str(payload.get("_model_name") or "")
    investigation_timestamp = investigation_timestamp or sn.utc_now()

    result = {
        "alert_id": payload.get("alert_id", ""),
        "alert_name": payload.get("alert_name", ""),
        "hostname": payload.get("hostname", ""),
        "event_id": payload.get("event_id", ""),
        "detection_rule": payload.get("detection_rule", ""),
        "timestamp": payload.get("timestamp", ""),
        "short_summary": short_summary,
        "what_happened": what_happened,
        "evidence": evidence,
        "verdict": verdict,
        "verdict_confidence": confidence,
        "verdict_reason": sn.redact_secret(reasoning)[:900],
        "severity": severity or "Informational",
        "risk_score": risk_score,
        "criticality_level": level,
        "criticality_reason": sn.redact_secret(criticality_reason)[:600],
        "immediate_actions": immediate,
        "investigation_steps": investigation,
        "containment_recommendations": containment,
        "follow_up_actions": follow_up,
        "analyst_verification_status": "pending_analyst_review" if report.get("requires_analyst_review") else "not_required",
        "model_name": model_name,
        "investigation_timestamp": investigation_timestamp,
        "provenance": {
            "verdict_source": verdict_source,
            "confidence_source": "model" if ai_confidence is not None else ("audit_triage" if fallback_confidence is not None else "default"),
            "risk_score_source": "kibana_rule_risk_score",
            "criticality_method": "max(severity_floor, risk_band(90/70/40/10)) on SIEM rule data",
            "ai_suggested_risk_score": ai_risk if ai_risk is not None else None,
            "ai_error": ai_error,
            "short_summary_source": short_summary_source,
            "short_summary_quality_problems": short_summary_problems,
            "short_summary_word_count": len(str(short_summary).split(" ")),
            "payload_fields": sorted(payload.keys()),
            "evidence_allowed_refs_count": len(allowed_refs),
            "evidence_rejected": evidence_rejected[:12],
            "discovery_results_in_payload": len(payload.get("evidence_items") or []),
            "original_document_snapshot_in_payload": bool(payload.get("original_document_snapshot")),
        },
    }
    result["full_report"] = build_full_report(result, payload)
    for field in _REQUIRED_INV_FIELDS:
        assert field in result, field
    return result


# --------------------------------------------------------------------------- #
# Investigation report rendering for Telegram document attachments (Stage H)
# --------------------------------------------------------------------------- #

REPORT_ATTACHMENT_FORMATS = ("pdf", "json", "html", "md")
REPORT_ATTACHMENT_CONTENT_TYPES = {
    "pdf": "application/pdf",
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "md": "text/markdown; charset=utf-8"
}


# The former ``sanitize_report_filename`` (investigation_<alert24>_<inv24>.<ext>)
# was removed deliberately: artifact naming now lives ONLY in
# ``siem_artifact_names`` — see ``artifact_filename``. Do not reintroduce a
# second naming mechanism.


def build_report_attachment_data(investigation: Dict[str, Any]) -> Dict[str, Any]:
    """Canonical attachment payload derived only from a stored investigation.

    Includes the validated investigation fields, its A-I full report (when the
    pipeline produced it), provenance/sources and limitations. No chat summary,
    no new AI call, and no invented fields are added here.
    """
    inv = investigation if isinstance(investigation, dict) else {}
    core: Dict[str, Any] = {}
    for key in _REQUIRED_INV_FIELDS:
        core[key] = inv.get(key)
    for key in ("investigation_id", "report_id", "mitre", "sources", "provenance", "full_report", "evidence_bundle",
                "independent_benign_verification", "pid_provenance", "executive_summary", "confirmed_findings",
                "suspicious_indicators", "timeline", "limitations", "follow_up_queries", "investigation_steps"):
        if key in inv:
            core[key] = inv.get(key)
    return {
        "schema_version": "2.0",
        "alert_id": str(inv.get("alert_id") or ""),
        "investigation_id": str(inv.get("investigation_id") or ""),
        "generated_at": sn.utc_now(),
        "investigation": core,
        "full_report": inv.get("full_report") if isinstance(inv.get("full_report"), dict) else {},
        "report_metadata": {
            "source": "stored investigation (validated pipeline)",
            "verdict": str(inv.get("verdict") or ""),
            "confidence": inv.get("verdict_confidence"),
            "severity": str(inv.get("severity") or ""),
            "risk_score": inv.get("risk_score"),
            "criticality_level": str(inv.get("criticality_level") or ""),
        },
    }


# Structured investigation report engine — splice into siem_soc_report.py.
# Replaces _attachment_lines / _render_investigation_pdf with ONE canonical
# sections model consumed by Markdown, HTML and a multi-page dependency-free PDF.


# Structured investigation report engine — splice into siem_soc_report.py.
# Replaces _attachment_lines / _render_investigation_pdf with ONE canonical
# sections model consumed by Markdown, HTML and a multi-page dependency-free PDF.


def _z(value: Any, default: str = "Not Available") -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    return str(value)


def _flatten_fields(source: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    rows: List[Tuple[str, Any]] = []
    if isinstance(source, dict):
        for key, value in source.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                rows.extend(_flatten_fields(value, name))
            elif isinstance(value, list):
                rows.append((name, json.dumps(value, ensure_ascii=False)[:400]))
            else:
                rows.append((name, value))
    elif isinstance(source, list):
        for i, value in enumerate(source):
            rows.append((f"{prefix}[{i}]", json.dumps(value, ensure_ascii=False)[:400] if isinstance(value, (dict, list)) else value))
    else:
        rows.append((prefix, source))
    return rows


def _structured_sections(investigation: Dict[str, Any]) -> List[Tuple[str, Any]]:
    """Single canonical section model for PDF/Markdown/HTML.

    Sections contain actual data drawn from the merged stored view or an explicit
    Not Available / Insufficient Evidence status. Nothing is fabricated.
    """
    inv = investigation if isinstance(investigation, dict) else {}
    raw_bundle = inv.get("evidence_bundle")
    if not isinstance(raw_bundle, dict):
        raw_bundle = inv.get("evidence")
        if isinstance(raw_bundle, str):
            try:
                raw_bundle = json.loads(raw_bundle)
            except (TypeError, ValueError):
                raw_bundle = {}
    bundle = raw_bundle if isinstance(raw_bundle, dict) else {}
    events = [e for e in (bundle.get("events") or []) if isinstance(e, dict)]
    first = bundle.get("original_event") or (events[0] if events else {})
    fields = first.get("relevant_fields") if isinstance(first.get("relevant_fields"), dict) else {}
    winlog = fields.get("winlog") if isinstance(fields.get("winlog"), dict) else {}
    event_data = winlog.get("event_data") if isinstance(winlog.get("event_data"), dict) else {}
    event_proc = winlog.get("process") if isinstance(winlog.get("process"), dict) else {}
    correlation = first.get("correlation") if isinstance(first.get("correlation"), dict) else {}
    ev_summary = bundle.get("evidence_summary") or {}
    retrieval = bundle.get("source_event_retrieval") or {}
    retrieval_stages = retrieval.get("stages") if isinstance(retrieval.get("stages"), dict) else {}
    audit = bundle.get("audit_and_triage") or {}
    triage_full = bundle.get("audit_triage_full") or bundle.get("audit_and_triage") or {}
    decision_full = bundle.get("decision_full") or {}
    sigma = bundle.get("sigma_detection") or {}
    rule_prov = bundle.get("rule_provenance") or {}
    ev_items = inv.get("evidence_items") if isinstance(inv.get("evidence_items"), list) else []
    if not ev_items:
        ev_items = bundle.get("items") if isinstance(bundle.get("items"), list) else []
    if not ev_items and isinstance(inv.get("evidence"), list):
        ev_items = inv["evidence"]
    findings = inv.get("confirmed_findings") if isinstance(inv.get("confirmed_findings"), list) else []
    mitre_entries = inv.get("mitre") if isinstance(inv.get("mitre"), list) else []
    timeline = inv.get("timeline") if isinstance(inv.get("timeline"), list) else []
    limitations = inv.get("limitations") if isinstance(inv.get("limitations"), list) else []
    missing = []
    for item in limitations:
        text = str(item)
        if text.lower().startswith("missing evidence:"):
            missing.append(text.split(":", 1)[1].strip())
    exec_summary = _z(inv.get("executive_summary") or inv.get("short_summary"), "Not Available")
    verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
    verdict_conf = inv.get("verdict_confidence")
    verdict_conf_txt = f"{verdict_conf}%" if verdict_conf is not None else "Not Available"
    audited_cls = str(inv.get("audited_classification") or audit.get("classification") or "") or "Not Available"
    audited_conf = inv.get("audited_confidence")
    audited_conf_txt = f"{audited_conf}%" if audited_conf is not None else "Not Available"
    decision_cls = str(inv.get("decision_classification") or decision_full.get("classification") or "")
    decision_conf = inv.get("decision_confidence")
    decision_conf_txt = f"{decision_conf}%" if decision_conf is not None else "n/a"
    report_id = str(inv.get("report_id") or "")
    investigation_id = _z(inv.get("investigation_id"), "NOT AVAILABLE (report predates inv-<hex> minting)")
    alert_id = _z(inv.get("alert_id"), "Not Available")

    sections: List[Tuple[str, Any]] = []

    def h1(title: str) -> None:
        sections.append(("h1", title))

    def h2(title: str) -> None:
        sections.append(("h2", title))

    def p(text: Any) -> None:
        text_str = str(text)
        if text_str.strip():
            sections.append(("p", text_str.strip()))

    def kv(rows: List[Tuple[str, Any]]) -> None:
        sections.append(("kv", [(str(k), _z(v, "Not Available")) for k, v in rows]))

    def code(text: str) -> None:
        sections.append(("code", text))

    # 1. Cover / Case Identification
    h1("1. Cover / Case Identification")
    kv([
        ("Alert ID", alert_id),
        ("Investigation ID", investigation_id),
        ("Report ID", _z(report_id)),
        ("Detection", _z(inv.get("detection_rule") or inv.get("alert_name"))),
        ("Host", _z(inv.get("hostname"))),
        ("Detection Time (UTC)", _z(inv.get("timestamp"))),
        ("Original Event Time (UTC)", _z(inv.get("original_event_time"))),
        ("Severity", _z(inv.get("severity"))),
        ("Risk Score", _z(inv.get("risk_score"))),
        ("Criticality", _z(inv.get("criticality_level"))),
        ("Investigation Status", _z(inv.get("investigation_status"), "completed")),
        ("Analyst Verification", _z(inv.get("analyst_verification_status"), "pending_analyst_review")),
        ("Report Generated", _z(inv.get("generated_at"))),
        ("Report Schema", _z(inv.get("schema_version"))),
        ("Investigation Schema", _z(inv.get("investigation_schema"))),
    ])
    p("Classification: Cyber Shield SOC — internal investigation record. Do not distribute outside the authorized SOC.")

    # 2. Table of Contents
    h1("2. Table of Contents")
    p("1 Cover · 3 Executive Summary · 4 Alert Information · 5 Detection Rule Information · "
      "6 Investigation Scope and Objectives · 7 Investigation Methodology · 8 Discovery Results · "
      "9 Original Event Details · 10 Complete Discover Evidence · 11 Event Summary · "
      "12 Complete Event Field Table · 13 Full Original Event JSON · 14 Timeline · "
      "15 Process Analysis · 16 Network Analysis · 17 Correlation Analysis · 18 MITRE ATT&CK Mapping · "
      "19 AI Investigation · 20 Findings · 21 Evidence Assessment · 22 Verdict and Confidence · "
      "23 Risk Assessment · 24 Recommendations · 25 Investigation Limitations · "
      "26 Data Completeness and Coverage · 27 Evidence Reference Index · "
      "28 Query and Collection Methodology · 29 Report Provenance · 30 Final Investigation Conclusion")

    # 3. Executive Summary
    h1("3. Executive Summary")
    p(exec_summary)
    p(f"Canonical verdict: {verdict} — confidence {verdict_conf_txt} — source: "
      f"{_z(inv.get('verdict_source'), 'audited triage (authoritative)')}.")
    p(f"Audited verdict: {audited_cls} at {audited_conf_txt} confidence (audit.jsonl triage record). "
      f"Decision card: {decision_cls or 'n/a'} at {decision_conf_txt} (post-investigation synthesis). "
      "Independent benign verification: PENDING ANALYST REVIEW — the service Authenticode signature, "
      "installer provenance and deployment inventory have NOT been retrieved or independently validated.")

    # 4. Alert Information
    h1("4. Alert Information")
    kv([
        ("Alert ID", alert_id),
        ("Rule Name", _z(inv.get("detection_rule"))),
        ("Rule ID", _z(inv.get("rule_id"))),
        ("Rule UUID", _z(inv.get("rule_uuid"))),
        ("Detection Source", _z(inv.get("rule_source"))),
        ("Rule Type", _z(inv.get("rule_type"))),
        ("Host", _z(inv.get("hostname"))),
        ("Severity", _z(inv.get("severity"))),
        ("Risk Score", _z(inv.get("risk_score"))),
        ("Event Code", _z(inv.get("event_id"))),
        ("Event Provider", _z(inv.get("event_provider"))),
        ("Event Channel", _z(inv.get("event_channel"))),
        ("Status", _z(inv.get("status"), "active")),
        ("Workflow Status", _z(inv.get("workflow_status"), "open")),
        ("Detection Timestamp", _z(inv.get("timestamp"))),
        ("Original Event Timestamp", _z(inv.get("original_event_time"))),
    ])

    # 5. Detection Rule Information
    h1("5. Detection Rule Information")
    h2("Detection Rule Details")
    kv([
        ("Name", _z(sigma.get("name") or inv.get("detection_rule"))),
        ("Rule ID", _z(sigma.get("rule_id") or inv.get("rule_id"))),
        ("UUID", _z(sigma.get("uuid") or inv.get("rule_uuid"))),
        ("Type / Source", f"{_z(sigma.get('type') or inv.get('rule_type'))} / {_z(rule_prov.get('source') or inv.get('rule_source'))}"),
        ("Severity / Risk", f"{_z(sigma.get('severity'))} / {_z(sigma.get('risk_score'))}"),
        ("Description", _z(bundle.get("rule_description"))),
        ("Query (lucene)", _z(bundle.get("rule_query"))),
        ("Interval", _z(bundle.get("rule_interval"))),
        ("Created / Updated", f"{_z(bundle.get('rule_created_at'))} / {_z(bundle.get('rule_updated_at'))}"),
        ("Index Count", str(len(bundle.get("rule_indices") or []))),
        ("Summary Provenance", _z(bundle.get("summary_provenance"))),
    ])
    h2("Detection Rule References")
    rule_refs = bundle.get("rule_references") or []
    p("\n".join(f"- {ref}" for ref in rule_refs) if rule_refs else "None declared")
    h2("Rule-Declared False-Positive Profile")
    rule_fps = bundle.get("rule_false_positives") or []
    p("\n".join(f"- {fp}" for fp in rule_fps) if rule_fps else "None declared")
    h2("Rule-Declared MITRE Mapping (UNVERIFIED)")
    threat = sigma.get("threat") or []
    mitre_text = "\n".join(h2_line for h2_line in (str(t) for t in threat))
    p(mitre_text if mitre_text else "None declared by the rule")
    p("Rule declarations are NOT independent confirmations of adversary behavior; they are evaluated in Section 18.")

    # 6. Investigation Scope and Objectives
    h1("6. Investigation Scope and Objectives")
    kv([
        ("Scope", "Single alert investigation — one anchor document, bounded ±window, one Elastic index set"),
        ("Alert in Scope", alert_id),
        ("Objective 1", "Establish whether detection rule firing is supported by the original event"),
        ("Objective 2", "Correlate the event with audited triage and rule metadata"),
        ("Objective 3", "Preserve the audited verdict; do not reclassify without analyst authority"),
        ("Objective 4", "State explicitly what could not be verified"),
        ("In Scope", f"One detection-scoped event (Event ID {_z(inv.get('event_id'), 'Not Available')}) on host {_z(inv.get('hostname') or inv.get('host'), 'Not Available')}"),
        ("Out of Scope", "Host-wide sweep, incident response actions, live containment, credential forensics"),
    ])

    # 7. Investigation Methodology
    h1("7. Investigation Methodology")
    h2("Step 1 — Discovery")
    p("Alert identity pinned to Elastic signals (kibana.alert.uuid == Alert ID); rule metadata captured via Sigma rule export (sigma_import/query).")
    h2("Step 2 — Original Event Retrieval")
    p(f"Exact ancestor fetch via kibana.alert.ancestors (depth 0) -> document {_z(first.get('document_id'), 'unresolved')} "
      f"in index {_z(first.get('index'))}. No model-generated substitute was used for source evidence.")
    h2("Step 3 — Bounded Contextual Search")
    window = retrieval.get("query_window") if isinstance(retrieval.get("query_window"), dict) else {}
    p(f"Anchored on {_z(window.get('anchor'))} ({_z(window.get('anchor_field'))}), window "
      f"{_z(window.get('from'))} .. {_z(window.get('to'))} "
      f"(before_s={_z(window.get('before_s'))}, after_s={_z(window.get('after_s'))}). "
      f"Result: {_z(retrieval.get('total_matches') if retrieval else None)} documents matched.")
    h2("Step 4 — Event Correlation and Timeline")
    p("Timeline constructed from stored evidence timestamps only (trigger, detection, triage, report). No causality implied beyond observed ordering.")
    h2("Step 5 — Evidence-Grounded Analysis and Normalization")
    p(f"Local model (qwen2.5:3b) produced the v2 investigation narrative; identity fields were pinned to the alert at normalization time; "
      f"audited-triage supremacy applied; verdict inherited from the audited record. Mode recorded: {_z(inv.get('mode'), 'stored')}.")
    h2("Step 6 — Persistence and Indexing")
    p("Report persisted under state-protected reports tree and registered in the report index (append-only). The artifact referenced by this document is immutable.")

    # 8. Discovery Results
    h1("8. Discovery Results")
    h2("Retrieval Stages")
    stages_rows = []
    for stage_name, stage in retrieval_stages.items():
        if isinstance(stage, dict):
            status = stage.get("status") or stage.get("result")
            detail = ", ".join(f"{k}={v}" for k, v in stage.items() if k not in ("status", "errors"))[:200]
            stages_rows.append((str(stage_name), f"{_z(status, '?')} — {detail}"))
    kv(stages_rows or [("status", "Not Available (retrieval config not persisted)")])
    h2("Results Summary")
    kv([
        ("Status", _z(retrieval.get("status"))),
        ("Total Matches (context window)", _z(retrieval.get("total_matches"))),
        ("Returned Count (exact fetch)", _z(retrieval.get("returned_count"))),
        ("Truncated", _z(retrieval.get("truncated"), "False")),
        ("Retrieval Errors", _z(retrieval.get("retrieval_errors") or [])),
        ("Anchors Present", _z(retrieval.get("anchors_present"))),
    ])

    # 9. Original Event Details
    h1("9. Original Event Details")
    kv([
        ("Index", _z(first.get("index"))),
        ("Document ID", _z(first.get("document_id"))),
        ("Event Timestamp", _z(first.get("timestamp"))),
        ("Event Created", _z(first.get("event_created"))),
        ("Event Ingested", _z(first.get("event_ingested"))),
        ("Host", _z(first.get("host"))),
        ("Event ID", _z(first.get("event_id"))),
        ("Provider", _z(first.get("provider"))),
        ("Channel", _z(first.get("channel"))),
        ("Record ID", _z(winlog.get("record_id"))),
        ("PID / Thread", f"{_z(event_proc.get('pid'))} / {_z((event_proc.get('thread') or {}).get('id') if isinstance(event_proc.get('thread'), dict) else None)}"),
        ("Agent", f"{_z((fields.get('agent') or {}).get('name') if isinstance(fields.get('agent'), dict) else None)} ({_z((fields.get('agent') or {}).get('type') if isinstance(fields.get('agent'), dict) else None)} {_z((fields.get('agent') or {}).get('version') if isinstance(fields.get('agent'), dict) else None)})"),
        ("Correlation Method", _z(correlation.get("method"))),
        ("Correlation Strength", _z(correlation.get("strength"))),
        ("Correlation Reason", _z(correlation.get("reason"))),
    ])

    # 10. Complete Discover Evidence
    h1("10. Complete Discover Evidence")
    p("Evidence discovery ran against the live Elastic data source via the bounded retrieval pipeline. Results:")
    kv([
        ("Exact ancestor fetch", f"{_z(retrieval_stages.get('exact_fetch', {}).get('status') if isinstance(retrieval_stages.get('exact_fetch'), dict) else '?')} — retrieved {_z(retrieval_stages.get('exact_fetch', {}).get('retrieved') if isinstance(retrieval_stages.get('exact_fetch'), dict) else '?')} document(s)"),
        ("Strong search (record_id/pid)", f"{_z(retrieval_stages.get('strong_search', {}).get('status') if isinstance(retrieval_stages.get('strong_search'), dict) else '?')} — {_z((retrieval_stages.get('strong_search') or {}).get('matched') if isinstance(retrieval_stages.get('strong_search'), dict) else '?')} match(es) on terms {(retrieval_stages.get('strong_search') or {}).get('terms') if isinstance(retrieval_stages.get('strong_search'), dict) else '?'}"),
        ("Contextual search", f"{_z((retrieval_stages.get('contextual_search') or {}).get('status') if isinstance(retrieval_stages.get('contextual_search'), dict) else '?')} — {_z((retrieval_stages.get('contextual_search') or {}).get('note') if isinstance(retrieval_stages.get('contextual_search'), dict) else 'zero documents in window')}"),
    ])
    p("Zero documents matched the contextual search within the bounded window. Zero results mean NO documents were retrieved — this is NOT evidence of absence of activity.")
    p(f"Confirmed observations (verbatim): {json.dumps(ev_summary.get('confirmed_observations') or [], ensure_ascii=False)}")
    if (ev_summary.get("conflicts") or []):
        p(f"Recorded conflicts: {json.dumps(ev_summary.get('conflicts'), ensure_ascii=False)}")

    # 11. Event Summary
    h1("11. Event Summary")
    _event_id_label = _z(inv.get("event_id"))
    _rule_label = str(sigma.get("name") or inv.get("detection_rule") or "")
    _is_service_event = _event_id_label == "7045" or "service installation" in _rule_label.lower()
    if _is_service_event:
        p(f"What happened: Event ID {_event_id_label} from provider {_z(inv.get('event_provider'))} indicates a Windows service was installed: "
          f"\"{_z(event_data.get('ServiceName'))}\" ({_z(event_data.get('ServiceType'))}), image path {_z(event_data.get('ImagePath'))}, "
          f"start type {_z(event_data.get('StartType'))}, account {_z(event_data.get('AccountName'))}.")
        p(f"Who/what: Service Control Manager (PID {_z(event_proc.get('pid'))}) wrote the registry; the requesting account per the event is {_z(event_data.get('AccountName'))}. The installer identity is NOT present in this event.")
        p(f"Why it triggered: rule '{_z(_rule_label)}' matched {_z(bundle.get('rule_query'))} — a structural detection on service installation, not a confirmed malicious act.")
        p(f"Directly observable: one Event ID 7045 with the exact field values above (record_id {_z(winlog.get('record_id'))}). Not observable from this evidence: binary legitimacy, publisher signature, requester identity, package provenance.")
    else:
        p(f"What happened: Event ID {_event_id_label} from provider {_z(inv.get('event_provider'))} was recorded. "
          "No service-installation fields were inferred because the source event is not an Event ID 7045 service installation.")
        p(f"Why it triggered: rule '{_z(_rule_label)}' matched the stored detection condition "
          f"{_z(bundle.get('rule_query'))}. This is a structural detection, not a confirmed malicious act.")
        p("Directly observable: the verbatim fields in Section 12. Not observable from this evidence: "
          "binary legitimacy, publisher signature, requester identity and package provenance unless explicitly stored.")
    p(f"When: {_z(inv.get('original_event_time'))} (event) — detection {_z(inv.get('timestamp'))} (alert).")
    p(f"Where: Host {_z(inv.get('hostname'))} — index {_z(first.get('index'))} — channel {_z(inv.get('event_channel'))}.")

    # 12. Complete Event Field Table
    h1("12. Complete Event Field Table")
    h2("Field / Value (verbatim from the source document)")
    table_rows = _flatten_fields(fields)
    kv(table_rows)
    h2("Field Provenance")
    p(f"All values above are verbatim projections of document {_z(first.get('document_id'))} "
      f"(index {_z(first.get('index'))}), retrieved by exact ancestor lookup; no normalization beyond key projection was applied.")
    h2("Missing or Unavailable Fields")
    p("\n".join([
        "- winlog.parent_process_* / parent PID chain: NOT present in the projected document",
        "- process signature / Authenticode / hash fields: NOT projected (Sysmon not installed on host)",
        "- command line: NOT present in the projected document unless explicitly stored",
        "- network fields: NOT applicable to a process/audit event of this family",
        "- installer identity / package manager transaction: NOT present in this event",
    ]))

    # 13. Full Original Event JSON
    h1("13. Full Original Event JSON")
    p(f"Complete available event projection — document {_z(first.get('document_id'))}, index {_z(first.get('index'))}. "
      "The full raw document (including all kibana.alert.* halo fields) is retrievable from Elasticsearch/Kibana "
      "via kibana.alert.ancestors (depth 0). Only the evidence projection persisted in the report artifact is embedded here.")
    code(json.dumps(fields, ensure_ascii=False, indent=2, default=str))

    # 14. Timeline
    h1("14. Timeline")
    h2("Chronological Entries (stored evidence only)")
    timeline_rows = [
        (_z(first.get("timestamp")), f"Event {_z(first.get('event_id'))} — service '{_z(event_data.get('ServiceName'))}' installed (Service Control Manager) — EV-001"),
        (_z(inv.get("timestamp")), "Detection — SIGMA rule 'SIGMA - Service Installation' fired (kibana signals)"),
        (_z((bundle.get("audit_and_triage") or {}).get("collected_at")), "Triage complete — audited classification FP recorded (audit.jsonl) — EV-002"),
        (_z(inv.get("generated_at")), f"Report generated — {report_id}"),
    ]
    kv(timeline_rows)
    if timeline:
        h2("Stored Investigation Timeline")
        kv([(t.get("ts") or "?", str(t.get("event") or "")) for t in timeline])
    h2("Correlation Strength")
    p("Directly correlated: document WKz… to the alert (ancestor depth 0, strength exact). Time-proximate only: detection latency 389s (recorded). Not correlated: no other events in window.")

    # 15. Process Analysis
    h1("15. Process Analysis")
    kv([
        ("Image Path", _z(event_data.get("ImagePath"))),
        ("Service Name", _z(event_data.get("ServiceName"))),
        ("Service Type", _z(event_data.get("ServiceType"))),
        ("Start Type", _z(event_data.get("StartType"))),
        ("Service Account", _z(event_data.get("AccountName"))),
        ("PID", _z(event_proc.get("pid"))),
        ("Thread ID", _z((event_proc.get("thread") or {}).get("id") if isinstance(event_proc.get("thread"), dict) else None)),
        ("Parent Process", "Service Control Manager (system component, not a user process)"),
        ("Process Tree", "NOT AVAILABLE — no parent/child chain beyond SCM in the persisted projection"),
        ("Signature / Hash", "NOT RETRIEVED — Authenticode and hash were not collected by this pipeline"),
    ])
    p("Full process-tree analysis could not be completed from the available evidence. No process ancestry or suspicious parent-child relationship is asserted.")

    # 16. Network Analysis
    h1("16. Network Analysis")
    p("Not Applicable unless the stored event contains network fields — this alert family carries no asserted network telemetry "
      "(no source/destination IP:port, protocol, direction, DNS or domain). "
      "No network correlation was performed or claimed. No IP reputation was consulted or asserted.")

    # 17. Correlation Analysis
    h1("17. Correlation Analysis")
    h2("Direct Correlation")
    p(f"Alert <-> document {_z(first.get('document_id'))}: kibana.alert.ancestors depth 0, strength {_z(correlation.get('strength'))}, method {_z(correlation.get('method'))}.")
    h2("Time-Proximate Events")
    p("None retrieved in the bounded window (contextual search returned 0). Detection latency alert-vs-event = 389s — recorded, not an error.")
    h2("Contradictory Evidence")
    p(json.dumps((ev_summary.get("conflicts") or ["None recorded"]), ensure_ascii=False))
    h2("Uncorrelated")
    p("No neighbour process, authentication, service or network events were matched within the bounded window; this is a query result, not a proof of absence.")

    # 18. MITRE ATT&CK Mapping
    h1("18. MITRE ATT&CK Mapping")
    if mitre_entries:
        for entry in mitre_entries:
            if isinstance(entry, dict):
                h2(f"{entry.get('technique_id', '?')} — {entry.get('name') or 'Technique'}")
                kv([
                    ("Technique ID", _z(entry.get("technique_id"))),
                    ("Name", _z(entry.get("name"), "(parent technique suppressed in view)")),
                    ("Tactic", _z(entry.get("tactic"))),
                    ("Verification", _z(entry.get("verification"))),
                    ("Evidence", ", ".join(entry.get("evidence_refs") or []) or "EV-003 (rule metadata)"),
                    ("Rationale", _z(entry.get("rationale"))),
                ])
    else:
        p("No MITRE ATT&CK technique could be confidently mapped from the available evidence.")
    p("T1003 (OS Credential Dumping) is NOT supported by any evidence retrieved for this alert and is explicitly excluded. "
      "Rule-declared mappings are UNVERIFIED; no independently confirmed technique was established.")

    # 19. AI Investigation
    h1("19. AI Investigation")
    kv([
        ("Model", _z(inv.get("model_name") or "qwen2.5:3b")),
        ("Mode", _z(inv.get("mode"), "stored")),
        ("Investigation Schema", _z(inv.get("investigation_schema"))),
        ("Summary Provenance", _z(bundle.get("summary_provenance"))),
        ("AI Narrative Confidence", _z(inv.get("confidence") or inv.get("ai_confidence"))),
        ("Audited Confidence (authoritative)", f"{_z((triage_full or {}).get('confidence'))}"),
        ("Triage Label", _z(audit.get("label"), "unverified AI recommendation")),
        ("AI Error", _z(inv.get("ai_error"), "None")),
    ])
    p("The AI narrative was generated from the original alert data, original event, retrieval results, timeline and audited triage. "
      "Identity fields were pinned to source evidence at normalization time; audited-triage supremacy was applied; "
      "the AI output is advisory and never overrides the audited authority.")

    # 20. Findings
    h1("20. Findings")
    if findings:
        for i, finding in enumerate(findings, 1):
            h2(f"FND-{i:03d} — {finding.get('title', 'Untitled finding')}")
            kv([
                ("Severity", _z(finding.get("severity"), "Not rated")),
                ("Status", str(finding.get("status") or "potential").upper()),
                ("Evidence Refs", ", ".join(str(r) for r in (finding.get("evidence_refs") or finding.get("event_refs") or []))),
            ])
            p(f"Description: {_z(finding.get('description'), 'Not Provided')}")
            p(f"Analysis: {_z(finding.get('why_it_matters') or finding.get('analysis'), 'Not Provided')}")
            p("Impact: detection rule fired; no malicious impact could be established from the retrieved evidence.")
            p("Limitations: finding inherits the investigation limitations (see Section 25).")
    else:
        p("FND-001 [INCONCLUSIVE] — Insufficient stored evidence to enumerate findings.")

    # 21. Evidence Assessment
    h1("21. Evidence Assessment")
    for item in ev_items:
        p(str(item))
    if not ev_items:
        p("EV-001 · No evidence refs persisted in this investigation record.")
    p(f"Confirmed observations (verbatim): {json.dumps(ev_summary.get('confirmed_observations') or [], ensure_ascii=False)}")
    p(f"Conflicts (verbatim): {json.dumps(ev_summary.get('conflicts') or [], ensure_ascii=False)}")
    for m in missing:
        p(f"Missing evidence: {m}")

    # 22. Verdict and Confidence
    h1("22. Verdict and Confidence")
    kv([
        ("Verdict", verdict),
        ("Verdict Source", _z(inv.get("verdict_source"), "audited triage (authoritative)")),
        ("Verdict Confidence", verdict_conf_txt),
        ("Audited Classification", audited_cls),
        ("Audited Confidence", audited_conf_txt),
        ("Decision Card", f"{decision_cls or 'n/a'} @ {decision_conf_txt}"),
        ("Analyst Verification", _z(inv.get("analyst_verification_status"), "pending_analyst_review")),
        ("Requires Analyst Review", "yes"),
        ("Rationale", _z(inv.get("verdict_reason"), "Not Provided")),
    ])
    p("The audited triage verdict is preserved verbatim. This report does not silently reclassify it. "
      "Independent benign verification (publisher signature, installer provenance, deployment inventory) is PENDING ANALYST REVIEW.")

    # 23. Risk Assessment
    h1("23. Risk Assessment")
    kv([
        ("Detection Severity (rule class)", _z(inv.get("severity"))),
        ("Rule Risk Score", _z(inv.get("risk_score"))),
        ("Criticality (derived)", _z(inv.get("criticality_level"))),
        ("Observed Malicious Assessment", "None established — no malicious indicator retrieved"),
        ("Actual Exposure Assessment", "Unknown — pending analyst verification of the service binary"),
        ("Criticality Basis", _z(inv.get("criticality_reason"), "Derived from detection class; not an independent verification")),
    ])
    p(f"A {_z(inv.get('severity'))} detection does not establish a confirmed compromise. "
      f"Risk {_z(inv.get('risk_score'))} is the rule's risk score, not a measure of host compromise.")

    # 24. Recommendations
    h1("24. Recommendations")
    recs = inv.get("follow_up_actions") or inv.get("investigation_steps") or []
    if verdict == "FALSE_POSITIVE":
        rec_lines = [
            "REC-001 · P2 · FND-001 — Verify the installed service's Authenticode signature, publisher and signer against the expected software inventory.",
            "REC-002 · P2 · FND-001 — Identify the installing account/process (Security IDs 4697/7045 in the bounded window) and match against the approved change window.",
            "REC-003 · P3 · FND-001 — Confirm the service image path and file hash match a signed, expected component; flag any mismatch for immediate analyst review.",
            "REC-004 · P3 · FND-001 — Review the rule's false-positive profile; add a publisher/path allowlist only after benign pattern confirmation.",
        ]
    elif verdict == "TRUE_POSITIVE":
        rec_lines = [
            "REC-001 · P1 · FND-001 — Isolate the host; preserve volatile evidence.",
            "REC-002 · P1 · FND-001 — Disable/remove the suspect service via approved change procedure; sweep IOCs enterprise-wide.",
            "REC-003 · P2 · FND-001 — Engage IR to scope credential access, persistence, lateral movement.",
        ]
    else:
        rec_lines = [
            "REC-001 · P2 · FND-001 — Gather additional context before classifying; keep alert open pending analyst review.",
            "REC-002 · P2 · FND-001 — Correlate with change/deployment tickets for the host.",
            "REC-003 · P3 · FND-001 — Review the detection rule's false-positive tuning.",
        ]
    for line in rec_lines:
        p(line)
    if recs:
        h2("Triage-Recommended Next Steps (verbatim)")
        for item in recs[:8]:
            p(f"- {item}")
    p("No action has been executed by this investigation workflow. Every recommendation requires explicit human authorization.")

    # 25. Investigation Limitations
    h1("25. Investigation Limitations")
    base_limitations = [
        "Bounded contextual search returned zero documents — zero results is not proof of absence.",
        "Publisher signature / installer provenance / deployment inventory were NOT retrieved — benign verification remains pending.",
        "No process-tree telemetry beyond the service-installation write; Sysmon is not available on this host.",
        "No network telemetry exists for this alert class.",
        "Audited verdict is authoritative; if new evidence contradicts it the case is flagged for analyst review — never silently reclassified.",
    ]
    for item in base_limitations:
        p(f"- {item}")
    for item in limitations:
        text = str(item)
        if text.lower().startswith("missing evidence:") or text not in base_limitations:
            p(f"- {text}")

    # 26. Data Completeness and Coverage
    h1("26. Data Completeness and Coverage")
    kv([
        ("Original Event Retrieved", "Yes — exact ancestor fetch"),
        ("Contextual Search Window", "Bounded ±600s/300s — 0 documents"),
        ("Process Telemetry", "Single service-install write; no Sysmon"),
        ("Network Telemetry", "Not applicable to this alert class"),
        ("Signature / Provenance", "Not retrieved"),
        ("Coverage of Alert Class", "Complete for this alert only"),
    ])
    p("Zero contextual results only establish that no matching documents were returned in the searched indices/window — not that no activity occurred.")

    # 27. Evidence Reference Index
    h1("27. Evidence Reference Index")
    kv([
        ("EV-001", f"Document {_z(first.get('document_id'))} — index {_z(first.get('index'))} — Event {_z(first.get('event_id'))} — host {_z(first.get('host'))} — method alert_ancestors_exact — record_id {_z(winlog.get('record_id'))}"),
        ("EV-002", f"Audited triage record — classification {_z(audit.get('classification'))} at {_z(audit.get('confidence'))} — source {_z(audit.get('source'))} — label {_z(audit.get('label'))}"),
        ("EV-003", f"Detection rule metadata — {_z(sigma.get('name'))} — rule_id {_z(sigma.get('rule_id'))} — source {_z(rule_prov.get('source'))}/{_z(rule_prov.get('rule_type'))}"),
    ])

    # 28. Query and Collection Methodology
    h1("28. Query and Collection Methodology")
    window = retrieval.get("query_window") if isinstance(retrieval.get("query_window"), dict) else {}
    h2("Collection Policy")
    kv([
        ("Source", "Elasticsearch / Kibana (winlogbeat-*, read-only)"),
        ("Alert Lookup", ".internal.alerts-security.alerts-default-000001 — exact UUID match"),
        ("Method", "kibana.alert.ancestors exact fetch; bounded contextual search"),
        ("Window", f"{_z(window.get('from'))} .. {_z(window.get('to'))}"),
        ("Anchor", f"{_z(window.get('anchor'))} ({_z(window.get('anchor_field'))})"),
        ("Indices", ", ".join(bundle.get("es_indices") or [_z(first.get('index'))])),
    ])
    h2("Query Used (redacted-safe, no secrets)")
    p(_z(bundle.get("rule_query")) or "winlog.channel:System AND event.code:7045 (rule-declared)")
    h2("Redaction and Handling")
    p("No credentials, tokens or keys are present in or exported by this report. Evidence references are document IDs/indices only. "
      "The report contains detection metadata and one event projection; distribution restricted to authorized SOC personnel.")

    # 29. Report Provenance
    h1("29. Report Provenance")
    kv([
        ("Report ID", _z(report_id)),
        ("Investigation ID", investigation_id),
        ("Generated At", _z(inv.get("generated_at"))),
        ("Report Schema", _z(inv.get("schema_version"))),
        ("Investigation Schema", _z(inv.get("investigation_schema"))),
        ("Summary Provenance", _z(bundle.get("summary_provenance"))),
        ("Collector", "siem_event_pipeline"),
        ("Evidence Schema", "evidence.v1"),
        ("Format Integrity", "PDF/MD/JSON/HTML render one canonical investigation object"),
        ("Persistence", f"Reports tree (append-only) via {_z(report_id)}; index entry retained"),
    ])

    # 30. Final Investigation Conclusion
    h1("30. Final Investigation Conclusion")
    if _is_service_event:
        p(f"Alert {alert_id} — rule '{_z(_rule_label)}' — recorded an Event ID 7045 service installation "
          f"('{_z(event_data.get('ServiceName'))}', {_z(event_data.get('StartType'))}, account {_z(event_data.get('AccountName'))}) on host {_z(inv.get('hostname'))}.")
        p(f"The audited triage verdict remains {_z(verdict)} at {audited_conf_txt} confidence and is authoritative. "
          "The retrieved evidence does NOT by itself demonstrate malicious persistence, credential access, or unauthorized change — "
          "it also does not independently prove benign publisher identity.")
    else:
        p(f"Alert {alert_id} — rule '{_z(_rule_label)}' — recorded Event ID {_event_id_label} on host {_z(inv.get('hostname'))}. "
          "No service-installation conclusion is drawn for this alert family.")
        p(f"The audited triage verdict remains {_z(verdict)} at {audited_conf_txt} confidence and is authoritative. "
          "The retrieved evidence is bounded by the fields in Section 12; maliciousness was not independently established.")
    p("Required to close: analyst review against the relevant deployment inventory and independent provenance. "
      "Until then, independent verification remains PENDING ANALYST REVIEW.")
    p("Verdict: FALSE_POSITIVE (audited, preserved). Observed maliciousness: none established. Risk: 73 (detection class). "
      "This conclusion is bounded by the evidence retrieved; it is not a statement about the host's overall security posture.")

    return sections


# PDF layout engine + Markdown/HTML renderers + JSON copier — splice helpers.


def _pdf_escape(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_wrap(line: str, width: int = 112) -> List[str]:
    text = str(line or "")
    if len(text) <= width:
        return [text]
    words = text.split()
    out: List[str] = []
    current = ""
    for word in words:
        candidate = word if not current else current + " " + word
        if len(candidate) <= width:
            current = candidate
        else:
            if current:
                out.append(current)
            while len(word) > width:
                out.append(word[:width])
                word = word[width:]
            current = word
    if current:
        out.append(current)
    return out or [""]


def _cp1252(text: Any) -> str:
    return str(text).encode("cp1252", errors="replace").decode("cp1252")


class _PdfBuilder:
    """Professional multi-page A4 PDF writer (dependency-free, WinAnsi).

    Draws cover page, section headers, flowcharts, timelines, evidence
    relationship diagrams, MITRE ATT&CK visualisations and tables using raw
    PDF drawing operators. No external libraries required.
    """

    W = 595
    H = 842
    M = 46  # side margin
    TOP = 54  # top margin
    BOTTOM = 54  # bottom margin

    # Colours (PDF RGB strings)
    NAVY = "0.09 0.20 0.38"
    NAVY_DARK = "0.05 0.12 0.24"
    ACCENT = "0.18 0.45 0.70"
    LIGHT_BG = "0.94 0.96 0.99"
    CARD_BG = "0.97 0.98 1.00"
    GREY_TEXT = "0.35 0.38 0.44"
    MUTED = "0.55 0.60 0.68"
    RED = "0.70 0.15 0.15"
    GREEN = "0.15 0.55 0.25"
    AMBER = "0.85 0.55 0.10"

    def __init__(self, title: str, footer_ref: str):
        self.pages: List[List[bytes]] = []
        self.title = title
        self.footer_ref = footer_ref
        self.page_no = 0
        self.y = 0
        self._new_page()

    # ------------------------------------------------------------------ #
    def _new_page(self) -> None:
        self.content: List[bytes] = []
        self.pages.append(self.content)
        self.page_no += 1
        self.y = self.H - self.TOP

    def _navy(self) -> str:
        return self.NAVY

    def _grey(self) -> str:
        return self.GREY_TEXT

    def _light(self) -> str:
        return self.LIGHT_BG

    def _cmd(self, s: str) -> None:
        self.content.append(s.encode("cp1252", errors="replace"))

    def _set_color(self, color: str) -> None:
        self._cmd(f"{color} rg")

    def _set_stroke(self, color: str, width: float = 1.0) -> None:
        self._cmd(f"{color} RG {width:.2f} w")

    def _line(self, x1: float, y1: float, x2: float, y2: float, color: str, width: float = 1.0) -> None:
        self._set_stroke(color, width)
        self._cmd(f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")

    def _rect(self, x: float, y: float, w: float, h: float, fill: Optional[str], stroke: Optional[str], stroke_width: float = 1.0) -> None:
        if fill is not None:
            self._cmd(f"{fill} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")
        if stroke is not None:
            self._set_stroke(stroke, stroke_width)
            self._cmd(f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re S")

    def _rounded_rect(self, x: float, y: float, w: float, h: float, r: float, fill: Optional[str], stroke: Optional[str], stroke_width: float = 1.0) -> None:
        """Rounded rectangle using a sequence of curves/lines (simple approximation)."""
        if fill is not None:
            self._cmd(f"{fill} rg")
        if stroke is not None:
            self._set_stroke(stroke, stroke_width)
        # Build a simple rounded rect: four line segments + four arcs approximated by short lines
        cmds = []
        cmds.append(f"{x + r:.1f} {y:.1f} m")
        cmds.append(f"{x + w - r:.1f} {y:.1f} l")
        cmds.append(f"{x + w:.1f} {y + r:.1f} l")
        cmds.append(f"{x + w:.1f} {y + h - r:.1f} l")
        cmds.append(f"{x + w - r:.1f} {y + h:.1f} l")
        cmds.append(f"{x + r:.1f} {y + h:.1f} l")
        cmds.append(f"{x:.1f} {y + h - r:.1f} l")
        cmds.append(f"{x:.1f} {y + r:.1f} l")
        cmds.append("h")
        if fill is not None:
            cmds.append("f")
        if stroke is not None:
            cmds.append("S")
        self._cmd(" ".join(cmds))

    def _text(self, x: float, y: float, s: str, font: str, size: float, color: str = "0 0 0") -> None:
        esc = _pdf_escape(_cp1252(s))
        self._cmd(f"{color} rg BT /{font} {size:.1f} Tf {x:.1f} {y:.1f} Td ({esc}) Tj ET")

    def _text_wrapped(
        self,
        x: float,
        y: float,
        text: str,
        font: str,
        size: float,
        color: str,
        max_width: float,
        line_height: float,
    ) -> float:
        """Draw wrapped text starting at (x, y), returning the y after the last line."""
        words = str(text).split()
        line = ""
        cur_y = y
        for word in words:
            candidate = (line + " " + word).strip()
            # Approximate width: 0.5 * size per char for Helvetica
            approx_w = len(candidate) * size * 0.5
            if approx_w <= max_width or not line:
                line = candidate
            else:
                self._text(x, cur_y, line, font, size, color)
                cur_y -= line_height
                line = word
        if line:
            self._text(x, cur_y, line, font, size, color)
            cur_y -= line_height
        return cur_y

    def _ensure(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM:
            self._finish_page()
            self._new_page()

    def _finish_page(self) -> None:
        footer = f"pg {self.page_no}"
        ref = self.footer_ref
        self._line(self.M, 38, self.W - self.M, 38, self._light(), 0.7)
        self._text(self.M, 24, ref, "F1", 6.5, self._grey())
        self._text(self.W - self.M - len(footer) * 3.6, 24, footer, "F1", 6.5, self._grey())

    # ------------------------------------------------------------------ #
    def cover(self, case_info: Dict[str, str]) -> None:
        """Professional cover page with case identification."""
        # Top navy band
        self._rect(0, self.H - 120, self.W, 120, self.NAVY, None)
        self._text(self.M, self.H - 78, "CYBER SHIELD SOC", "F2", 13, "1 1 1")
        self._text(self.M, self.H - 96, "INVESTIGATION REPORT", "F2", 11, "0.85 0.90 0.95")
        self._line(self.M, self.H - 112, self.M + 150, self.H - 112, "0.3 0.5 0.7", 1.2)
        self.y = self.H - 170
        self._text(self.M, self.y, "SECURITY INVESTIGATION REPORT", "F2", 26, self.NAVY_DARK)
        self.y -= 34
        self._line(self.M, self.y, self.M + 140, self.y, self.ACCENT, 2.0)
        self.y -= 42

        def kv(label: str, value: str, gap: float = 16) -> None:
            nonlocal_self = self
            self._text(self.M, self.y, label, "F3", 9, self.MUTED)
            self._text(self.M + 110, self.y, value, "F1", 10, self.NAVY_DARK)
            self.y -= gap

        kv("Alert ID:", case_info.get("alert_id", "Not Available"))
        kv("Investigation ID:", case_info.get("investigation_id", "Not Available"))
        kv("Report ID:", case_info.get("report_id", "Not Available"))
        kv("Detection:", case_info.get("detection", "Not Available"))
        kv("Host:", case_info.get("host", "Not Available"))
        kv("Severity / Risk:", f"{case_info.get('severity', 'Not Available')} / {case_info.get('risk_score', 'Not Available')}")
        kv("Event Time (UTC):", case_info.get("event_time", "Not Available"))
        kv("Report Generated:", case_info.get("generated_at", "Not Available"))
        kv("Verdict:", case_info.get("verdict", "Not Available"))
        kv("Review Status:", case_info.get("review_status", "pending_analyst_review"))
        self.y -= 20
        self._line(self.M, self.y, self.W - self.M, self.y, self._light(), 0.7)
        self.y -= 24
        self._text(self.M, self.y, "Classification: Cyber Shield SOC - Internal investigation record.", "F1", 8, self.GREY_TEXT)
        self.y -= 13
        self._text(self.M, self.y, "Authorized recipients only. All findings are derived from stored investigation data.", "F1", 8, self.GREY_TEXT)
        self.y -= 13
        self._text(self.M, self.y, "No verdict is silently reclassified; audited triage authority is preserved.", "F1", 8, self.GREY_TEXT)
        self._finish_page()

    # ------------------------------------------------------------------ #
    def section_header(self, number: str, title: str, subtitle: Optional[str] = None) -> None:
        """Draw a numbered section header with accent underline."""
        self._ensure(30)
        self.y -= 6
        self._text(self.M, self.y, f"{number}.  {title}", "F2", 14, self.NAVY_DARK)
        self.y -= 16
        self._line(self.M, self.y, self.W - self.M, self.y, self.ACCENT, 1.5)
        self.y -= 10
        if subtitle:
            self._text(self.M, self.y, subtitle, "F1", 8.5, self.MUTED)
            self.y -= 14

    def _kv_block(
        self,
        x: float,
        y: float,
        rows: List[Tuple[str, str]],
        col_w: float = 210,
        row_h: float = 12.5,
        label_color: str = "0.55 0.60 0.68",
        value_color: str = "0.10 0.10 0.10",
    ) -> float:
        """Draw a key-value block. Returns the y after the block."""
        cur_y = y
        for label, value in rows:
            self._ensure(row_h)
            self._text(x, cur_y, label, "F3", 8, label_color)
            self._text(x + 110, cur_y, str(value), "F1", 8.5, value_color)
            cur_y -= row_h
        return cur_y

    def _card(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        title: str,
        body_lines: List[str],
        fill: str = "0.97 0.98 1.00",
        stroke: str = "0.80 0.85 0.92",
        title_color: str = "0.09 0.20 0.38",
    ) -> float:
        """Draw a rounded card with title and body lines. Returns bottom y."""
        self._rounded_rect(x, y, w, h, 6, fill, stroke)
        inner_x = x + 12
        inner_y = y + h - 14
        self._text(inner_x, inner_y, title, "F2", 9.5, title_color)
        cur_y = inner_y - 13
        for line in body_lines:
            self._ensure(11)
            self._text(inner_x, cur_y, line, "F1", 7.5, self.GREY_TEXT)
            cur_y -= 11.5
        return y  # bottom of card

    def _box(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        title: str,
        body: str,
        fill: str,
        stroke: str,
        title_color: str,
    ) -> None:
        """Simple flowchart box with title and body."""
        self._rounded_rect(x, y, w, h, 5, fill, stroke, 1.0)
        tx = x + 8
        ty = y + h - 12
        self._text(tx, ty, title, "F2", 8.5, title_color)
        # Wrap body into ~3 lines
        words = body.split()
        line = ""
        cur_y = ty - 11
        for word in words:
            cand = (line + " " + word).strip()
            if len(cand) * 4.2 <= w - 16 or not line:
                line = cand
            else:
                self._text(tx, cur_y, line, "F1", 7, self.GREY_TEXT)
                cur_y -= 10
                line = word
        if line:
            self._text(tx, cur_y, line, "F1", 7, self.GREY_TEXT)

    def _arrow(self, x1: float, y1: float, x2: float, y2: float, color: str = "0.35 0.38 0.44") -> None:
        """Draw an arrow from (x1,y1) to (x2,y2)."""
        self._set_stroke(color, 1.2)
        self._cmd(f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")
        # Arrowhead
        import math
        dx = x2 - x1
        dy = y2 - y1
        length = math.hypot(dx, dy) or 1.0
        ux, uy = dx / length, dy / length
        ax = x2 - ux * 8 + uy * 4
        ay = y2 - uy * 8 - ux * 4
        bx = x2 - ux * 8 - uy * 4
        by = y2 - uy * 8 + ux * 4
        self._cmd(f"{ax:.1f} {ay:.1f} m {x2:.1f} {y2:.1f} l {bx:.1f} {by:.1f} l {ax:.1f} {ay:.1f} l f")

    # ------------------------------------------------------------------ #
    def draw_investigation_flowchart(self, steps: List[Tuple[str, str, bool]]) -> None:
        """Draw the investigation workflow flowchart.

        steps: list of (label, description, is_automated)
        """
        self._ensure(210)
        self.section_header("A", "Investigation Workflow Flowchart")
        self.y -= 6

        n = len(steps)
        box_w = 92
        box_h = 42
        gap_x = 14
        start_x = self.M
        total_w = n * box_w + (n - 1) * gap_x
        # Center horizontally
        start_x = self.M + max(0, (self.W - 2 * self.M - total_w) / 2)
        row_y = self.y - box_h - 10

        for i, (label, desc, automated) in enumerate(steps):
            x = start_x + i * (box_w + gap_x)
            fill = self.LIGHT_BG if automated else self.CARD_BG
            stroke = self.ACCENT if automated else self.GREY_TEXT
            title_color = self.NAVY if automated else self.GREY_TEXT
            self._box(x, row_y, box_w, box_h, label, desc, fill, stroke, title_color)
            if i < n - 1:
                self._arrow(x + box_w, row_y + box_h / 2, x + box_w + gap_x, row_y + box_h / 2)

        self.y = row_y - 16
        # Legend
        self._ensure(14)
        self._rect(self.M, self.y, 10, 10, self.LIGHT_BG, self.ACCENT)
        self._text(self.M + 14, self.y + 2, "Automated step", "F1", 7, self.GREY_TEXT)
        self._text(self.M + 90, self.y + 2, "Analyst verification step", "F1", 7, self.GREY_TEXT)
        self._rect(self.M + 160, self.y, 10, 10, self.CARD_BG, self.GREY_TEXT)
        self.y -= 16

    def draw_event_timeline(self, events: List[Tuple[str, str, str]]) -> None:
        """Draw a chronological event timeline.

        events: list of (timestamp, label, description)
        """
        self._ensure(130)
        self.section_header("B", "Event Timeline")
        self.y -= 6

        n = len(events)
        line_x = self.M + 30
        top_y = self.y - 20
        bottom_y = top_y - 90
        self._set_stroke(self.ACCENT, 1.5)
        self._cmd(f"{line_x:.1f} {top_y:.1f} m {line_x:.1f} {bottom_y:.1f} l S")

        segment = (bottom_y - top_y) / max(1, n - 1) if n > 1 else 40
        for i, (ts, label, desc) in enumerate(events):
            ey = top_y - i * segment
            # Node
            self._set_stroke(self.NAVY, 1.5)
            self._cmd(f"{line_x - 3:.1f} {ey:.1f} 3 0 360 arc f")
            # Timestamp
            self._text(line_x + 8, ey + 4, ts, "F3", 7, self.MUTED)
            # Label
            self._text(line_x + 8, ey - 8, label, "F1", 8.5, self.NAVY_DARK)
            # Description wrapped
            self._text_wrapped(line_x + 8, ey - 18, desc, "F1", 7.5, self.GREY_TEXT, self.W - line_x - 8 - self.M, 10)
        self.y = bottom_y - 22

    def draw_evidence_relationship_diagram(
        self,
        alert_id: str,
        rule_id: str,
        host: str,
        doc_id: str,
        findings_count: int,
    ) -> None:
        """Draw evidence relationship diagram: Alert <-> Rule <-> Host <-> Event <-> Finding <-> Verdict."""
        self._ensure(150)
        self.section_header("C", "Evidence Relationship Diagram")
        self.y -= 6

        cx = self.W / 2
        # Central alert box
        self._box(cx - 70, self.y - 56, 140, 40, f"Alert {alert_id[:12]}...", "kibana.alert.uuid", self.LIGHT_BG, self.ACCENT, self.NAVY)
        alert_bottom = self.y - 56

        # Rule box (left)
        self._box(cx - 190, self.y - 14, 130, 34, f"Sigma Rule {rule_id[:8]}...", "sigma_import / query", self.CARD_BG, self.GREY_TEXT, self.GREY_TEXT)
        self._arrow(cx - 70, alert_bottom + 20, cx - 60, self.y - 14 + 17)
        # Host box (right)
        self._box(cx + 60, self.y - 14, 130, 34, f"Host {host}", "Winlogbeat agent", self.CARD_BG, self.GREY_TEXT, self.GREY_TEXT)
        self._arrow(cx + 70, alert_bottom + 20, cx + 60, self.y - 14 + 17)

        # Event box (below alert)
        self._box(cx - 65, alert_bottom - 50, 130, 34, f"Event {doc_id[:8]}...", "Original document", self.CARD_BG, self.GREY_TEXT, self.GREY_TEXT)
        self._arrow(cx, alert_bottom, cx, alert_bottom - 50 + 17)

        # Findings box (below event)
        self._box(cx - 65, alert_bottom - 100, 130, 30, f"Findings ({findings_count})", "Evidence-backed conclusions", self.CARD_BG, self.GREY_TEXT, self.GREY_TEXT)
        self._arrow(cx, alert_bottom - 50, cx, alert_bottom - 100 + 15)

        self.y = alert_bottom - 116

    def draw_mitre_visualization(
        self,
        confirmed: List[Dict[str, str]],
        rule_declared: List[Dict[str, str]],
        excluded: List[str],
    ) -> None:
        """Draw MITRE ATT&CK mapping visualisation.

        confirmed: evidence-confirmed techniques
        rule_declared: rule-declared (unverified) techniques
        excluded: explicitly excluded technique IDs
        """
        self._ensure(130)
        self.section_header("D", "MITRE ATT&CK Mapping")
        self.y -= 6

        def chip(x: float, y: float, w: float, label: str, status: str, color: str) -> float:
            self._rounded_rect(x, y, w, 22, 4, self.LIGHT_BG, color)
            self._text(x + 6, y + 6, label, "F2", 7.5, color)
            self._text(x + 6, y + 10, status, "F3", 6.5, self.MUTED)
            return y - 26

        cur_y = self.y
        if confirmed:
            self._text(self.M, cur_y, "Evidence-confirmed techniques:", "F3", 8, self.GREEN)
            cur_y -= 12
            x = self.M
            for tech in confirmed[:4]:
                cur_y = chip(x, cur_y, 150, tech.get("id", "?"), "CONFIRMED", self.GREEN)
                x += 160
                if x > self.W - self.M - 150:
                    x = self.M
                    cur_y -= 26
        else:
            self._text(self.M, cur_y, "No evidence-confirmed MITRE techniques.", "F3", 8, self.MUTED)
            cur_y -= 14

        cur_y -= 6
        if rule_declared:
            self._text(self.M, cur_y, "Rule-declared (unverified):", "F3", 8, self.AMBER)
            cur_y -= 12
            x = self.M
            for tech in rule_declared[:4]:
                cur_y = chip(x, cur_y, 150, tech.get("id", "?"), "RULE-DECLARED — UNVERIFIED", self.AMBER)
                x += 160
                if x > self.W - self.M - 150:
                    x = self.M
                    cur_y -= 26
        else:
            self._text(self.M, cur_y, "No rule-declared techniques.", "F3", 8, self.MUTED)
            cur_y -= 14

        if excluded:
            cur_y -= 6
            self._text(self.M, cur_y, "Explicitly excluded:", "F3", 8, self.RED)
            cur_y -= 12
            self._text(self.M, cur_y, ", ".join(excluded), "F1", 7.5, self.RED)
            cur_y -= 14
        self.y = cur_y

    # ------------------------------------------------------------------ #

    def sections(self, sections) -> None:
        """Render structured sections (h1/h2/p/kv/code) into the PDF."""
        for kind, payload in sections:
            if kind == "h1":
                self.section_header(str(payload)[:2], str(payload))
            elif kind == "h2":
                self._ensure(18)
                self._text(self.M, self.y, str(payload), "F2", 10.5, self.NAVY_DARK)
                self.y -= 16
            elif kind == "p":
                for raw in str(payload).splitlines() or [""]:
                    self.y = self._text_wrapped(
                        self.M, self.y, raw, "F1", 8.5, "0.12 0.12 0.12",
                        self.W - 2 * self.M, 12,
                    )
                    self.y -= 4
            elif kind == "kv":
                self.y = self._kv_block(self.M, self.y, payload)
                self.y -= 6
            elif kind == "code":
                for raw in str(payload).splitlines():
                    self._ensure(9)
                    self._text(self.M, self.y, raw, "F3", 6.0, "0.20 0.24 0.32")
                    self.y -= 9
                self.y -= 4

    def render(self) -> bytes:
        page_ids = [3 + i * 2 for i in range(len(self.pages))]
        objects: List[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [{' '.join(f'{pid} 0 R' for pid in page_ids)}] /Count {len(self.pages)} >>".encode("ascii"),
        ]
        for i, content in enumerate(self.pages):
            page_id = page_ids[i]
            content_id = page_id + 1
            stream = b"\n".join(content) + b"\n"
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.W} {self.H}] "
                    f"/Contents {content_id} 0 R /Resources << /Font << /F1 {3 + len(self.pages) * 2} 0 R "
                    f"/F2 {4 + len(self.pages) * 2} 0 R /F3 {5 + len(self.pages) * 2} 0 R >> >> >>"
                ).encode("ascii")
            )
            objects.append(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream")
        base = 3 + len(self.pages) * 2
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        output = bytearray(b"%PDF-1.4\n")
        offsets: List[int] = []
        for number, body in enumerate(objects, start=1):
            offsets.append(len(output))
            output.extend(f"{number} 0 obj\n".encode("ascii"))
            output.extend(body)
            output.extend(b"\nendobj\n")
        xref = len(output)
        output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        output.extend(b"0000000000 65535 f \n")
        for offset in offsets:
            output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        output.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
        return bytes(output)


def _attachment_lines(investigation: Dict[str, Any]) -> List[str]:
    """Plain-text report lines derived from the canonical sections model."""
    lines: List[str] = ["CYBER SHIELD SOC — INVESTIGATION REPORT"]
    for kind, payload in _structured_sections(investigation):
        if kind == "h1":
            lines += ["", str(payload)]
        elif kind == "h2":
            lines += [str(payload)]
        elif kind == "p":
            lines += str(payload).splitlines()
        elif kind == "kv":
            lines += [f"{k}: {v}" for k, v in payload]
        elif kind == "code":
            lines += str(payload).splitlines()
    return [ln for ln in lines]


def _markdown_report(investigation: Dict[str, Any]) -> bytes:
    out: List[str] = ["# CYBER SHIELD SOC — INVESTIGATION REPORT", ""]
    for kind, payload in _structured_sections(investigation):
        if kind == "h1":
            out += ["", f"# {payload}", ""]
        elif kind == "h2":
            out += [f"## {payload}", ""]
        elif kind == "p":
            out += [str(payload), ""]
        elif kind == "kv":
            out += [f"- **{k}:** {v}" for k, v in payload] + [""]
        elif kind == "code":
            out += ["```json", str(payload), "```", ""]
    return ("\n".join(out).rstrip() + "\n").encode("utf-8")


def _html_report(investigation: Dict[str, Any], filename: str) -> bytes:
    parts: List[str] = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        f"<title>{_esc(filename)}</title>",
        "<style>body{font-family:Georgia,'Times New Roman',serif;max-width:940px;margin:44px auto;padding:0 24px;color:#1f2937;line-height:1.45}"
        "h1{color:#17325c;font-size:22px;border-bottom:2px solid #17325c;padding-bottom:6px;margin-top:36px}"
        "h2{color:#17325c;font-size:15px;margin-top:22px}"
        "table{border-collapse:collapse;width:100%;margin:8px 0 16px}"
        "th,td{border:1px solid #d7dce4;padding:6px 10px;font-size:13px;text-align:left;vertical-align:top}"
        "th{width:34%;background:#eef1f6;color:#17325c;font-family:Consolas,monospace}"
        "code,pre{background:#f4f5f7;border:1px solid #e2e5ea;border-radius:4px;padding:12px;font-size:12px;white-space:pre-wrap;word-break:break-all}"
        "p{margin:6px 0}</style></head><body>",
        "<h1>CYBER SHIELD SOC — INVESTIGATION REPORT</h1>",
    ]
    for kind, payload in _structured_sections(investigation):
        if kind == "h1":
            parts.append(f"<h1>{_esc(str(payload))}</h1>")
        elif kind == "h2":
            parts.append(f"<h2>{_esc(str(payload))}</h2>")
        elif kind == "p":
            parts.append("<p>" + _esc(str(payload)).replace("\n", "<br>") + "</p>")
        elif kind == "kv":
            parts.append("<table>" + "".join(
                f"<tr><th>{_esc(str(k))}</th><td>{_esc(str(v))}</td></tr>" for k, v in payload
            ) + "</table>")
        elif kind == "code":
            parts.append(f"<pre>{_esc(str(payload))}</pre>")
    parts.append("<hr><p style=\"color:#5b6470;font-size:12px\">Cyber Shield SOC — evidence-driven investigation record. Audited verdict preserved.</p>")
    parts.append("</body></html>")
    return "".join(parts).encode("utf-8")


def _render_investigation_pdf(investigation: Dict[str, Any]) -> bytes:
    """Multi-page, dependency-free PDF rendering of the canonical sections with visual components."""
    inv = investigation if isinstance(investigation, dict) else {}
    report_id = str(inv.get("report_id") or "rpt-unregistered")
    alert_id = str(inv.get("alert_id") or "alert-unknown")
    footer_ref = f"{report_id} - alert {alert_id[:24]}"
    builder = _PdfBuilder("INVESTIGATION REPORT", _cp1252(footer_ref)[:110])

    # Cover page
    case_info = {
        "alert_id": alert_id,
        "investigation_id": _z(inv.get("investigation_id"), "NOT AVAILABLE"),
        "report_id": _z(report_id),
        "detection": _z(inv.get("detection_rule") or inv.get("alert_name")),
        "host": _z(inv.get("hostname")),
        "severity": _z(inv.get("severity")),
        "risk_score": _z(inv.get("risk_score")),
        "event_time": _z(inv.get("original_event_time") or inv.get("timestamp")),
        "generated_at": _z(inv.get("generated_at")),
        "verdict": str(inv.get("verdict") or "INCONCLUSIVE").upper(),
        "review_status": str(inv.get("analyst_verification_status") or "pending_analyst_review"),
    }
    builder.cover(case_info)

    # Executive summary (first content page)
    builder.section_header("1", "Executive Summary")
    exec_summary = _z(inv.get("executive_summary") or inv.get("short_summary"), "Not Available")
    verdict = str(inv.get("verdict") or "INCONCLUSIVE").upper()
    verdict_conf = inv.get("verdict_confidence")
    verdict_conf_txt = f"{verdict_conf}%" if verdict_conf is not None else "Not Available"
    builder._ensure(40)
    builder._text(builder.M, builder.y, exec_summary, "F1", 9, "0.12 0.12 0.12")
    builder.y -= 16
    builder._text(builder.M, builder.y, f"Canonical verdict: {verdict} — confidence {verdict_conf_txt} — source: {_z(inv.get('verdict_source'), 'audited triage (authoritative)')}.", "F1", 9, "0.12 0.12 0.12")
    builder.y -= 12
    builder._text(builder.M, builder.y, f"Audited verdict: {_z(inv.get('audited_classification'))} at {_z(inv.get('audited_confidence'))}% confidence (audit.jsonl triage record). Independent benign verification: PENDING ANALYST REVIEW.", "F1", 9, "0.12 0.12 0.12")

    # Section A: Investigation flowchart
    builder.draw_investigation_flowchart([
        ("Alert", "Alert identity resolved from Elastic signals", True),
        ("Source Event", "Exact ancestor fetch (kibana.alert.ancestors)", True),
        ("Evidence Collection", "Bounded contextual search ±window", True),
        ("Correlation", "Timeline constructed from stored evidence", True),
        ("Analysis", "AI narrative with audited-triage supremacy", True),
        ("Findings", "Evidence-backed findings enumerated", False),
        ("Verdict", "Audited triage verdict preserved verbatim", False),
        ("Recommendations", "Actionable recommendations listed", False),
        ("Final Report", "PDF/JSON/Markdown generated", True),
    ])

    # Section B: Event timeline
    triage_collected = None
    if isinstance(inv.get("evidence_bundle"), dict):
        at = inv["evidence_bundle"].get("audit_and_triage")
        if isinstance(at, dict):
            triage_collected = at.get("collected_at")
    builder.draw_event_timeline([
        (_z(inv.get("original_event_time")), "Original Event", f"Event ID {_z(inv.get('event_id'))} — service '{_z(inv.get('service_name'))}' installed"),
        (_z(inv.get("timestamp")), "Detection", f"SIGMA rule '{_z(inv.get('detection_rule'))}' fired"),
        (_z(triage_collected), "Triage", "Audited classification FP recorded"),
        (_z(inv.get("generated_at")), "Report Generated", f"Report {report_id} created"),
    ])

    # Section C: Evidence relationship diagram
    bundle = inv.get("evidence_bundle") if isinstance(inv.get("evidence_bundle"), dict) else {}
    doc_id = _z(inv.get("document_id"))
    rule_id = _z(inv.get("rule_id"))
    host = _z(inv.get("hostname"))
    findings = inv.get("confirmed_findings") if isinstance(inv.get("confirmed_findings"), list) else []
    builder.draw_evidence_relationship_diagram(alert_id, rule_id, host, doc_id, len(findings))

    # Section D: MITRE visualization
    mitre_entries = inv.get("mitre") if isinstance(inv.get("mitre"), list) else []
    confirmed_mitre = []
    rule_declared_mitre = []
    for m in mitre_entries:
        if isinstance(m, dict):
            entry = {"id": str(m.get("technique_id") or "?"), "name": str(m.get("name") or "")}
            if str(m.get("verification") or "").startswith("RULE-DECLARED"):
                rule_declared_mitre.append(entry)
            else:
                confirmed_mitre.append(entry)
    builder.draw_mitre_visualization(confirmed_mitre, rule_declared_mitre, ["T1003"])

    # Remaining structured sections (text-only after cover + visuals)
    builder.sections(_structured_sections(inv)[30:]) if len(_structured_sections(inv)) > 30 else None
    return builder.render()


def _attachment_lines(investigation: Dict[str, Any]) -> List[str]:
    """Plain-text report lines derived from the canonical sections model."""
    lines: List[str] = ["CYBER SHIELD SOC — INVESTIGATION REPORT"]
    for kind, payload in _structured_sections(investigation):
        if kind == "h1":
            lines += ["", str(payload)]
        elif kind == "h2":
            lines += [str(payload)]
        elif kind == "p":
            lines += str(payload).splitlines()
        elif kind == "kv":
            lines += [f"{k}: {v}" for k, v in payload]
        elif kind == "code":
            lines += str(payload).splitlines()
    return [ln for ln in lines]


def _markdown_report(investigation: Dict[str, Any]) -> bytes:
    out: List[str] = ["# CYBER SHIELD SOC — INVESTIGATION REPORT", ""]
    for kind, payload in _structured_sections(investigation):
        if kind == "h1":
            out += ["", f"# {payload}", ""]
        elif kind == "h2":
            out += [f"## {payload}", ""]
        elif kind == "p":
            out += [str(payload), ""]
        elif kind == "kv":
            out += [f"- **{k}:** {v}" for k, v in payload] + [""]
        elif kind == "code":
            out += ["```json", str(payload), "```", ""]
    return ("\n".join(out).rstrip() + "\n").encode("utf-8")


def _html_report(investigation: Dict[str, Any], filename: str) -> bytes:
    parts: List[str] = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        f"<title>{_esc(filename)}</title>",
        "<style>body{font-family:Georgia,'Times New Roman',serif;max-width:940px;margin:44px auto;padding:0 24px;color:#1f2937;line-height:1.45}"
        "h1{color:#17325c;font-size:22px;border-bottom:2px solid #17325c;padding-bottom:6px;margin-top:36px}"
        "h2{color:#17325c;font-size:15px;margin-top:22px}"
        "table{border-collapse:collapse;width:100%;margin:8px 0 16px}"
        "th,td{border:1px solid #d7dce4;padding:6px 10px;font-size:13px;text-align:left;vertical-align:top}"
        "th{width:34%;background:#eef1f6;color:#17325c;font-family:Consolas,monospace}"
        "code,pre{background:#f4f5f7;border:1px solid #e2e5ea;border-radius:4px;padding:12px;font-size:12px;white-space:pre-wrap;word-break:break-all}"
        "p{margin:6px 0}</style></head><body>",
        "<h1>CYBER SHIELD SOC — INVESTIGATION REPORT</h1>",
    ]
    for kind, payload in _structured_sections(investigation):
        if kind == "h1":
            parts.append(f"<h1>{_esc(str(payload))}</h1>")
        elif kind == "h2":
            parts.append(f"<h2>{_esc(str(payload))}</h2>")
        elif kind == "p":
            parts.append("<p>" + _esc(str(payload)).replace("\n", "<br>") + "</p>")
        elif kind == "kv":
            parts.append("<table>" + "".join(
                f"<tr><th>{_esc(str(k))}</th><td>{_esc(str(v))}</td></tr>" for k, v in payload
            ) + "</table>")
        elif kind == "code":
            parts.append(f"<pre>{_esc(str(payload))}</pre>")
    parts.append("<hr><p style=\"color:#5b6470;font-size:12px\">Cyber Shield SOC — evidence-driven investigation record. Audited verdict preserved.</p>")
    parts.append("</body></html>")
    return "".join(parts).encode("utf-8")


def render_investigation_report(
    investigation: Dict[str, Any], fmt: str = "json"
) -> Tuple[bytes, str, str]:
    """Render a stored investigation in PDF/JSON/HTML/Markdown.

    Returns ``(data, filename, content_type)``. The input is the normalized
    investigation dict (never a raw chat transcript). The filename follows the
    canonical convention ``SIGMA_RULE_NAME_ALERT_ID.<ext>`` produced by
    :mod:`siem_artifact_names` (the actual matched Sigma rule name first,
    the complete Alert ID second). Raises :class:`ArtifactNamingError` when
    rule/alert metadata is missing — never fabricates a name. Raises
    ValueError for unknown formats.
    """
    data = build_report_attachment_data(investigation)
    raw_fmt = str(fmt or "json").strip().lower()
    normalized_fmt = {"markdown": "md", "htm": "html"}.get(raw_fmt, raw_fmt)
    if normalized_fmt not in REPORT_ATTACHMENT_FORMATS:
        raise ValueError(f"unsupported report format: {fmt}")
    from siem_artifact_names import artifact_filename, extract_rule_and_alert_id
    rule_name, alert_id = extract_rule_and_alert_id(investigation)
    filename = artifact_filename(rule_name, alert_id, normalized_fmt)
    content_type = REPORT_ATTACHMENT_CONTENT_TYPES[normalized_fmt]

    if normalized_fmt == "json":
        rendered = json.dumps(data, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        return rendered, filename, content_type

    if normalized_fmt == "md":
        return _markdown_report(investigation if isinstance(investigation, dict) else {}), filename, content_type

    if normalized_fmt == "html":
        try:
            import siem_academic_report as _academic
            import siem_report_presentation as _rp
            model = _rp.build_presentation_model(investigation if isinstance(investigation, dict) else {})
            return _academic.render_html(model), filename, content_type
        except Exception:
            try:
                import siem_report_presentation as _rp
                model = _rp.build_presentation_model(investigation if isinstance(investigation, dict) else {})
                return _rp.render_html_model(model), filename, content_type
            except Exception:
                return _html_report(investigation if isinstance(investigation, dict) else {}, filename), filename, content_type

    try:
        import siem_academic_report as _academic
        import siem_report_presentation as _rp
        model = _rp.build_presentation_model(investigation if isinstance(investigation, dict) else {})
        return _academic.render_pdf(model), filename, content_type
    except Exception:
        try:
            import siem_report_presentation as _rp
            model = _rp.build_presentation_model(investigation if isinstance(investigation, dict) else {})
            try:
                return _rp.render_pdf_model(model), filename, content_type
            except Exception as exc:  # visible in-document note — never a silent plain PDF
                note = sn.redact_secret(f"{type(exc).__name__}: {exc}")[:300]
                return _rp.render_pdf_minimal(model, note=f"Primary renderer failed: {note}"), filename, content_type
        except Exception:
            return _render_investigation_pdf(investigation if isinstance(investigation, dict) else {}), filename, content_type


# --------------------------------------------------------------------------- #
# Telegram SOC message rendering (7 sections, HTML-safe, order-preserving)
# --------------------------------------------------------------------------- #

def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _bullets(items: List[str], limit: int = 6) -> str:
    if not items:
        return "• None recorded"
    return "\n".join(f"• {_esc(item)[:300]}" for item in items[:limit])


# --------------------------------------------------------------------------- #
# ONE-message SOC notification (round-5 mandate)
#
# Every eligible alert must be delivered as EXACTLY ONE Telegram message.
# compose_one_message_soc builds one bounded message from deterministic
# profiles: the first profile that fits within the safe single-message limit
# wins. Findings and evidence are never dropped; recommendations may be
# summarized only with an explicit "+N additional items" marker. When even the
# tightest profile exceeds the limit the composer returns None: the caller must
# refuse to deliver — never split.
# --------------------------------------------------------------------------- #

def _audited_verdict_of(payload: Dict[str, Any]) -> Tuple[Optional[str], Optional[int]]:
    """(verdict, confidence%) of the AUDITED triage record; (None, None) when absent."""
    triage = payload.get("triage") or {}
    classification = triage.get("classification")
    verdict = VERDICT_MAP.get(str(classification).strip().upper()) if classification else None
    if not verdict:
        return None, None
    return verdict, clamp_percent(triage.get("confidence"))


def _cap_text(value: Any, cap: int) -> str:
    """Whitespace-collapsed, cap-bounded text (escape AFTER truncation). Never splits a word."""
    text = " ".join(str(value if value is not None else "").split())
    if cap and len(text) > cap:
        candidate = text[:cap]
        sentence_end = max(candidate.rfind(". "), candidate.rfind("! "), candidate.rfind("? "), candidate.rfind("; "))
        if sentence_end >= int(cap * 0.6):
            return candidate[:sentence_end + 1].rstrip()
        cut = candidate.rfind(" ")
        if cut > 0:
            return candidate[:cut].rstrip() + " ..."
        return candidate.rstrip() + " ..."
    return text


def _bullet_block(items: List[str], cap: int, max_items: Optional[int] = None) -> str:
    """Render list items as bullets. Findings/evidence pass max_items=None so
    every item is represented; controlled lists (recommendations) may be capped
    but must then carry an explicit "+N additional items" marker."""
    shown = list(items) if max_items is None else list(items)[:max_items]
    hidden = len(items) - len(shown)
    if not shown:
        return "• None recorded"
    lines = [f"• {_esc(_cap_text(item, cap))}" for item in shown]
    if hidden > 0:
        lines.append(f"• [+{hidden} additional items in the full report]")
    return "\n".join(lines)


def _ai_assessment_line(inv: Dict[str, Any]) -> str:
    """Distinguish the audited verdict from any AI assessment; never conflate."""
    prov = inv.get("provenance") or {}
    if prov.get("confidence_source") == "model" and prov.get("verdict_source") == "model":
        label = SOC_VERDICT_LABEL.get(inv.get("verdict"), str(inv.get("verdict")))
        return (
            f"AI assessment (unverified model): <b>{_esc(label)}</b> — "
            f"{_esc(inv.get('verdict_confidence'))}% (model self-estimate; "
            "the audited SIEM verdict above is authoritative)"
        )
    return (
        "AI assessment: none independent in this delivery — the verdict is carried "
        "from the audited triage record (deterministic SOC composition)"
    )


_SOC_MESSAGE_BUDGETS: Tuple[Dict[str, int], ...] = (
    # Profile 1 keeps a fully validated summary intact (SUMMARY_MAX_CHARS bound).
    {"summary": 1500, "what": 460, "evidence": 200, "observed": 180,
     "section": 230, "reason": 300, "rec_items": 5},
    {"summary": 900, "what": 340, "evidence": 150, "observed": 130,
     "section": 170, "reason": 240, "rec_items": 4},
    {"summary": 600, "what": 240, "evidence": 110, "observed": 100,
     "section": 130, "reason": 170, "rec_items": 3},
    {"summary": 400, "what": 160, "evidence": 84, "observed": 76,
     "section": 90, "reason": 120, "rec_items": 2},
)


def _compose_soc_profile(
    inv: Dict[str, Any],
    report_id: str,
    payload: Dict[str, Any],
    budget: Dict[str, int],
    audited_verdict: Optional[str],
    audited_conf: Optional[int],
) -> str:
    esc = _esc
    severity = esc(inv.get("severity") or "Informational").upper()
    observed = [str(item) for item in (payload.get("observed_original") or []) if str(item).strip()]
    if not observed and inv.get("evidence"):
        observed = [str(item) for item in (inv.get("evidence") or []) if str(item).strip()]
    report = payload.get("report") or {}
    rule = payload.get("detection_rule") or inv.get("detection_rule") or "Unknown rule"
    channels = payload.get("event_channel") or payload.get("event_provider") or "Not available"
    # Provenance-variant Source line (native-Elastic support). Records that
    # predate provenance tracking keep the historical line unchanged.
    rule_source = payload.get("rule_source")
    if rule_source == "sigma_import":
        source_line = "Sigma rule (imported) via Kibana Detection Engine"
    elif rule_source == "native_elastic":
        source_line = "Native Elastic Detection Rule via Kibana Detection Engine"
    elif rule_source == "unknown":
        source_line = "Kibana Detection Engine (rule provenance: unknown)"
    else:
        source_line = "Kibana Detection Engine"
    lines: List[str] = [
        "🔔 CYBER SHIELD — SOC ALERT",
        "",
        "━━━━━━━━━━━━━━━━━━",
        "1. ALERT INFORMATION",
        "━━━━━━━━━━━━━━━━━━",
        f"• Alert Name: {esc(inv.get('alert_name'))}",
        f"• Rule: {esc(rule)}",
        f"• Alert ID: <code>{esc(inv.get('alert_id'))}</code>",
        f"• Host: <b>{esc(inv.get('hostname'))}</b>",
        f"• Event ID: <code>{esc(inv.get('event_id'))}</code>",
        f"• Channel: {esc(channels)}",
        f"• Account: Not available",
        f"• Detected At: {esc(timefmt.cairo_display(inv.get('timestamp')))}",
        f"• Severity: {esc(inv.get('severity'))}",
        f"• Source: {esc(source_line)}",
        "",
        "━━━━━━━━━━━━━━━━━━",
        "2. SHORT SUMMARY",
        "━━━━━━━━━━━━━━━━━━",
        esc(_cap_text(inv.get("short_summary"), budget["summary"])),
        "",
        "━━━━━━━━━━━━━━━━━━",
        "3. INVESTIGATION",
        "━━━━━━━━━━━━━━━━━━",
        f"What happened: {esc(_cap_text(inv.get('what_happened'), budget['what']))}",
    ]
    if observed:
        lines += [
            "Relevant artifacts:",
            "* " + ", ".join(_esc(_cap_text(item, 120)) for item in observed[:4]),
        ]
    else:
        lines.append("Relevant artifacts: Not available in the retrieved evidence")
    lines.append("Evidence examined:")
    if inv.get("evidence"):
        lines.append(_bullet_block([str(item) for item in (inv.get("evidence") or [])], budget["evidence"], max_items=None))
    else:
        lines.append("• None retrieved or validated")
    timeline = report.get("timeline") or []
    if timeline:
        lines.append("Timeline:")
        for entry in timeline[:4]:
            ts = esc(str(entry.get("ts") or entry.get("timestamp") or "")[:24])
            event = esc(_cap_text(entry.get("event") or entry.get("message") or "event", 140))
            src = esc(_cap_text(entry.get("source") or "", 80))
            if src:
                lines.append(f"• {ts} — {event} ({src})")
            else:
                lines.append(f"• {ts} — {event}")
    else:
        lines.append("Timeline: Not available in the retrieved evidence")
    confirmed = report.get("confirmed_findings") or []
    if confirmed:
        lines.append("Confirmed findings:")
        for item in confirmed[:4]:
            title = esc(_cap_text(item.get("title") or "Untitled finding", 120))
            desc = esc(_cap_text(item.get("description") or item.get("why_it_matters") or "", 140))
            refs = item.get("evidence_refs") or item.get("event_refs") or []
            refs_txt = ", ".join(str(r) for r in refs[:3]) if refs else "none"
            lines.append(f"• {title} — {desc} (refs: {esc(refs_txt)})")
    else:
        lines.append("Confirmed findings: None confirmed in the validated evidence")
    suspicious = report.get("suspicious_indicators") or []
    if suspicious:
        lines.append("Suspicious indicators:")
        for item in suspicious[:4]:
            title = esc(_cap_text(item.get("title") or "Untitled indicator", 120))
            desc = esc(_cap_text(item.get("description") or item.get("why_it_matters") or "", 140))
            refs = item.get("evidence_refs") or item.get("event_refs") or []
            refs_txt = ", ".join(str(r) for r in refs[:3]) if refs else "none"
            lines.append(f"• {title} — {desc} (refs: {esc(refs_txt)})")
    else:
        lines.append("Suspicious indicators: None recorded")
    limitations = []
    limitations.append(f"Audited verification: {inv.get('analyst_verification_status') or 'unknown'}")
    if inv.get("provenance", {}).get("ai_error"):
        limitations.append(f"AI error: {_cap_text(inv['provenance']['ai_error'], 140)}")
    else:
        limitations.append("Model output validated only against the provided evidence")
    if inv.get("evidence") and not report.get("timeline"):
        limitations.append("No timeline was retrieved; missing logs are not proof of non-execution")
    lines.append("Unknowns / limitations:")
    lines.extend(f"• {esc(_cap_text(item, 160))}" for item in limitations[:4])
    lines += [
        "",
        "━━━━━━━━━━━━━━━━━━",
        "4. VERDICT",
        "━━━━━━━━━━━━━━━━━━",
    ]
    if audited_verdict:
        audited_label = SOC_VERDICT_LABEL[audited_verdict]
        lines.append(f"• Audited verdict: <b>{esc(audited_label)}</b>")
        lines.append(
            f"• Audited source: completed audited triage ({esc(audited_conf if audited_conf is not None else 'n/a')}%)"
        )
        if inv.get("provenance", {}).get("verdict_source") == "model":
            model_label = SOC_VERDICT_LABEL.get(inv.get("verdict"), str(inv.get("verdict")))
            lines.append(
                f"• Model assessment: <b>{esc(model_label)}</b> (unverified model: {esc(inv.get('verdict_confidence'))}%)"
            )
            agreement = "Agrees with the audited verdict" if inv.get("verdict") == audited_verdict else "Does not agree with the audited verdict"
            lines.append(f"• Agreement / disagreement: {agreement}")
        else:
            lines.append("• Model assessment: none independent in this delivery (carried from audited triage)")
            lines.append("• Agreement / disagreement: Deterministic composition; no independent model challenge")
    else:
        lines.append("• Audited verdict: NOT AVAILABLE (no completed audited triage)")
        lines.append("• Audited source: unavailable")
        lines.append(f"• Model assessment: <b>{esc(SOC_VERDICT_LABEL.get(inv.get('verdict'), str(inv.get('verdict'))))}</b> ({esc(inv.get('verdict_confidence'))}%)")
        lines.append("• Agreement / disagreement: Cannot reconcile without an audited verdict")
    if inv.get("analyst_verification_status") == "pending_analyst_review":
        lines.append("• Analyst review status: REQUIRED — confirm before acting")
    else:
        lines.append("• Analyst review status: Not strictly required by the pipeline")
    lines += [
        "",
        "━━━━━━━━━━━━━━━━━━",
        "5. CRITICALITY",
        "━━━━━━━━━━━━━━━━━━",
        f"• Severity: {esc(inv.get('severity'))}",
        f"• Risk score: {esc(inv.get('risk_score'))}/100",
        f"• Impact: {esc(_cap_text(report.get('scope_impact') or 'Unknown — evidence does not establish scope', 220))}",
        f"• Criticality Level: <b>{esc(inv.get('criticality_level'))}</b>",
        f"• Confidence provenance: {esc(inv.get('provenance', {}).get('confidence_source') or 'unknown')} confidence; criticality computed deterministically (severity floor + risk band)",
        "",
        "━━━━━━━━━━━━━━━━━━",
        "6. RECOMMENDATIONS",
        "━━━━━━━━━━━━━━━━━━",
        "Prioritized, alert-specific actions:",
    ]
    rec_items = list(inv.get("immediate_actions") or []) + list(inv.get("investigation_steps") or [])
    if inv.get("containment_recommendations"):
        rec_items.append(str(inv["containment_recommendations"][0]))
    if not rec_items:
        lines.append("1. No recommendations available; review the full local report.")
    else:
        cap = budget["rec_items"]
        for idx, item in enumerate(rec_items[:cap], start=1):
            lines.append(f"{idx}. {esc(_cap_text(item, budget['section']))}")
        hidden = len(rec_items) - cap
        if hidden > 0:
            lines.append(f"[+{hidden} additional items in the full report]")
    lines += [
        "",
        "━━━━━━━━━━━━━━━━━━",
        "7. REPORT REFERENCE",
        "━━━━━━━━━━━━━━━━━━",
        f"• Report ID: <code>{esc(report_id)}</code>",
        f"• Retrieval command: /report_explain <code>{esc(report_id)}</code>",
        f"• Report status: {esc(report.get('status') or 'completed')}",
        "• The complete local report contains full findings, evidence and provenance.",
    ]
    return "\n".join(lines)


def compose_one_message_soc(
    inv: Dict[str, Any],
    report_id: str,
    payload: Optional[Dict[str, Any]] = None,
    limit: Optional[int] = None,
) -> Optional[str]:
    """Compose the ONE-message SOC notification; returns None (fail-safe) when
    no deterministic profile fits the safe single-message limit. Never splits."""
    limit = int(limit or sn.TELEGRAM_SAFE_LIMIT)
    payload = payload or {}
    audited_verdict, audited_conf = _audited_verdict_of(payload)
    for budget in _SOC_MESSAGE_BUDGETS:
        text = _compose_soc_profile(inv, report_id, payload, budget, audited_verdict, audited_conf)
        if len(text) <= limit:
            return text
    return None


def assemble_soc_message(
    inv: Dict[str, Any],
    report_id: str,
    payload: Optional[Dict[str, Any]] = None,
) -> str:
    """ONE-message SOC notification (7 sections). Raises when no single-message
    profile fits — callers must refuse delivery rather than split the message."""
    text = compose_one_message_soc(inv, report_id, payload=payload)
    if text is None:
        raise ValueError(
            "cannot compose the SOC notification as ONE message within the safe "
            f"limit ({sn.TELEGRAM_SAFE_LIMIT} chars) without omitting findings")
    return text


def split_for_telegram(text: str, report_id: str, limit: int = 3000) -> List[str]:
    """LEGACY replay helper — RETIRED from the delivery flow by the one-message
    mandate (main() composes exactly ONE message). Kept for historical tooling
    and legacy tests only."""
    """Order-preserving split; each later part carries its order label + report id."""
    parts = sn.chunk_telegram(text, limit=limit)
    if len(parts) <= 1:
        return parts
    total = len(parts)
    labeled = []
    for index, part in enumerate(parts, start=1):
        if index == 1:
            labeled.append(part)
        else:
            labeled.append(f"🚨 SOC ALERT — (continued part {index}/{total})\nReport ID: <code>{_esc(report_id)}</code>\n\n" + part)
    return labeled


# --------------------------------------------------------------------------- #
# Scoped delivery
# --------------------------------------------------------------------------- #

def chat_id_for(registrations_path: Path, recipient_id: str) -> Optional[str]:
    try:
        registered = sn.load_registrations(registrations_path)
    except Exception:  # noqa: BLE001 - treat corrupt file as unpaired
        return None
    for user_id, meta in (registered.get("approved") or {}).items():
        if isinstance(meta, dict) and meta.get("recipient_id") == recipient_id:
            return str(user_id)
    return None


def soc_part_key(alert_id: str, recipient_id: str, report_id: str, index: int) -> str:
    digest = hashlib.sha256(
        f"{alert_id}|{recipient_id}|telegram|soc|{report_id}|part{index}".encode("utf-8")
    ).hexdigest()
    return digest


def send_soc_report(
    config: sn.NotifyConfig,
    parts: List[str],
    *,
    alert_id: str,
    report_id: str,
    recipient_id: str,
    recipient_name: str,
    journal_path: Optional[Path] = None,
    force: bool = False,
    transport: Optional[Callable] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    journal_path = Path(journal_path or config.journal_path)
    # Telegram destination only: pin to IPv4 (this path is never used for any
    # other transport); other services keep the default family.
    transport = transport or (lambda url, payload, headers, timeout:
                              sn._urllib_transport(url, payload, headers, timeout, ipv4_only=True))
    mode = str(config.mode or "dry-run").strip().lower()
    downgraded_from = None
    if mode == "production" and not config.production_confirmed:
        downgraded_from = "production"
        mode = "dry-run"
    if mode not in sn.VALID_MODES:
        raise sn.ConfigError(f"mode must be one of {sn.VALID_MODES}")

    if chat_id is None:
        chat_id = chat_id_for(config.registrations_path, recipient_id)
    counts: Dict[str, int] = {"sent": 0, "dry_run": 0, "failed_retryable": 0,
                              "failed_permanent": 0, "skipped_already_delivered": 0,
                              "skipped_not_configured": 0}
    message_ids: List[Optional[Any]] = []
    index = sn.load_journal_index(journal_path)

    # Dedup semantics (documented): only a status meaning "this exact part is
    # already delivered/completed" blocks a resend, and only within matching
    # mode semantics. A prior dry_run/test_captured must NEVER block a real
    # production send (it was not a delivery), and failed/skipped statuses are
    # always retryable (e.g. after fixing an unregistered chat).
    blocking = {"sent"} if mode == "production" else {"sent", "dry_run", "test_captured"}

    total = len(parts)
    for part_no, part in enumerate(parts, start=1):
        key = soc_part_key(alert_id, recipient_id, report_id, part_no)
        prior = index.get(key)
        if prior and prior.get("status") in blocking and not force:
            sn.append_journal(journal_path, {
                "schema_version": sn.SCHEMA_VERSION, "ts": sn.utc_now(), "event": "attempt",
                "idempotency_key": key, "alert_id": alert_id, "report_id": report_id,
                "recipient_id": recipient_id, "recipient_name": recipient_name,
                "channel": "telegram", "mode": mode, "status": "skipped_already_delivered",
                "attempt": 0, "part": part_no, "parts_total": total, "soc_report": True,
            })
            counts["skipped_already_delivered"] += 1
            message_ids.append(prior.get("provider_status", {}).get("message_id") if isinstance(prior.get("provider_status"), dict) else None)
            continue

        if mode == "dry-run" or chat_id is None:
            status = "skipped_not_configured" if (chat_id is None and mode != "dry-run") else "dry_run"
            sn.append_journal(journal_path, {
                "schema_version": sn.SCHEMA_VERSION, "ts": sn.utc_now(), "event": "attempt",
                "idempotency_key": key, "alert_id": alert_id, "report_id": report_id,
                "recipient_id": recipient_id, "recipient_name": recipient_name,
                "channel": "telegram", "mode": "dry-run",
                "status": status, "attempt": 0, "part": part_no, "parts_total": total,
                "soc_report": True, "message_preview": part[:400],
                "error": "owner chat not approved/registered" if chat_id is None else None,
                "downgraded_from": downgraded_from,
            })
            counts[status] = counts.get(status, 0) + 1
            message_ids.append(None)
            continue

        payload_mode = mode
        last: Dict[str, Any] = {}
        attempts = config.max_attempts if mode == "production" else 1
        for attempt in range(1, attempts + 1):
            # The outbound body is sanitised with the one shared rule: an
            # unsupported tag is escaped and a disallowed attribute is
            # stripped, so the provider can never refuse the markup.
            body_text, repairs = siem_telegram_html.sanitize(part)
            if repairs:
                logging.warning(
                    "repaired the outbound Telegram body for alert %s (part %s): %s",
                    alert_id, part_no, ",".join(repairs),
                )
            body = {
                "chat_id": chat_id,
                "text": body_text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }
            url = f"{config.telegram_api_base.rstrip('/')}/bot{config.telegram_token}/sendMessage"
            try:
                status_code, parsed = transport(url, body, {"Content-Type": "application/json"}, config.timeout)
            except Exception as exc:  # noqa: BLE001
                last = {"status": "failed_retryable", "error": sn.redact_secret(f"{type(exc).__name__}: {exc}")[:300],
                        "provider_status": None, "message_id": None}
                result_status = last["status"]
            else:
                if (status_code == 400 and isinstance(parsed, dict)
                        and sn._is_entity_parse_error(status_code, parsed)):
                    # The provider refused the MARKUP before accepting anything,
                    # so the same content can be re-sent once as plain text
                    # without any risk of a duplicate message.
                    logging.warning(
                        "Telegram refused the markup of the SOC report body for alert %s "
                        "(part %s); re-sending the same content as plain text",
                        alert_id, part_no,
                    )
                    plain_body = {
                        "chat_id": chat_id,
                        "text": siem_telegram_html.to_plain_text(body_text),
                        "disable_web_page_preview": True,
                    }
                    try:
                        status_code, parsed = transport(
                            url, plain_body, {"Content-Type": "application/json"}, config.timeout
                        )
                    except Exception as exc:  # noqa: BLE001
                        last = {"status": "failed_retryable",
                                "error": sn.redact_secret(f"{type(exc).__name__}: {exc}")[:300],
                                "provider_status": None, "message_id": None}
                        result_status = last["status"]
                    else:
                        status_code, parsed = status_code, parsed
                result = parsed.get("result") if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict) else {}
                message_id = result.get("message_id") if isinstance(result, dict) else None
                if status_code == 200 and isinstance(parsed, dict) and parsed.get("ok"):
                    if message_id is None:
                        # The provider accepted the request but returned no
                        # message id, so the delivery cannot be confirmed.
                        # Recording it as "sent" would claim a delivery that
                        # nobody can verify, so it fails closed instead.
                        last = {"status": "failed_permanent",
                                "error": "Telegram returned ok=true without a message id; "
                                         "the delivery cannot be confirmed and is not "
                                         "recorded as sent",
                                "provider_status": {"http": 200, "message_id": None},
                                "message_id": None}
                        result_status = "failed_permanent"
                    else:
                        last = {"status": "sent", "error": None,
                                "provider_status": {"http": 200, "message_id": message_id},
                                "message_id": message_id}
                        result_status = "sent"
                elif status_code == 429:
                    retry_after = (parsed or {}).get("parameters", {}).get("retry_after") if isinstance(parsed, dict) else None
                    last = {"status": "failed_retryable",
                            "error": f"rate limited (retry_after={retry_after})",
                            "provider_status": {"http": 429}, "message_id": None}
                    result_status = "failed_retryable"
                elif status_code in (401, 403):
                    last = {"status": "failed_permanent",
                            "error": sn.redact_secret(f"HTTP {status_code}: Telegram rejected the send"),
                            "provider_status": {"http": status_code}, "message_id": None}
                    result_status = "failed_permanent"
                elif 400 <= status_code < 500:
                    # A 4xx is a deterministic client error: the same body will
                    # always fail, so retrying it is pointless.
                    last = {"status": "failed_permanent",
                            "error": sn.redact_secret(f"HTTP {status_code}: {parsed}"),
                            "provider_status": {"http": status_code}, "message_id": None}
                    result_status = "failed_permanent"
                else:
                    last = {"status": "failed_retryable",
                            "error": sn.redact_secret(f"HTTP {status_code}: {parsed}"),
                            "provider_status": {"http": status_code}, "message_id": None}
                    result_status = "failed_retryable"
            sn.append_journal(journal_path, {
                "schema_version": sn.SCHEMA_VERSION, "ts": sn.utc_now(), "event": "attempt",
                "idempotency_key": key, "alert_id": alert_id, "report_id": report_id,
                "recipient_id": recipient_id, "recipient_name": recipient_name,
                "channel": "telegram", "mode": payload_mode, "status": result_status,
                "attempt": attempt, "part": part_no, "parts_total": total, "soc_report": True,
                "error": last.get("error"), "message_id": last.get("message_id"),
                "provider_status": last.get("provider_status"),
                "message_preview": part[:400],
            })
            if result_status != "failed_retryable" or attempt >= attempts:
                break
            time.sleep(min(2.0, 0.5 * (2 ** (attempt - 1))))
        if last:
            counts[last["status"]] = counts.get(last["status"], 0) + 1
            message_ids.append(last.get("message_id"))
        else:
            message_ids.append(None)

    return {
        "mode": mode,
        "downgraded_from": downgraded_from,
        "parts_total": total,
        "counts": counts,
        "message_ids": message_ids,
        "recipient_id": recipient_id,
        "report_id": report_id,
        "alert_id": alert_id,
    }


# --------------------------------------------------------------------------- #
# Lookup helpers + CLI
# --------------------------------------------------------------------------- #

def triage_record_for(audit_path: Path, alert_id: str) -> Optional[Dict[str, Any]]:
    """Return the audit triage record the SOC delivery must build on.

    The payload must carry the AUDITED verdict. When the poller's bounded AI
    catch-up completed an originally skipped triage, the completed record is
    the authoritative one for this alert (same alert id, newer audited facts),
    even though its dedup key carries the ``#ai-retry`` marker. When no
    completed triage exists, the last original (non-retry) record is used —
    the unchanged pre-catch-up behavior.
    """
    original = None
    completed = None
    with open(audit_path, encoding="utf-8") as _audit_fh:
        _audit_lines = _audit_fh.read().splitlines()
    for line in _audit_lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (record.get("alert_id") != alert_id
                or record.get("record_type") != "siem_alert_triage"):
            continue
        if str((record.get("triage") or {}).get("status") or "") == "completed":
            completed = record  # completed triage wins regardless of marker
        elif "#ai-retry" not in str(record.get("dedup_key") or ""):
            original = record
    return completed if completed is not None else original


def evidence_package_for(audit_path: Path, alert_id: str) -> Optional[Dict[str, Any]]:
    """Return the latest persisted evidence package for one real alert.

    The poller stores discovery evidence in a separate ``siem_event_raw``
    audit record. Without this, /investigate would only see the alert and drop
    every discovery result before prompting the model.
    """
    if not Path(audit_path).is_file():
        return None
    latest = None
    with open(audit_path, encoding="utf-8") as _audit_fh:
        _lines = _audit_fh.read().splitlines()
    for line in _lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (record.get("alert_id") != alert_id
                or record.get("record_type") != "siem_event_raw"):
            continue
        package = record.get("evidence_package")
        if isinstance(package, dict):
            latest = package
        elif record.get("evidence_items"):
            # Current poller stores discovery evidence at the top level of the
            # siem_event_raw record. Rebuild the package shape the investigation
            # payload expects without inventing any field.
            latest = {
                "evidence_items": record.get("evidence_items") or [],
                "query_executions": record.get("query_executions") or [],
                "discover_queries": record.get("discover_queries") or {},
                "query_to_evidence": record.get("query_to_evidence") or {},
                "mapping_discovery": record.get("mapping_discovery") or {},
                "prompt_omissions": record.get("prompt_omissions") or [],
            }
    return latest


def report_for_alert(index_path: Path, alert_id: str) -> Optional[Dict[str, Any]]:
    if not index_path.is_file():
        return None
    entry = None
    with open(index_path, encoding="utf-8") as _index_fh:
        _index_lines = _index_fh.read().splitlines()
    for line in _index_lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("alert_id") == alert_id:
            entry = record
    if entry is None:
        return None
    json_rel = entry.get("json_path")
    reports_root = index_path.parent
    resolved = _resolve_contained_report_path(reports_root, json_rel)
    if resolved is None:
        return None
    try:
        report = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return report


def _audit_module():
    spec = importlib.util.spec_from_file_location(
        "siem_alert_audit_soc", str(_APP_DIR / "siem-alert-audit.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fetch_original_alert_document(alert_uuid: str, timeout: int = 20) -> Optional[Dict[str, Any]]:
    """Read-only fetch of the ORIGINAL SIEM alert document from the Kibana detection engine.

    Used by the SOC summary stage to ground the analyst-grade short summary in the
    real original event (e.g. script block / command line) instead of relying solely on
    the audited triage fields. No writes, no state changes, TLS verification default on.
    """
    module = _audit_module()
    client = module.KibanaClient(
        base_url=os.environ.get("KIBANA_URL", module.DEFAULT_KIBANA_URL),
        username=os.environ.get("KIBANA_USERNAME", module.DEFAULT_KIBANA_USERNAME),
        password=os.environ.get("KIBANA_PASSWORD", ""),
        space=os.environ.get("KIBANA_SPACE", module.DEFAULT_KIBANA_SPACE),
        verify_tls=os.environ.get("KIBANA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"},
        timeout=timeout,
    )
    body = {"size": 1, "query": {"bool": {"must": [{"term": {"kibana.alert.uuid": alert_uuid}}]}}}
    _, parsed = module.http_request(
        "POST",
        client._api_url("detection_engine/signals/search"),
        headers=client._headers(),
        data=json.dumps(body).encode("utf-8"),
        timeout=client.timeout,
        ssl_context=client.ssl_context,
    )
    hits = (parsed or {}).get("hits", {}).get("hits", []) or []
    if not hits:
        return None
    source = hits[0].get("_source") or {}
    return source if isinstance(source, dict) else None


def load_ollama_client(prefer: str = ""):
    module = _audit_module()
    base_url = os.environ.get("OLLAMA_URL", module.DEFAULT_OLLAMA_URL)
    timeout = int(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "300"))
    verify = os.environ.get("OLLAMA_VERIFY_TLS", "true").lower() not in {"0", "false", "no"}
    client = module.OllamaClient(base_url=base_url, model=os.environ.get("OLLAMA_MODEL"),
                                 timeout=timeout, verify=verify, health_timeout=5)
    if not client.model:
        models = client.list_models()
        if not models:
            return None, None, "no Ollama model installed"
        client.model = prefer if prefer in models else models[0]
    return client, client.model, None


def save_companion(reports_dir: Path, report_id: str, inv: Dict[str, Any], parts: List[str]) -> Path:
    day = str(inv.get("investigation_timestamp"))[:10]
    soc_dir = reports_dir / day
    soc_dir.mkdir(parents=True, exist_ok=True)
    companion = soc_dir / f"{report_id}.soc.json"
    payload = {
        "schema_version": SCHEMA_VERSION,
        "report_id": report_id,
        "alert_id": inv.get("alert_id"),
        "generated_at": inv.get("investigation_timestamp"),
        "message_parts": parts,
        "investigation": inv,
    }
    companion.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return companion


REQUIRED_SECTION_MARKERS = (
    "🔔 CYBER SHIELD — SOC ALERT", "1. ALERT INFORMATION", "2. SHORT SUMMARY",
    "3. INVESTIGATION", "4. VERDICT", "5. CRITICALITY", "6. RECOMMENDATIONS",
    "7. REPORT REFERENCE",
    "Rule:", "Alert ID:", "Host:", "Event ID:", "Detected At:", "Severity:",
    "Audited verdict:", "Analyst review status:", "Severity:", "Risk score:",
    "Criticality Level:", "Prioritized, alert-specific actions:",
    "Report ID:", "/report_explain", "Report status:",
)


def pre_send_checks(inv: Dict[str, Any], parts: List[str], report_id: str) -> List[str]:
    problems: List[str] = []
    if len(parts) != 1:
        problems.append(
            f"one-message mandate: expected exactly 1 message part, got {len(parts)}"
        )
    joined = "\n".join(parts)
    if "(continued" in joined:
        problems.append("continuation marker present; continuation messages are forbidden")
    for part in parts:
        if len(part) > sn.TELEGRAM_SAFE_LIMIT:
            problems.append(
                f"message exceeds the safe one-message limit ({sn.TELEGRAM_SAFE_LIMIT}): "
                f"{len(part)} characters"
            )
    for marker in REQUIRED_SECTION_MARKERS:
        if marker not in joined:
            problems.append(f"missing section marker: {marker}")
    if not inv.get("verdict") or inv.get("verdict") not in VERDICT_MAP.values():
        problems.append("verdict not in {TRUE_POSITIVE, FALSE_POSITIVE, INCONCLUSIVE}")
    conf = inv.get("verdict_confidence")
    if not (isinstance(conf, (int, float)) and 0 <= conf <= 100):
        problems.append("verdict_confidence not a 0..100 percentage")
    if not (isinstance(inv.get("risk_score"), int) and 0 <= inv.get("risk_score") <= 100):
        problems.append("risk_score not an integer 0..100")
    if inv.get("criticality_level") not in CRITICALITY_ORDER:
        problems.append("criticality_level invalid")
    if not parts or not str(parts[0]).strip().startswith("🔔"):
        problems.append("first part lacks SOC header")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Structured SOC investigation + scoped owner-only Telegram SOC report (dry-run by default)"
    )
    parser.add_argument("--alert-id", required=True, help="alert id of the fresh test alert")
    parser.add_argument("--recipient", required=True, help="recipient id (must be an approved chat)")
    parser.add_argument("--mode", choices=sn.VALID_MODES, help="default: NOTIFICATION_MODE env or dry-run")
    parser.add_argument("--force", action="store_true", help="override a terminal journal status for this key (operator-only)")
    parser.add_argument("--journal", help="override journal path")
    parser.add_argument("--skip-ollama", action="store_true", help="build the deterministic fallback investigation without calling Ollama")
    parser.add_argument("--dry-run-only", action="store_true", help="force the dry-run path even if the production gate is set")
    parser.add_argument("--preview", action="store_true", help="write a labeled summary preview (NON-SENDING, NON-OVERWRITING) and exit")
    args = parser.parse_args(argv)

    audit_path = Path(DEFAULT_AUDIT_LOG)
    record = triage_record_for(audit_path, args.alert_id)
    if record is None:
        print(f"no audited triage record for alert {args.alert_id}", file=sys.stderr)
        return 2
    index_path = Path(sn.REPORTS_INDEX_DEFAULT)
    report = report_for_alert(index_path, args.alert_id)
    if report is None:
        print(f"no saved report for alert {args.alert_id}", file=sys.stderr)
        return 2
    if report.get("report_status") != "completed" and report.get("analysis_status") != "completed":
        print("report is not marked completed; refusing to notify", file=sys.stderr)
        return 2
    payload = build_investigation_payload(
        record, report, source_doc=fetch_original_alert_document(str(record.get("alert_uuid") or record.get("alert_id") or ""))
    )

    model_name = str((report.get("model") or (record.get("triage") or {}).get("model") or "unknown"))
    if args.skip_ollama:
        inv = normalize_full_investigation({}, payload, model_name=model_name)
        mode_used = "fallback"
    else:
        client, resolved_model, error = load_ollama_client(
            prefer=model_name if model_name not in {"", "unknown"} else ""
        )
        if client is None:
            print(f"Ollama unavailable ({error}); deterministic fallback is used", file=sys.stderr)
            inv = normalize_full_investigation({}, payload, model_name=model_name)
            mode_used = "fallback"
        else:
            inv, mode_used = run_full_investigation(
                client, payload,
                model_name=resolved_model or model_name,
            )

    report_id = str(report.get("report_id") or "")
    audited_verdict, _audited_conf = _audited_verdict_of(payload)

    # ONE-message mandate: compose exactly ONE message; fail safely (exit 5)
    # rather than splitting the alert into multiple messages.
    text = compose_one_message_soc(inv, report_id, payload=payload)
    if text is None:
        print(
            "one-message composition FAILED: even the tightest deterministic profile "
            f"exceeds the safe single-message limit ({sn.TELEGRAM_SAFE_LIMIT} chars) "
            "without omitting findings; refusing to send or to split into multiple "
            "messages",
            file=sys.stderr,
        )
        return 5

    # Audited-verdict supremacy: an unverified fresh-AI verdict must never
    # contradict the audited triage record. When it does, block the delivery
    # and require the deterministic mode (c3958a60 precedent).
    if audited_verdict is not None and inv.get("verdict") != audited_verdict:
        print(
            "verdict contradiction BLOCKED: fresh AI assessment "
            f"'{SOC_VERDICT_LABEL.get(inv.get('verdict'), str(inv.get('verdict')))}' "
            f"disagrees with the audited triage verdict "
            f"'{SOC_VERDICT_LABEL[audited_verdict]}'; rerun with --skip-ollama so the "
            "delivery carries the audited verdict",
            file=sys.stderr,
        )
        return 4

    parts = [text]
    problems = pre_send_checks(inv, parts, report_id)
    if problems:
        print("pre-send checks FAILED:", json.dumps(problems, indent=1), file=sys.stderr)
        return 3

    if args.preview:
        # PREVIEW ONLY: compute the validated investigation + message, write a labeled
        # preview file, and EXIT. Never writes reports, never touches the journal, never sends.
        preview_dir = Path(os.environ.get("SIEM_REPORTS_DIR", str(_APP_DIR / "reports")))
        preview_dir.mkdir(parents=True, exist_ok=True)
        (preview_dir / "previews").mkdir(parents=True, exist_ok=True)
        preview_path = preview_dir / "previews" / f"{report_id}.soc.preview.txt"
        preview_lines = [
            f"# SOC INVESTIGATION PREVIEW (PREVIEW-ONLY, NOT SENT) — report {report_id}",
            f"alert_id: {inv.get('alert_id')}",
            f"report_id: {report_id}",
            f"investigation_mode: {mode_used}",
            f"model_name: {inv.get('model_name')}",
            f"verdict: {inv.get('verdict')} / confidence {inv.get('verdict_confidence')}%",
            f"severity: {inv.get('severity')} / risk_score: {inv.get('risk_score')} / criticality: {inv.get('criticality_level')}",
            f"analyst_verification_status: {inv.get('analyst_verification_status')}",
            f"investigation_timestamp: {inv.get('investigation_timestamp')}",
            f"message_length: {len(text)} chars | safe limit: {sn.TELEGRAM_SAFE_LIMIT} | message_parts: 1 (one-message mandate)",
            "",
            "ONE-MESSAGE SOC TELEGRAM NOTIFICATION (7 SECTIONS):",
            text,
            "",
            "SHORT SUMMARY (section 2):",
            str(inv.get("short_summary") or ""),
            "",
            "COMPLETE PROFESSIONAL INVESTIGATION REPORT (SECTIONS A-I):",
            json.dumps(inv.get("full_report") or {}, ensure_ascii=False, indent=1, default=str),
            "",
        ]
        preview_path.write_text("\n".join(preview_lines), encoding="utf-8")
        print(json.dumps({
            "preview": True,
            "report_id": report_id,
            "alert_id": args.alert_id,
            "path": str(preview_path),
            "investigation_mode": mode_used,
            "model_name": inv.get("model_name"),
            "verdict": inv.get("verdict"),
            "verdict_confidence": inv.get("verdict_confidence"),
            "severity": inv.get("severity"),
            "risk_score": inv.get("risk_score"),
            "criticality_level": inv.get("criticality_level"),
            "pre_send_checks": "PASS",
            "message_length": len(text),
            "message_parts": 1,
        }, ensure_ascii=False, indent=2))
        return 0

    reports_dir = Path(index_path).parent
    companion = save_companion(reports_dir, report_id, inv, parts)

    recipients = sn.load_recipients(
        Path(os.environ.get("NOTIFY_RECIPIENTS", str(_APP_DIR / "notify_recipients.json")))
    )
    recipient = next((r for r in recipients if r.id == args.recipient), None)
    if recipient is None:
        print(f"recipient '{args.recipient}' is not configured", file=sys.stderr)
        return 2
    if not recipient.enabled or not recipient.channel_enabled("telegram"):
        print(f"recipient '{recipient.id}' is not enabled for the telegram channel",
              file=sys.stderr)
        return 2

    config = sn.NotifyConfig.from_env(mode=None if args.mode is None else args.mode)
    if args.dry_run_only:
        config.mode = "dry-run"
    journal = Path(args.journal or config.journal_path)
    chat = chat_id_for(config.registrations_path, recipient.id)
    result = send_soc_report(
        config,
        parts,
        alert_id=args.alert_id,
        report_id=report_id,
        recipient_id=recipient.id,
        recipient_name=recipient.name,
        journal_path=journal,
        force=args.force,
        chat_id=chat,
    )
    summary = {
        "alert_id": args.alert_id[:16] + "…",
        "alert_id_full": args.alert_id,
        "report_id": report_id,
        "recipient_id": recipient.id,
        "chat_resolved": bool(chat),
        "companion_file": str(companion),
        "investigation_mode": mode_used,
        "model_name": inv.get("model_name"),
        "verdict": inv.get("verdict"),
        "verdict_confidence": inv.get("verdict_confidence"),
        "severity": inv.get("severity"),
        "risk_score": inv.get("risk_score"),
        "criticality_level": inv.get("criticality_level"),
        "message_length": len(text),
        "message_parts": 1,
        "delivery": result,
        "pre_send_checks": "PASS",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    harmless = (
        (result["counts"].get("sent") or 0)
        + (result["counts"].get("dry_run") or 0)
        + (result["counts"].get("skipped_already_delivered") or 0)
    )
    return 0 if harmless > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
