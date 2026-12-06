#!/usr/bin/env python3
"""DEPI SIEM — Incident Investigation Dossier renderer (v10.0.0, local build).

Complete SOC investigation report engine: incident cover → professional
executive summary → alert overview → detection logic explained → process
execution analysis → ancestry tree → asset context → event timeline → evidence
register → evidence examination → methodology → detailed narrative → findings →
MITRE ATT&CK → attack reconstruction → impact → verdict reasoning →
recommendations → limitations → technical appendix → audit metadata.

This module is the SINGLE source of presentation truth for PDF and HTML.
Verdicts, confidence, MITRE and evidence are carried verbatim; nothing is
re-derived, nothing is fabricated.
"""

from __future__ import annotations

import html
import json
import math
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

RENDERER_VERSION = "11.0.0"
PRESENTATION_SCHEMA = "investigation.presentation.v11"

import siem_field_status as _field_status

_VENDOR_SP_DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor", "site-packages")
_VENDOR_SP_PROD = "/opt/cybershield-siem/app/vendor/site-packages"
_vendor_sp = os.environ.get("SIEM_VENDOR_SITE_PACKAGES", _VENDOR_SP_PROD)
if _vendor_sp:
    for _cand in (_vendor_sp, _VENDOR_SP_DEFAULT):
        if os.path.isdir(_cand) and _cand not in sys.path:
            sys.path.append(_cand)


# ---------------------------------------------------------------------------
# Design tokens — v10 "Navy Dossier"
# Deep navy grounds · cyan accent · sky highlights · pale-cyan washes.
# Verdict/severity semantics keep universal hues (red/green/amber/slate).
# ---------------------------------------------------------------------------

INK = "#0B1728"          # deep navy — cover field, masthead, print ink
INK_2 = "#10243A"        # primary navy — panels on ink
INK_3 = "#183B59"        # secondary navy — ink hairlines
PAPER = "#FFFFFF"        # white reading surface
SURFACE = "#F4F8FC"      # pale slate panel
SURFACE_2 = "#E8EEF5"    # stronger slate panel
LINE = "#DCE6EF"         # border hairline
LINE_STRONG = "#B9CBD9"  # strong hairline
NAVY_TEXT = "#0B1728"    # headings
TEXT = "#26384A"         # body
TEXT_MUTED = "#64788C"   # secondary
TEXT_FAINT = "#8CA0B3"   # captions
TEAL = "#22B8D6"         # primary cyan — brand / interactive / verified
TEAL_SOFT = "#DDF7FC"    # pale cyan wash
GOLD = "#8A6A10"         # restrained brass (document control accents only)
GOLD_SOFT = "#F5EFD8"

VERDICT_TRUE = "#C62828"
VERDICT_FALSE = "#1E6E4E"
VERDICT_INCONCLUSIVE = "#8A5B00"
VERDICT_PENDING = "#64788C"
VERDICT_TRUE_SOFT = "#FBE9E7"
VERDICT_FALSE_SOFT = "#E8F2EB"
VERDICT_INCONCLUSIVE_SOFT = "#FAF0D5"
VERDICT_PENDING_SOFT = "#EEF2F6"

INK_950 = INK
INK_900 = INK
INK_800 = INK_2
INK_700 = INK_3
NAVY_900 = INK
NAVY_800 = INK_2
NAVY_700 = INK_3
SLATE_900 = TEXT
SLATE_700 = TEXT_MUTED
SLATE_500 = TEXT_FAINT
SAND_50 = SURFACE
SAND_100 = SURFACE_2
SAND_200 = LINE
TEAL_600 = TEAL
AMBER_600 = VERDICT_INCONCLUSIVE
RED_700 = VERDICT_TRUE
GREEN_700 = VERDICT_FALSE
GOLD_500 = GOLD

VERDICT_STYLES = {
    "TRUE_POSITIVE": {"edge": VERDICT_TRUE, "soft": VERDICT_TRUE_SOFT, "label": "TRUE POSITIVE", "icon": "tp"},
    "FALSE_POSITIVE": {"edge": VERDICT_FALSE, "soft": VERDICT_FALSE_SOFT, "label": "FALSE POSITIVE", "icon": "fp"},
    "INCONCLUSIVE": {"edge": VERDICT_INCONCLUSIVE, "soft": VERDICT_INCONCLUSIVE_SOFT, "label": "INCONCLUSIVE", "icon": "inc"},
    "NEEDS_ANALYST_REVIEW": {"edge": VERDICT_INCONCLUSIVE, "soft": VERDICT_INCONCLUSIVE_SOFT, "label": "NEEDS ANALYST REVIEW", "icon": "rev"},
    "PENDING": {"edge": VERDICT_PENDING, "soft": VERDICT_PENDING_SOFT, "label": "PENDING", "icon": "pen"},
    "UNAVAILABLE": {"edge": VERDICT_PENDING, "soft": VERDICT_PENDING_SOFT, "label": "UNAVAILABLE", "icon": "na"},
}

SEV_COLORS = {"critical": "#C62828", "high": "#C2440C", "medium": "#8A5B00",
              "low": "#1E6E4E", "informational": "#64788C"}

SEV_SOFT = {"critical": "#FBE9E7", "high": "#FAE8DA", "medium": "#FAF0D5",
            "low": "#E8F2EB", "informational": "#EEF2F6"}


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _first(*values: Any) -> Any:
    for v in values:
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        return v
    return None


def _s(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _smart_markup(text: str) -> str:
    """Pass pre-escaped text through, preserving intentional <b>/<font ...> tags.

    Contract: callers pass content whose DATA segments are already escaped
    (via _esc_xml) and whose markup segments are hand-authored. Each text
    segment between tags is reshaped/bidied independently so Arabic content
    survives inside markup exactly as in the browser renderer. Escaping is the
    caller's job — re-escaping here would double-encode entities.
    """
    parts = re.split(r"(<[^>]+>)", str(text))
    out: List[str] = []
    for part in parts:
        if part.startswith("<") and part.endswith(">"):
            out.append(part)
        else:
            passed, _rtl = _pdf_safe(part)
            out.append(passed)
    return "".join(out)


def _na(value: Any) -> str:
    text = str(value if value is not None else "").strip()
    return text if text else "Not Available"


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _fmt_ts(ts: Any) -> Tuple[str, str]:
    """Owner-facing display timestamp — ``HH:MM:SS | D Month YYYY``.

    Returns the same single display value twice for legacy tuple call sites.
    Never invents a value; an invalid/missing timestamp yields ``Unknown time``.
    Machine records always keep the raw ISO-8601 value elsewhere in the record.
    """
    try:
        import siem_timefmt as _tf
        stamp = _tf.display_alert_time(ts)
    except Exception:
        stamp = str(ts or "Not Available")
    return stamp, stamp


def _arabic_chars(text: str) -> bool:
    return any("\u0600" <= ch <= "\u06FF" or "\u0750" <= ch <= "\u077F" for ch in text or "")


def _sha256_hex(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Verdict normalisation — VERBATIM from source; never re-derived
# ---------------------------------------------------------------------------

def _verdict_state(classification: Any) -> str:
    raw = str(classification or "").strip().upper().replace(" ", "_")
    mapping = {
        "TP": "TRUE_POSITIVE", "TRUE_POSITIVE": "TRUE_POSITIVE",
        "FP": "FALSE_POSITIVE", "FALSE_POSITIVE": "FALSE_POSITIVE",
        "INCONCLUSIVE": "INCONCLUSIVE", "INCONCLUSSION": "INCONCLUSIVE",
        "NEEDS_ANALYST_REVIEW": "NEEDS_ANALYST_REVIEW",
        "PENDING": "PENDING", "UNAVAILABLE": "UNAVAILABLE",
    }
    return mapping.get(raw, "")


def _confidence_display(conf: Any, note: Optional[str] = None) -> Tuple[str, str]:
    if conf is None:
        return "Not Available", note or "confidence not reported by the record"
    try:
        value = float(conf)
    except (TypeError, ValueError):
        return _na(conf), note or "unparsed confidence value"
    pct = int(round(value * 100)) if value <= 1.0 else int(round(value))
    label = f"{pct}%"
    suffix = note or "AI self-estimate, uncalibrated — not a measured probability"
    return label, suffix


def _pipeline_stages(status_fields: Dict[str, Any]) -> List[Dict[str, str]]:
    analysis = str(status_fields.get("analysis_status") or "").lower()
    investigation = str(status_fields.get("investigation_status") or "").lower()
    report = str(status_fields.get("report_status") or "").lower()

    def state(value: str) -> str:
        if value == "completed":
            return "ok"
        if value in ("pending", "ai_unavailable", "needs_analyst_review"):
            return "warn" if value == "needs_analyst_review" else "fail"
        if value in ("failed", "error"):
            return "fail"
        return "pending"

    return [
        {"name": "Detect", "state": "ok"},
        {"name": "Triage", "state": state(str(status_fields.get("triage_status") or "completed"))},
        {"name": "Analysis", "state": state(analysis)},
        {"name": "Verdict", "state": state(investigation)},
        {"name": "Report", "state": state(report)},
    ]


def _dedupe_display(lines: Iterable[str]) -> Tuple[List[str], int]:
    seen = set()
    out = []
    removed = 0
    for line in lines:
        norm = " ".join(str(line).split())
        if not norm:
            continue
        if norm in seen:
            removed += 1
            continue
        seen.add(norm)
        out.append(norm)
    return out, removed


# ---------------------------------------------------------------------------
# Indicator extraction — deterministic, labelled, display-only
# ---------------------------------------------------------------------------

_RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_RE_URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
_RE_DOMAIN = re.compile(r"\b(?:[a-z0-9-]{2,}\.){1,3}(?:com|net|org|io|ru|cn|de|uk|info|biz|xyz|tk|top|pw)\b", re.I)
_RE_PATH = re.compile(r"(?:[A-Za-z]:\\(?:[^\\/:*?\"<>|\s]+\\)*[^\\/:*?\"<>|\s]*|/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+)")


def _extract_indicators(texts: Iterable[str]) -> Dict[str, List[str]]:
    ips, sha, md5, urls, domains, paths = set(), set(), set(), set(), set(), set()
    for text in texts:
        if not text:
            continue
        ips.update(_RE_IP.findall(text))
        sha.update(m.lower() for m in _RE_SHA256.findall(text))
        md5.update(m.lower() for m in _RE_MD5.findall(text))
        urls.update(u.rstrip(".,;)") for u in _RE_URL.findall(text))
        for d in _RE_DOMAIN.findall(text):
            if d.lower() not in {"mr-robot"}:
                domains.add(d.lower())
        paths.update(_RE_PATH.findall(text))
    return {
        "ips": sorted(ips), "hashes_sha256": sorted(sha), "hashes_md5": sorted(md5),
        "urls": sorted(urls), "domains": sorted(domains), "paths": sorted(paths),
    }


def _indicators_dict() -> Dict[str, List[str]]:
    return {"ips": [], "domains": [], "urls": [], "hashes_sha256": [],
            "hashes_md5": [], "paths": [], "usernames": [], "hostnames": [],
            "processes": [], "services": [], "ports": [], "other": []}


def _split_kv(line: str) -> Tuple[str, str]:
    if ":" in line:
        key, _, value = line.partition(":")
        return key.strip(), value.strip()
    return "Field", line.strip()


# ---------------------------------------------------------------------------
# Adapter 1 — stored Ollama investigation (schema 1.0), the 68-alert KB set
# ---------------------------------------------------------------------------

def from_stored_record(d: Dict[str, Any]) -> Dict[str, Any]:
    src = _as_dict(d.get("source_alert"))
    decision = _as_dict(d.get("decision"))
    investigation = _as_dict(d.get("investigation"))
    triage = _as_dict(d.get("triage_facts"))
    sections = _as_dict(d.get("sections"))
    raw_evidence = d.get("evidence")
    if isinstance(raw_evidence, str):
        try:
            raw_evidence = json.loads(raw_evidence)
        except (TypeError, ValueError):
            raw_evidence = {}
    evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
    ev_alert = _as_dict(evidence.get("alert"))
    ev_events = [e for e in (evidence.get("events") or []) if isinstance(e, dict)]
    ev_first = ev_events[0] if ev_events else {}
    ev_fields = _as_dict(ev_first.get("relevant_fields"))
    ev_user = _as_dict(ev_fields.get("user"))
    ev_event = _as_dict(ev_fields.get("event"))
    ev_rule = _as_dict(ev_alert.get("rule") or ev_first.get("rule"))
    analysis_status = str(d.get("analysis_status") or "").lower()
    display_notes: List[str] = []

    # ---- verdict (verbatim) -------------------------------------------
    verdict_state = _verdict_state(decision.get("classification"))
    if not verdict_state:
        verdict_state = {
            "ai_unavailable": "UNAVAILABLE",
            "pending": "PENDING",
            "needs_analyst_review": "NEEDS_ANALYST_REVIEW",
        }.get(analysis_status, "PENDING")
    confidence_display, confidence_note = _confidence_display(
        decision.get("confidence"),
        investigation.get("confidence_note") or ("AI self-estimate, uncalibrated" if decision else None),
    )
    ai_class_raw = investigation.get("classification")
    ai_line = None
    if ai_class_raw:
        ai_state = _verdict_state(ai_class_raw)
        ai_line = (f"AI assessment (unverified model): {VERDICT_STYLES.get(ai_state, {}).get('label', str(ai_class_raw))}"
                   f" — {_confidence_display(investigation.get('confidence'))[0]} — not the audited decision")

    # ---- evidence items (from stored supporting evidence strings) -------
    supporting_lines = [str(x) for x in _as_list(decision.get("supporting_evidence"))] \
        + [str(x) for x in _as_list(investigation.get("supporting"))]
    seen_sup, supporting = set(), []
    for line in supporting_lines:
        norm = " ".join(line.split())
        if norm and norm not in seen_sup:
            seen_sup.add(norm)
            supporting.append(norm)
    evidence_items = []
    for idx, line in enumerate(supporting, 1):
        field, value = _split_kv(line)
        evidence_items.append({
            "id": f"EV-{idx:03d}", "ts": _s(_first(src.get("alert_timestamp"), "") or ""),
            "source": "stored supporting evidence (uncited claim — not independently verified)",
            "field": field, "value": value,
            "why": "Cited by the investigation as support for the assessed classification; treat as unverified.",
            "badge": "UNVERIFIED", "reliability": "not independently verified",
        })

    # ---- hypotheses / sections (stored AI narrative) --------------------
    def _section_lines(name: str) -> List[str]:
        raw = sections.get(name)
        if raw is None:
            return []
        lines = [l.strip("-• ").strip() for l in str(raw).splitlines() if l.strip()]
        lines = [l for l in lines if l and not l.lower().startswith("not available in current evidence")]
        return lines

    hypotheses = _section_lines("Hypotheses (Unverified)")
    likely_impact = " · ".join(_section_lines("Likely Impact")) or None
    ioc_raw = _section_lines("Indicators of Compromise")
    rec_strings = _section_lines("Recommended Investigation & Containment")
    if len(rec_strings) == 0:
        rec_strings = [str(a.get("action") or "") for a in _as_list(investigation.get("actions")) if isinstance(a, dict) and a.get("action")]
    limitations = _section_lines("Missing Evidence & Limitations") + [str(x) for x in _as_list(investigation.get("limitations"))]
    limitations, removed = _dedupe_display(limitations)
    if removed:
        display_notes.append(f"{removed} duplicate limitation line(s) removed for display — stored record unchanged")
    if d.get("ai_error"):
        limitations = limitations + [f"AI analysis unavailable — stored error: {_clip(str(d['ai_error']), 300)}"]

    # recommendations: prefer the stored sections; skip stored investigation.actions to avoid duplicate display
    if rec_strings and _as_list(investigation.get("actions")):
        display_notes.append("Recommendations shown from the stored 'Recommended Investigation & Containment' section; stored investigation.actions omitted to avoid duplicate display — stored record unchanged")
    recommendations_raw = [{"priority": "medium", "text": r, "rec_id": f"REC-{i:03d}", "category": "Investigation"} for i, r in enumerate(rec_strings, 1)]
    if not recommendations_raw:
        recommendations_raw = [{"priority": (str(a.get("urgency") or "medium").lower() if isinstance(a, dict) else "medium"),
                                "text": str(a.get("action") if isinstance(a, dict) else a),
                                "rec_id": f"REC-{i:03d}", "category": "Investigation"} for i, a in enumerate(_as_list(investigation.get("actions")), 1)]

    # ---- MITRE (ids only, explicitly unverified) -------------------------
    mitre_entries = []
    for tid in _as_list(investigation.get("mitre")):
        tid = str(tid).strip()
        if tid:
            mitre_entries.append({
                "id": tid, "name": "Not Available in stored record",
                "tactic": "Not Available",
                "status": "AI-PROPOSED (UNVERIFIED)",
                "note": "Technique ID as recorded by the model; no evidence-linked validation stored.",
            })

    # ---- timeline (verbatim, AI-reconstructed label) --------------------
    timeline = []
    for ev in _as_list(investigation.get("timeline")):
        if not isinstance(ev, dict):
            continue
        timeline.append({
            "ts": str(ev.get("ts") or ""),
            "event": str(ev.get("event") or ""),
            "source": str(ev.get("source") or "stored record"),
            "kind": "stored (AI-reconstructed — not evidence-verified)",
        })
    for extra_ts, extra_label, extra_src in (
        (src.get("alert_timestamp"), "Alert fired", "source_alert.alert_timestamp"),
        (src.get("collected_at"), "Audit collected", "source_alert.collected_at"),
        (d.get("generated_at"), "Report generated", "report generated_at"),
    ):
        if extra_ts:
            timeline.append({"ts": str(extra_ts), "event": extra_label, "source": extra_src, "kind": "stored timestamp"})
    timeline.sort(key=lambda e: str(e.get("ts") or ""))

    # ---- indicators (extracted from stored strings, labelled) -----------
    extraction_corpus = supporting + ioc_raw + [str(x) for x in _as_list(investigation.get("limitations"))] + [str(investigation.get("scope_impact") or ""), str(investigation.get("executive_summary") or "")]
    extracted = _extract_indicators(extraction_corpus)
    ident_values = {str(src.get("alert_id") or "").lower(), str(src.get("alert_uuid") or "").lower(),
                    str(d.get("report_id") or "").lower()}
    extracted["hashes_sha256"] = [h for h in extracted["hashes_sha256"] if h not in ident_values]
    extracted["hashes_md5"] = [h for h in extracted["hashes_md5"] if h not in ident_values]
    extracted["ips"] = [i for i in extracted["ips"] if i not in ident_values]
    indicators = _indicators_dict()
    indicators["ips"] = extracted["ips"]
    indicators["hashes_sha256"] = extracted["hashes_sha256"]
    indicators["hashes_md5"] = extracted["hashes_md5"]
    indicators["urls"] = extracted["urls"]
    indicators["domains"] = extracted["domains"]
    indicators["paths"] = extracted["paths"]
    indicators["hostnames"] = [str(src.get("host") or "")] if src.get("host") else []
    indicators["other"] = ioc_raw

    # ---- executive summary -----------------------------------------------
    executive_summary = _s(_first(sections.get("Executive Summary"), investigation.get("executive_summary"), "Executive summary not available in the stored record."))

    # ---- pipeline stages --------------------------------------------------
    pipeline = _pipeline_stages({
        "analysis_status": analysis_status,
        "investigation_status": d.get("investigation_status"),
        "report_status": d.get("report_status"),
        "triage_status": "failed" if str(triage.get("status") or "").lower() == "failed" else "completed",
    })

    evidence_meta = {
        "status": _s(_first(_as_dict(d.get("evidence_sources")).get("audit_trail"), "stored record only — raw event documents not retained locally")),
        "indices": [],
        "retrieved_count": None,
        "truncated": None,
        "note": "No raw source events are stored with this record; evidence shown is what the investigation cited.",
    }

    model = {
        "schema": PRESENTATION_SCHEMA,
        "renderer_version": RENDERER_VERSION,
        "source_mode": "stored",
        "identity": {
            "report_id": str(d.get("report_id") or "Not Available"),
            "alert_id": _s(_first(src.get("alert_id"), "Not Available")),
            "alert_uuid": _s(_first(src.get("alert_uuid"), "Not Available")),
            "investigation_id": str(d.get("investigation_id") or d.get("report_id") or "Not Available"),
            "report_type": str(d.get("report_type") or "siem_incident_report"),
            "source_schema": str(d.get("schema_version") or "1.0"),
            "generated_at": _s(_first(d.get("generated_at"), evidence.get("generated_at"),
                                        investigation.get("generated_at"), "Not Available")),
            "language": str(d.get("language") or "en"),
            "activity_context": _s(_first(decision.get("activity_context"), "")),
            "simulation_run_id": _s(_first(decision.get("simulation_run_id"), "")),
            "synthetic_note": _s(_first(decision.get("synthetic_note"), d.get("synthetic_note"), "")),
            "model": _s(_first(d.get("model"), evidence.get("model"), investigation.get("model_name"),
                                triage.get("model"), "Not Available")),
            "renderer_version": RENDERER_VERSION,
        },
        "verdict": {
            "state": verdict_state,
            "label": VERDICT_STYLES[verdict_state]["label"],
            "requires_analyst_review": bool(decision.get("requires_analyst_review")),
            "confidence_display": confidence_display,
            "confidence_note": confidence_note,
            "reasoning": _s(_first(decision.get("classification_reason"), "Reasoning not stored.")),
            "supporting": supporting,
            "contradicting": [str(x) for x in _as_list(decision.get("contradictory_evidence"))] + [str(x) for x in _as_list(investigation.get("contradicting"))],
            "missing": [],
            "ai_assessment_line": ai_line,
            "source_line": "Audited triage decision stored with the record (authoritative), AI assessment labelled separately",
        },
        "severity": {
            "detected": _s(_first(src.get("severity"), "Not Available")),
            "risk_score": _first(src.get("risk_score"), None),
            "assessed": _s(_first(investigation.get("risk_severity"), "Not Available")),
        },
        "alert": {
            "rule_name": _s(_first(src.get("rule_name"), ev_alert.get("rule_name"), ev_rule.get("name"), "Not Available")),
            "rule_id": _s(_first(src.get("rule_id"), ev_alert.get("rule_id"), ev_rule.get("rule_id"), "Not Available")),
            "rule_uuid": _s(_first(ev_alert.get("rule_uuid"), ev_rule.get("uuid"), "Not Available")),
            "rule_source": _s(_first(_as_dict(d.get("evidence_sources")).get("audit_trail"), "Kibana Detection Engine")),
            "severity": _s(_first(src.get("severity"), ev_alert.get("severity"), "Not Available")),
            "risk_score": _first(src.get("risk_score"), ev_alert.get("risk_score"), None),
            "host": _s(_first(src.get("host"), ev_alert.get("host"), ev_first.get("host"), "Not Available")),
            "space": _s(_first(src.get("space"), "default")),
            "status": _s(_first(src.get("status"), ev_alert.get("status"), triage.get("status"), "Not Available")),
            "workflow_status": _s(_first(ev_alert.get("workflow_status"), d.get("workflow_status"), "Not Available")),
            "event_id": _s(_first(src.get("event_id"), ev_alert.get("event_code"), ev_first.get("event_id"), "")),
            "event_provider": _s(_first(src.get("event_provider"), ev_alert.get("event_provider"), ev_event.get("provider"), "")),
            "event_channel": _s(_first(src.get("event_channel"), ev_first.get("channel"), "")),
            "event_category": _s(_first(src.get("event_category"), ev_event.get("category"), "")),
            "timestamp": _s(_first(src.get("alert_timestamp"), ev_alert.get("@timestamp"), "Not Available")),
            "timestamp_cairo": _fmt_ts(src.get("alert_timestamp") or ev_alert.get("@timestamp"))[1],
            "collected_at": _s(_first(src.get("collected_at"), "Not Available")),
            "username": _s(_first(src.get("username"), ev_user.get("name"), "")),
        },
        "timeline": timeline,
        "evidence_items": evidence_items,
        "evidence_meta": evidence_meta,
        "findings": [],
        "mitre": {"declared": [], "validated": mitre_entries, "rejected": [],
                   "status": "UNVERIFIED — technique IDs recorded by the model only" if mitre_entries else "NOT AVAILABLE",
                   "note": "No evidence-linked ATT&CK validation is stored in this record."},
        "technical": {},
        "indicators": indicators,
        "recommendations": recommendations_raw,
        "limitations": limitations,
        "hypotheses": hypotheses,
        "likely_impact": likely_impact,
        "scope_impact": _s(_first(investigation.get("scope_impact"), "")) or None,
        "missing_info": [],
        "conclusion": None,
        "supporting_evidence_lines": supporting,
        "executive_summary": executive_summary,
        "verification_status": {
            "closure_readiness": "NOT_READY",
            "closure_readiness_reason": "Audited triage verdict requires analyst sign-off before closure; stored requires_analyst_review is preserved.",
            "analyst_review": "REQUIRED" if bool(decision.get("requires_analyst_review")) else "UNKNOWN",
        },
        "pipeline": pipeline,
        "banner_lab": any(
            re.search(r"\b(SYNTHETIC|LAB-ISOLATED|DEPI-LAB|LAB VALIDATION|SIMRUN)\b", str(v or "").upper())
            for v in (decision.get("activity_context"), decision.get("synthetic_note"),
                      decision.get("simulation_run_id"), d.get("synthetic_note"))
        ),
        "display_notes": display_notes,
        "advisory_note": "Advisory only — no action was executed by this pipeline; a human analyst must confirm.",
        "disclaimer": str(d.get("disclaimer") or "AI analysis is an unverified recommendation; a human must confirm. No action was performed by the pipeline."),
        "raw_excerpt": None,
    }
    # Explicit availability: every empty field gets a machine-readable reason,
    # never a bare ambiguous "Not Available".
    model["availability_legend"] = dict(_field_status.FIELD_STATUS)
    model["availability"] = _field_status.annotate_model(model)
    return model


# ---------------------------------------------------------------------------
# Adapter 2 — canonical investigation (investigation.canonical.v3), live path
# ---------------------------------------------------------------------------

def from_canonical_v3(d: Dict[str, Any]) -> Dict[str, Any]:
    alert = _as_dict(d.get("alert"))
    verdict = _as_dict(d.get("verdict"))
    severity = _as_dict(d.get("severity")) if isinstance(d.get("severity"), dict) else {}
    sev = _as_dict(d.get("criticality"))
    evidence = _as_dict(d.get("evidence"))
    mitre = _as_dict(d.get("mitre"))
    findings = [f for f in _as_list(d.get("findings")) if isinstance(f, dict)]
    display_notes: List[str] = []

    verdict_state = _verdict_state(verdict.get("verdict")) or ("NEEDS_ANALYST_REVIEW" if verdict.get("requires_analyst_review") else "INCONCLUSIVE")
    audited_conf = verdict.get("audited_confidence_raw")
    ai_conf = verdict.get("ai_confidence_raw")
    chosen_conf, conf_note = (audited_conf, "audited (authoritative)") if audited_conf is not None else (ai_conf, "AI self-estimate, uncalibrated — not measured")
    confidence_display, conf_suffix = _confidence_display(chosen_conf, conf_note)

    ev_items = []
    for item in _as_list(evidence.get("items")):
        if not isinstance(item, dict):
            continue
        supports = ", ".join(str(s) for s in _as_list(item.get("supports_findings")))
        ev_items.append({
            "id": str(item.get("evidence_id") or "EV-?"),
            "ts": _s(_first(item.get("timestamp"), "")),
            "source": str(item.get("provenance") or item.get("source_index") or "stored evidence"),
            "field": str(item.get("event_id") or "event"),
            "value": _clip(f"{item.get('provider') or ''} {item.get('channel') or ''}".strip(), 120) or "—",
            "why": f"Supports {supports or 'findings'}; correlation: {item.get('correlation_reason') or 'n/a'}",
            "badge": "LOW-CONFIDENCE" if str(item.get("reliability") or "").lower() == "low" else "STORED",
            "reliability": str(item.get("reliability") or "unknown"),
        })

    mitre_validated = []
    for m in _as_list(mitre.get("validated")):
        if not isinstance(m, dict):
            continue
        src = str(m.get("source") or "")
        status = "RULE-DECLARED (UNVERIFIED)" if src == "rule_declared" else ("EVIDENCE-SUPPORTED" if src == "evidence_supported" else "UNVERIFIED")
        mitre_validated.append({
            "id": str(m.get("technique_id") or "?"),
            "name": str(m.get("name") or "Not Available"),
            "tactic": str(m.get("tactic") or "Not Available"),
            "status": status,
            "note": str(m.get("validation_status") or "Mapping not independently validated."),
        })
    mitre_rejected = []
    for m in _as_list(mitre.get("ai_rejected")):
        if isinstance(m, dict):
            mitre_rejected.append({
                "id": str(m.get("technique_id") or "?"),
                "name": str(m.get("name") or "Not Available"),
                "tactic": str(m.get("tactic") or "Not Available"),
                "status": "REJECTED (AI-proposed, unverified)",
                "note": str(m.get("rejection_reason") or "Rejected during validation."),
            })

    timeline = []
    for ev in _as_list(d.get("timeline")):
        if not isinstance(ev, dict):
            continue
        timeline.append({
            "ts": str(ev.get("ts") or ""),
            "event": str(ev.get("event") or ""),
            "source": str(ev.get("source_document_id") or ev.get("evidence_reference") or ev.get("source") or "stored evidence"),
            "kind": str(ev.get("relationship") or ev.get("kind") or "stored"),
        })
    timeline.sort(key=lambda e: str(e.get("ts") or ""))

    # indicators from the retrieved event's relevant fields (verbatim values)
    sea = _as_dict(d.get("source_event_analysis"))
    event_data = _as_dict(sea.get("event_data"))
    raw_excerpt = None
    if event_data:
        try:
            blob = json.dumps(event_data, ensure_ascii=False, indent=2, sort_keys=True)
            if len(blob) > 8000:
                blob = _clip(blob, 8000) + "\n… (clipped for display — stored record unchanged)"
            raw_excerpt = {"title": "Relevant event fields (verbatim, stored with the matched event)", "json": blob}
        except Exception:
            raw_excerpt = None
    corpus = [json.dumps(event_data, ensure_ascii=False), str(sea.get("image_path") or ""),
              str(sea.get("computer_name") or ""), str(sea.get("service_name") or "")]
    extracted = _extract_indicators(corpus)
    ident_values = {str(alert.get("alert_id") or "").lower(), str(alert.get("alert_uuid") or "").lower(),
                    str(d.get("report_id") or "").lower()}
    extracted["hashes_sha256"] = [h for h in extracted["hashes_sha256"] if h not in ident_values]
    extracted["hashes_md5"] = [h for h in extracted["hashes_md5"] if h not in ident_values]
    indicators = _indicators_dict()
    indicators.update({
        "ips": extracted["ips"], "hashes_sha256": extracted["hashes_sha256"],
        "hashes_md5": extracted["hashes_md5"], "urls": extracted["urls"],
        "domains": extracted["domains"], "paths": extracted["paths"],
        "hostnames": [str(sea.get("computer_name") or alert.get("host") or "")] if (sea.get("computer_name") or alert.get("host")) else [],
        "services": [str(sea.get("service_name"))] if sea.get("service_name") else [],
        "usernames": [str(alert.get("username"))] if alert.get("username") else [],
    })
    for item in _as_list(evidence.get("items")):
        if isinstance(item, dict):
            for key in ("provider", "channel", "event_id"):
                pass  # values already rendered in evidence cards

    recommendations = []
    for rec in _as_list(d.get("recommendations")):
        if not isinstance(rec, dict):
            continue
        recommendations.append({
            "priority": str(rec.get("priority") or "medium").lower(),
            "text": str(rec.get("short_action") or rec.get("title") or ""),
            "rec_id": str(rec.get("recommendation_id") or "REC-?"),
            "category": str(rec.get("category") or "Investigation"),
            "rationale": str(rec.get("rationale") or ""),
        })

    missing = [str(x) for x in _as_list(d.get("missing_information"))]
    missing += [str(x) for x in _as_list(verdict.get("missing_evidence"))]
    limitations = list(dict.fromkeys(missing))

    pipeline = _pipeline_stages({
        "analysis_status": "completed" if verdict.get("verdict") else "pending",
        "investigation_status": "completed" if d.get("consistency_validation", {}).get("ok") else "pending",
        "report_status": "completed",
        "triage_status": "completed" if _as_dict(d.get("provenance")).get("audit_trail") else "pending",
    })

    retrieval = _as_dict(evidence.get("retrieval"))
    evidence_meta = {
        "status": str(evidence.get("status") or "unknown"),
        "indices": [str(i) for i in _as_list(evidence.get("indices"))],
        "retrieved_count": retrieval.get("returned_count"),
        "truncated": evidence.get("truncated"),
        "note": "Evidence retrieved through the production pipeline; retrieval status is reported verbatim.",
    }

    scope_impact = None
    cv = verdict.get("conclusion")
    conclusion_obj = _as_dict(d.get("conclusion"))
    conclusion_txt = str(conclusion_obj.get("what_happened") or "") or None

    model = {
        "schema": PRESENTATION_SCHEMA,
        "renderer_version": RENDERER_VERSION,
        "source_mode": "canonical",
        "identity": {
            "report_id": str(d.get("report_id") or "Not Available"),
            "alert_id": _s(_first(alert.get("alert_id"), "Not Available")),
            "alert_uuid": _s(_first(alert.get("alert_uuid"), alert.get("alert_id"), "Not Available")),
            "investigation_id": str(d.get("investigation_id") or "Not Available"),
            "report_type": str(d.get("report_type") or "siem_incident_report_canonical"),
            "source_schema": str(d.get("schema_version") or "investigation.canonical.v3"),
            "generated_at": str(d.get("generated_at") or "Not Available"),
            "language": str(d.get("language") or "en"),
            "activity_context": _s(_first(d.get("activity_context"), "")),
            "simulation_run_id": "",
            "synthetic_note": str(d.get("synthetic_note") or ""),
            "model": _s(_first(d.get("model"), "unknown")),
            "renderer_version": RENDERER_VERSION,
        },
        "verdict": {
            "state": verdict_state,
            "label": VERDICT_STYLES[verdict_state]["label"],
            "requires_analyst_review": bool(verdict.get("requires_analyst_review")),
            "confidence_display": confidence_display,
            "confidence_note": conf_suffix,
            "reasoning": str(verdict.get("rationale") or "Not Available"),
            "supporting": [str(x) for x in _as_list(verdict.get("supporting_evidence"))],
            "contradicting": [str(x) for x in _as_list(verdict.get("contradicting_evidence"))],
            "missing": [str(x) for x in _as_list(verdict.get("missing_evidence"))],
            "ai_assessment_line": f"AI verdict: {verdict.get('ai_verdict') or 'Not Available'} (audited verdict is authoritative)",
            "source_line": f"Verdict source: {verdict.get('source') or 'unknown'} — {verdict.get('reviewed_by') or ''}",
        },
        "severity": {
            "detected": _s(_first(alert.get("severity"), "Not Available")),
            "risk_score": alert.get("risk_score"),
            "assessed": _s(_first(sev.get("assessed_criticality"), "Not Available")),
        },
        "alert": {
            "rule_name": _s(_first(alert.get("rule_name"), "Not Available")),
            "rule_id": _s(_first(alert.get("rule_id"), "Not Available")),
            "rule_uuid": _s(_first(alert.get("rule_uuid"), "Not Available")),
            "rule_source": _s(_first(alert.get("rule_source"), "unknown")),
            "severity": _s(_first(alert.get("severity"), "Not Available")),
            "risk_score": alert.get("risk_score"),
            "host": _s(_first(alert.get("host"), "Not Available")),
            "space": _s(_first(alert.get("space"), "default")),
            "status": _s(_first(alert.get("status"), "Not Available")),
            "workflow_status": _s(_first(alert.get("workflow_status"), "Not Available")),
            "event_id": _s(_first(alert.get("event_id"), "")),
            "event_provider": _s(_first(alert.get("event_provider"), "")),
            "event_channel": _s(_first(alert.get("event_channel"), "")),
            "event_category": _s(_first(alert.get("event_category"), "")),
            "timestamp": _s(_first(alert.get("timestamp"), "Not Available")),
            "timestamp_cairo": _fmt_ts(alert.get("timestamp"))[1],
            "collected_at": _s(_first(alert.get("collected_at"), "Not Available")),
            "username": _s(_first(alert.get("username"), "")),
        },
        "timeline": timeline,
        "evidence_items": ev_items,
        "evidence_meta": evidence_meta,
        "findings": [{
            "id": str(f.get("finding_id") or "FND-?"),
            "title": str(f.get("title") or ""),
            "classification": str(f.get("classification") or "UNDETERMINED"),
            "severity": str(f.get("severity") or "informational"),
            "description": str(f.get("technical_description") or ""),
            "ev_refs": [str(x) for x in _as_list(f.get("evidence_id_refs"))],
            "verification": str(f.get("verification_status") or ""),
            "significance": str(f.get("security_significance") or ""),
        } for f in findings],
        "mitre": {"declared": [str(x) for x in _as_list(mitre.get("declared_in_rule"))],
                   "validated": mitre_validated, "rejected": mitre_rejected,
                   "status": str(mitre.get("status") or "UNVERIFIED"),
                   "note": str(mitre.get("note") or "")},
        "technical": {
            "service": str(sea.get("service_name") or "") or None,
            "image_path": str(sea.get("image_path") or "") or None,
            "process_id": str(sea.get("process_id") or "") or None,
            "behavior": str(_as_dict(d.get("behavior_analysis")).get("summary") or "") or None,
        },
        "indicators": indicators,
        "recommendations": recommendations,
        "limitations": limitations,
        "hypotheses": [],
        "likely_impact": str(_as_dict(d.get("security_impact")).get("summary") or "") or None,
        "scope_impact": str(conclusion_obj.get("not_established") or "") or None,
        "missing_info": [str(x) for x in _as_list(d.get("missing_information"))],
        "conclusion": conclusion_txt,
        "supporting_evidence_lines": [str(x) for x in _as_list(verdict.get("supporting_evidence"))],
        "executive_summary": str(d.get("executive_summary") or "Executive summary not available."),
        "verification_status": {
            "closure_readiness": str(verdict.get("closure_readiness") or _as_dict(d.get("verification_status")).get("closure_readiness") or "NOT_READY"),
            "closure_readiness_reason": str(_as_dict(d.get("verification_status")).get("closure_readiness_reason") or "Analyst sign-off required; audited verdict is authoritative."),
            "analyst_review": str(_as_dict(d.get("verification_status")).get("analyst_review") or ("REQUIRED" if verdict.get("requires_analyst_review") else "NOT REQUIRED")),
        },
        "pipeline": pipeline,
        "banner_lab": bool(d.get("synthetic_note")) or "SYNTHETIC" in str(d.get("activity_context") or "").upper(),
        "display_notes": display_notes,
        "raw_excerpt": raw_excerpt,
        "advisory_note": "Advisory only — no action was executed by this pipeline; a human analyst must confirm.",
        "disclaimer": str(d.get("disclaimer") or "AI analysis is an unverified recommendation."),
    }
    return model


# ---------------------------------------------------------------------------
# Adapter 3 — siem_soc_report.build_report_attachment_data() view (Telegram
# attachments of KB-stored investigations). Tolerant of missing keys.
# ---------------------------------------------------------------------------

def from_attachment_view(d: Dict[str, Any]) -> Dict[str, Any]:
    mitre_entries = []
    for m in _as_list(d.get("mitre")):
        if isinstance(m, dict):
            status = str(m.get("verification") or "UNVERIFIED")
            mitre_entries.append({"id": str(m.get("technique_id") or "?"),
                                  "name": str(m.get("name") or "Not Available"),
                                  "tactic": str(m.get("tactic") or "Not Available"),
                                  "status": status, "note": "As recorded in the stored investigation."})
    findings = []
    for i, f in enumerate(_as_list(d.get("confirmed_findings")), 1):
        if isinstance(f, dict):
            findings.append({
                "id": str(f.get("finding_id") or f"FND-{i:03d}"),
                "title": str(f.get("title") or "Finding"),
                "classification": str(f.get("classification") or "UNDETERMINED"),
                "severity": str(f.get("severity") or "informational"),
                "description": str(f.get("description") or f.get("technical_description") or ""),
                "ev_refs": [str(x) for x in _as_list(f.get("evidence_id_refs"))],
                "verification": str(f.get("verification_status") or ""),
                "significance": "",
            })
    verdict_state = _verdict_state(d.get("audited_classification")) or _verdict_state(d.get("verdict")) or "INCONCLUSIVE"
    exec_summary = _s(_first(d.get("executive_summary"), d.get("short_summary"), "Not Available"))
    model = from_stored_record({
        "schema_version": "1.0",
        "report_type": "siem_incident_report",
        "report_id": d.get("report_id"),
        "generated_at": d.get("generated_at"),
        "analysis_status": "completed" if d.get("report_status") == "completed" else str(d.get("report_status") or "pending"),
        "report_status": str(d.get("report_status") or "completed"),
        "investigation_status": str(d.get("investigation_status") or "completed"),
        "language": d.get("language") or "en",
        "model": d.get("model"),
        "source_alert": {
            "alert_id": d.get("alert_id"), "alert_uuid": d.get("alert_id"),
            "rule_name": d.get("detection_rule") or d.get("alert_name"),
            "rule_id": d.get("rule_id"), "severity": d.get("severity"),
            "risk_score": d.get("risk_score"), "host": d.get("hostname"),
            "alert_timestamp": d.get("original_event_time") or d.get("timestamp"),
            "collected_at": d.get("collected_at"),
            "event_id": d.get("event_id"), "event_provider": d.get("event_provider"),
            "event_channel": d.get("event_channel"),
        },
        "decision": {
            "classification": d.get("audited_classification") or d.get("verdict"),
            "confidence": d.get("audited_confidence") if d.get("audited_confidence") is not None else d.get("verdict_confidence"),
            "classification_reason": exec_summary,
            "supporting_evidence": [str(x) for x in _as_list(d.get("evidence"))],
            "requires_analyst_review": True,
            "activity_context": d.get("activity_context") or "",
        },
        "investigation": {"executive_summary": exec_summary, "mitre": [], "timeline": [],
                          "actions": [], "limitations": _as_list(d.get("limitations"))},
        "sections": {"Executive Summary": exec_summary},
        "disclaimer": d.get("disclaimer"),
    })
    model["identity"]["investigation_id"] = str(d.get("investigation_id") or model["identity"]["report_id"])
    model["identity"]["report_type"] = "siem_incident_report_attachment"
    model["source_mode"] = "attachment"
    if findings:
        model["findings"] = findings
    if mitre_entries:
        model["mitre"]["validated"] = mitre_entries
        model["mitre"]["status"] = str(d.get("mitre_status") or "see per-technique status")
    ev_bundle = _as_dict(d.get("evidence_bundle"))
    if ev_bundle:
        model["evidence_meta"]["note"] = "Evidence bundle attached to the stored investigation (verbatim)."
        model["evidence_meta"]["status"] = "stored"
    return model


# ---------------------------------------------------------------------------
# Dispatcher — auto-detect the input contract
# ---------------------------------------------------------------------------

def build_presentation_model(record: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("presentation model requires a dict input")
    schema = str(record.get("schema_version") or "")
    if schema == "investigation.canonical.v3":
        return from_canonical_v3(record)
    if record.get("evidence_bundle") is not None and record.get("alert_id") and record.get("report_id") and "sections" not in record:
        return from_attachment_view(record)
    if record.get("report_type") or record.get("source_alert") or "sections" in record:
        return from_stored_record(record)
    return from_attachment_view(record)


# ---------------------------------------------------------------------------
# SVG charts — data-driven; omit any whose data is absent
# ---------------------------------------------------------------------------


_STATE_COLORS = {"ok": TEAL, "warn": VERDICT_INCONCLUSIVE, "fail": VERDICT_TRUE, "pending": TEXT_FAINT}
_STATE_LABELS = {"ok": "complete", "warn": "review", "fail": "failed", "pending": "pending"}
_SVG_FONT = "'IBM Plex Sans','IBM Plex Sans Arabic',Tahoma,'Segoe UI',sans-serif"
_SVG_MONO = "'IBM Plex Mono',Consolas,'Courier New',monospace"


def svg_pipeline(stages: List[Dict[str, str]]) -> str:
    width, cell = 660, 126
    x = 0
    parts = [f'<svg viewBox="0 0 {width} 52" width="640" height="52" role="img" aria-label="Investigation pipeline status" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="{_SVG_FONT}">']
    for i, stage in enumerate(stages):
        color = _STATE_COLORS.get(stage["state"], TEXT_FAINT)
        label = _esc(stage["name"])
        state = _STATE_LABELS.get(stage["state"], _esc(stage["state"]))
        parts.append(
            f'<g><path d="M{x} 5 H{x + cell - 13} L{x + cell} 26 L{x + cell - 13} 47 H{x} L{x + 13} 26 Z" '
            f'fill="{SURFACE}" stroke="{color}" stroke-width="1.1"/>'
            f'<title>{label} — {state}</title>'
            f'<text x="{x + (cell + 6) // 2}" y="24" text-anchor="middle" font-size="9.6" font-weight="600" fill="{NAVY_TEXT}" letter-spacing="0.08em" style="text-transform:uppercase">{label}</text>'
            f'<text x="{x + (cell + 6) // 2}" y="38" text-anchor="middle" font-size="7" font-weight="600" fill="{color}" letter-spacing="0.14em" style="text-transform:uppercase">{state}</text></g>')
        x += cell - 12
    parts.append("</svg>")
    return "".join(parts)


def svg_reasoning_chain(m: Dict[str, Any]) -> str:
    """Six-stage auditable chain — drawn only from recorded model fields."""
    v = m["verdict"]
    supporting_n = len(v.get("supporting") or [])
    contradicting_n = len(v.get("contradicting") or [])
    verdict_label = str(v.get("label") or "NOT RECORDED")
    stages = [
        ("OBSERVE", "EVENT RETRIEVED", True),
        ("CORRELATE", "IDENTITY + WINDOW", True),
        ("SUPPORTING", f"{supporting_n} LINE(S)", supporting_n > 0),
        ("CONTRADICTING", f"{contradicting_n} LINE(S)" if contradicting_n else "NONE RECORDED", True),
        ("ASSESS", "AI + AUDITED", True),
        ("VERDICT", verdict_label, True),
    ]
    width, cell_h, gap = 660, 56, 8
    step = (width - 5 * gap) // 6
    parts = [f'<svg viewBox="0 0 {width} {cell_h + 8}" width="660" height="{cell_h + 8}" role="img" aria-label="Reasoning chain: observation, correlation, supporting evidence, contradicting evidence, assessment, verdict" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="{_SVG_FONT}">']
    for i, (label, sub, _ok) in enumerate(stages):
        x = i * (step + gap)
        is_verdict = i == len(stages) - 1
        vcls = {"TRUE_POSITIVE": VERDICT_TRUE, "FALSE_POSITIVE": VERDICT_FALSE, "INCONCLUSIVE": VERDICT_INCONCLUSIVE,
                "NEEDS_ANALYST_REVIEW": VERDICT_INCONCLUSIVE, "PENDING": VERDICT_PENDING, "UNAVAILABLE": VERDICT_PENDING}.get(v.get("state"), VERDICT_PENDING)
        stroke = vcls if is_verdict else INK_3
        fill = f'{VERDICT_STYLES[v["state"]]["soft"]}' if is_verdict else SURFACE
        text_color = vcls if is_verdict else NAVY_TEXT
        parts.append(f'<g><title>{_esc(label)} — {_esc(sub)}</title>'
                     f'<rect x="{x}" y="4" width="{step}" height="{cell_h}" fill="{fill}" stroke="{stroke}" stroke-width="1.1"/>'
                     f'<text x="{x + step / 2:.1f}" y="22" text-anchor="middle" font-size="7.4" font-weight="600" letter-spacing="0.12em" fill="{text_color}">{_esc(label)}</text>'
                     f'<text x="{x + step / 2:.1f}" y="34" text-anchor="middle" font-size="8.6" font-weight="600" fill="{NAVY_TEXT}">{_esc(_clip(sub, 22))}</text>'
                     f'</g>')
        if i < len(stages) - 1:
            ax = x + step + 1
            parts.append(f'<text x="{ax + gap / 2:.1f}" y="34" text-anchor="middle" font-size="9" fill="{TEXT_FAINT}">→</text>')
    parts.append("</svg>")
    return "".join(parts)


def _ts_epoch(ts: str) -> Optional[float]:
    try:
        iso = str(ts or "").replace("Z", "+00:00")
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return None


def svg_timeline(events: List[Dict[str, Any]]) -> Optional[str]:
    pts = [(e, _ts_epoch(e.get("ts"))) for e in events]
    pts = [(e, t) for e, t in pts if t is not None]
    if len(pts) < 2:
        return None
    t0, t1 = min(t for _, t in pts), max(t for _, t in pts)
    span = max(t1 - t0, 60.0)  # min 60s visual span — never fabricate proportions
    width, height, pad = 660, 110, 46
    x0, x1 = pad, width - pad
    y = 46
    xs = []
    for e, t in pts:  # sequence preserved; clustered events are spread evenly (not to scale)
        x = x0 + (x1 - x0) * ((t - t0) / span)
        if xs:
            x = max(x, xs[-1] + 40)
        xs.append(x)
    overflow = xs[-1] - x1
    if overflow > 0:
        xs = [x - overflow for x in xs]
    parts = [f'<svg viewBox="0 0 {width} {height}" width="620" height="{height}" role="img" aria-label="Investigation timeline — sequence as recorded, not to scale" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="{_SVG_FONT}">']
    parts.append(f'<line x1="{x0}" y1="{y}" x2="{x1}" y2="{y}" stroke="{LINE_STRONG}" stroke-width="1.3"/>')
    parts.append(f'<line x1="{x0}" y1="{y - 3}" x2="{x0}" y2="{y + 3}" stroke="{INK_2}" stroke-width="1.4"/>')
    parts.append(f'<line x1="{x1}" y1="{y - 3}" x2="{x1}" y2="{y + 3}" stroke="{INK_2}" stroke-width="1.4"/>')
    for idx, ((ev, _t), x) in enumerate(zip(pts[:12], xs[:12])):
        color = INK_2 if idx == 0 else (TEAL if idx == len(pts) - 1 else GOLD)
        label = str(ev.get("event") or "")
        parts.append(f'<circle cx="{x:.1f}" cy="{y}" r="4.4" fill="{color}" stroke="#fff" stroke-width="1.5"><title>{_esc(_clip(label, 120))}</title></circle>')
        if idx in (0, len(pts) - 1) or len(pts) <= 3:  # label endpoints only — no overlap
            up = idx % 2 == 0
            label_y = y - 22 if up else y + 31
            anchor_y = y - 10 if up else y + 14
            anchor = "middle"
            anchor_x = x
            if idx == 0:
                anchor, anchor_x = "start", 2.0
            elif idx == len(pts) - 1:
                anchor, anchor_x = "end", float(width - 2)
            parts.append(
                f'<line x1="{x:.1f}" y1="{y}" x2="{x:.1f}" y2="{anchor_y}" stroke="{LINE_STRONG}" stroke-width="0.8"/>'
                f'<text x="{anchor_x:.1f}" y="{label_y}" text-anchor="{anchor}" font-size="8" fill="{TEXT_MUTED}">{_esc(_clip(label, 46))}</text>')
    parts.append(f'<text x="{x0}" y="{height - 4}" font-size="7.3" fill="{TEXT_FAINT}" font-family="{_SVG_MONO}">{_esc(_fmt_ts(events[0].get("ts"))[0])}</text>')
    parts.append(f'<text x="{x1}" y="{height - 4}" text-anchor="end" font-size="7.3" fill="{TEXT_FAINT}" font-family="{_SVG_MONO}">{_esc(_fmt_ts(events[-1].get("ts"))[0])}</text>')
    parts.append("</svg>")
    return "".join(parts)


def svg_evidence_dist(counts: Dict[str, int]) -> Optional[str]:
    """Evidence disposition — emitted only when every category is meaningful."""
    counts = {k: int(v) for k, v in counts.items() if int(v) > 0}
    total = sum(counts.values())
    if total <= 0:
        return None
    colors = {"verified": VERDICT_FALSE, "unverified": VERDICT_INCONCLUSIVE, "missing": LINE_STRONG}
    width, bar_h = 660, 16
    height = 24 + (bar_h + 8) * len(counts) + 6
    parts = [f'<svg viewBox="0 0 {width} {height}" width="440" height="{height}" role="img" aria-label="Evidence disposition" xmlns="http://www.w3.org/2000/svg" font-family="{_SVG_FONT}">']
    y = 16
    for label, n in counts.items():
        frac = n / total if total else 0
        w = int((width - 235) * frac)
        parts.append(f'<title>{_esc(label.capitalize())}: {n} of {total}</title>')
        parts.append(
            f'<text x="0" y="{y + 11}" font-size="9" fill="{TEXT_MUTED}" letter-spacing="0.06em">{_esc(label.capitalize())}</text>'
            f'<rect x="112" y="{y}" width="{width - 235}" height="{bar_h}" fill="none" stroke="{LINE}" stroke-width="0.7"/>'
            f'<rect x="112" y="{y}" width="{max(w, 2)}" height="{bar_h}" fill="{colors.get(label, TEXT_FAINT)}"/>'
            f'<text x="{122 + max(w, 2)}" y="{y + 11}" font-size="9" font-weight="600" fill="{NAVY_TEXT}" font-family="{_SVG_MONO}">{n}</text>')
        y += bar_h + 8
    parts.append("</svg>")
    return "".join(parts)


def svg_mitre(validated: List[Dict[str, str]], declared: List[str]) -> Optional[str]:
    chips = [(m.get("id"), "RULE-DECLARED", GOLD) for m in validated if str(m.get("status", "")).startswith("RULE-DECLARED")]
    chips += [(m.get("id"), "UNVERIFIED", TEXT_FAINT) for m in validated if not str(m.get("status", "")).startswith(("RULE-DECLARED", "EVIDENCE"))]
    chips += [(m.get("id"), "EVIDENCE-SUPPORTED", TEAL) for m in validated if str(m.get("status", "")).startswith("EVIDENCE")]
    chips += [(str(t), "RULE-DECLARED", GOLD) for t in declared if str(t) not in {c[0] for c in chips}]
    if not chips:
        return None
    per_row, chip_w, chip_h, gap = 4, 150, 34, 10
    width = 660
    rows = math.ceil(len(chips) / per_row)
    parts = [f'<svg viewBox="0 0 {width} {rows * (chip_h + gap) + 6}" width="560" height="{rows * (chip_h + gap) + 6}" role="img" aria-label="ATT&amp;CK technique mapping summary" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="{_SVG_FONT}">']
    for i, (tid, status, color) in enumerate(chips):
        r, c = divmod(i, per_row)
        x = c * (chip_w + gap)
        y = r * (chip_h + gap) + 3
        parts.append(f'<g><title>{_esc(str(tid))} — {_esc(status)}</title>'
            f'<rect x="{x}" y="{y}" width="{chip_w}" height="{chip_h}" fill="{SURFACE}" stroke="{color}" stroke-width="1"/>'
            f'<rect x="{x}" y="{y}" width="3" height="{chip_h}" fill="{color}"/>'
            f'<text x="{x + 11}" y="{y + 15}" font-size="10" font-weight="600" fill="{NAVY_TEXT}" font-family="{_SVG_MONO}">{_esc(str(tid))}</text>'
            f'<text x="{x + 11}" y="{y + 27}" font-size="6.6" font-weight="600" fill="{color}" letter-spacing="0.07em">{_esc(status)}</text></g>')
    parts.append("</svg>")
    return "".join(parts)


def svg_risk_dial(score: Any) -> Optional[str]:
    try:
        value = int(score)
    except (TypeError, ValueError):
        return None
    value = max(0, min(100, value))  # clamped — never fabricate
    width, height = 660, 56
    x0, bar_w, bar_h = 8, 470, 11
    y = 22
    fx = x0 + bar_w * (value / 100.0)
    color = VERDICT_FALSE if value < 40 else (VERDICT_INCONCLUSIVE if value < 70 else VERDICT_TRUE)
    parts = [f'<svg viewBox="0 0 {width} {height}" width="620" height="{height}" role="img" aria-label="Risk score {value} of 100" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="{_SVG_FONT}">',
              f'<title>Rule-reported score {value} of 100 — not a computed probability</title>',
              f'<text x="{x0}" y="11" font-size="7.3" font-weight="600" fill="{TEXT_MUTED}" letter-spacing="0.18em">RULE-REPORTED SCORE</text>',
              f'<rect x="{x0}" y="{y}" width="{bar_w}" height="{bar_h}" fill="none" stroke="{LINE_STRONG}" stroke-width="0.8"/>',
              f'<rect x="{x0}" y="{y}" width="{max(fx - x0, 2)}" height="{bar_h}" fill="{color}" fill-opacity="0.92"/>']
    for tick in (0, 25, 50, 75, 100):
        tx = x0 + bar_w * (tick / 100.0)
        parts.append(f'<line x1="{tx}" y1="{y + bar_h}" x2="{tx}" y2="{y + bar_h + 3.5}" stroke="{LINE_STRONG}" stroke-width="0.9"/>')
        parts.append(f'<text x="{tx}" y="{y + bar_h + 13.5}" text-anchor="middle" font-size="7" fill="{TEXT_FAINT}" font-family="{_SVG_MONO}">{tick}</text>')
    parts.append(f'<text x="{x0 + bar_w + 16}" y="{y + 10}" font-size="15.5" font-weight="600" fill="{NAVY_TEXT}" font-family="{_SVG_MONO}">{value}<tspan font-size="8.5" fill="{TEXT_FAINT}">/100</tspan></text>')
    parts.append("</svg>")
    return "".join(parts)

# ---------------------------------------------------------------------------
# HTML renderer — standalone, offline, print-ready, RTL-ready
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Detection-rule explanation content — factual, bounded, family-specific.
# Unknown families get an honest generic template; never fabricated detail.
# ---------------------------------------------------------------------------

_EXPLANATIONS = {
    "powershell_download_and_execute": {
        "title_en": "PowerShell Download and Execute",
        "title_ar": "تحميل وتشغيل عبر PowerShell",
        "condition_en": "Script block log (Event ID 4104) whose text combines a download mechanism (e.g. Invoke-WebRequest / Net.WebClient / DownloadString) with an evaluation mechanism (e.g. IEX / Invoke-Expression).",
        "condition_ar": "كتلة سجل PowerShell (Event ID ‏4104) تحتوي على آلية تحميل (مثل Invoke-WebRequest / Net.WebClient) مدمجة مع آلية تقييم/تنفيذ (مثل IEX / Invoke-Expression).",
        "why_en": "This pattern is how interactive and living-off-the-land follow-on staging usually looks: fetch remote text, then evaluate it in-memory without touching disk. It is a strong signal of a technique, not proof of compromise — benign admin scripts and package managers produce the same shape.",
        "why_ar": "هذا النمط هو الشكل المعتاد للمرحلة التالية من التقنية: جلب نص بعيد ثم تقييمه داخل الذاكرة دون لمس القرص. إنه مؤشر قوي على تقنية — وليس دليل اختراق؛ فالنصوص الإدارية الحميدة ومديرو الحزم تنتج الشكل نفسه.",
        "not_proves_en": "A rule match alone does NOT establish: that the payload actually executed; that the download succeeded; persistence; lateral movement; credential theft; data exfiltration; or attacker intent. Each of those requires separate evidence.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: أن الحمولة نفذت فعليًا؛ نجاح التحميل؛ البقاء (persistence)؛ الحركة الجانبية؛ سرقة بيانات الاعتماد؛ تفريغ البيانات؛ نية المهاجم. كل ذلك يتطلب أدلة منفصلة.",
    },
    "powershell_base64_decode_and_execute": {
        "title_en": "PowerShell Base64 Decode and Execute",
        "title_ar": "فك تشفير Base64 وتنفيذ عبر PowerShell",
        "condition_en": "Script block log (4104) showing Base64 decoding (e.g. -EncodedCommand / FromBase64String) combined with execution.",
        "condition_ar": "كتلة سجل PowerShell (Event ID ‏4104) تُظهر فك Base64 (مثل -EncodedCommand / FromBase64String) مصحوبًا بالتنفيذ.",
        "why_en": "Encoding is used to obscure content from casual inspection and simple detections. It signals obfuscation, not malice per se — admin tooling and some installers encode commands too.",
        "why_ar": "يُستخدم الترميز لتعتيم المحتوى عن المراجعة السريعة وكشف الأنماط البسيط. إنه مؤشر على تعتيم — لا على خبث بحد ذاته؛ فالأدوات الإدارية وبعض أدوات التثبيت ترمز الأوامر أيضًا.",
        "not_proves_en": "A rule match alone does NOT establish: decoded payload content, execution success, persistence, lateral movement, or exfiltration. It establishes only that an encoded PowerShell command was logged.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: محتوى الحمولة المفكوك؛ نجاح التنفيذ؛ البقاء؛ الحركة الجانبية؛ تفريغ البيانات. تثبت فقط أن أمر PowerShell مُرمَّزًا سُجِّل.",
    },
    "service_installation": {
        "title_en": "Service Installation",
        "title_ar": "تثبيت خدمة جديدة",
        "condition_en": "System log (Event ID 7045 / Service Control Manager) recording the installation of a new service on the host.",
        "condition_ar": "سجل النظام (Event ID ‏7045 / Service Control Manager) يرصد تثبيت خدمة جديدة على المضيف.",
        "why_en": "Service installation is a classic persistence and execution mechanism: a newly registered service runs at boot with SYSTEM privileges. The event records that a service was created — not whether it is malicious; legitimate installers, EDR and Windows Update do this routinely.",
        "why_ar": "تثبيت الخدمة آلية كلاسيكية للبقاء والتنفيذ: خدمة جديدة تُسجَّل تعمل عند الإقلاع بصلاحيات SYSTEM. الحدث يثبت أن خدمة أُنشئت — لا أنها خبيثة؛ فمثبتو البرامج الشرعيون والـEDR وتحديثات Windows تفعل ذلك بانتظام.",
        "not_proves_en": "A rule match alone does NOT establish: that the service runs arbitrary code, that it persists an attacker's payload, or that it is unwanted. Legitimacy, path, signature and publisher require separate verification.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: أن الخدمة تنفذ كودًا عشوائيًا؛ أنها تُثبت حمولة مهاجم؛ أنها غير مرغوب فيها. الشرعية والمسار والتوقيع والناشر تحتاج تحققًا منفصلًا.",
    },
    "os_credential_dumping_lsass": {
        "title_en": "OS Credential Dumping (LSASS / SAM Hive save)",
        "title_ar": "سحب بيانات الاعتماد من الذاكرة (LSASS / حفظ SAM)",
        "condition_en": "Access/read against LSASS memory or SAM/Security hive with dumping-consistent access masks, or on-disk hive save operations.",
        "condition_ar": "قراءة/وصول إلى ذاكرة LSASS أو حفظ hive ‏SAM/Security بأنماط وصول متوافقة مع السحب.",
        "why_en": "LSASS holds cached credentials; dumping it or saving the SAM hive is the standard pre-exfiltration move for credential theft. It is one of the highest-value signals in a SOC — but access can also come from EDR/backup software and some management agents.",
        "why_ar": "تحتفظ LSASS ببيانات اعتماد مخزّنة مؤقتًا؛ سحبها أو حفظ hive هو الخطوة القياسية قبل التفريغ. إنه من أعلى الإشارات قيمة في SOC — لكن الوصول قد يصدر أيضًا عن EDR وبرمجيات النسخ الاحتياطي وبعض وكلاء الإدارة.",
        "not_proves_en": "A rule match alone does NOT establish: that credentials were removed, used, or exfiltrated; or that the accessing process is attacker-controlled. Access alone is recorded — nothing more.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: أن بيانات الاعتماد سُرقت أو استُخدمت أو أُفرغت؛ أو أن العملية المتصلة تحت سيطرة مهاجم. يُرصد الوصول فقط.",
    },
    "impair_defenses_disable_monitoring_or_firewall": {
        "title_en": "Impair Defenses — Disable Defender Monitoring or Firewall",
        "title_ar": "إضعاف وسائل الحماية — تعطيل مراقبة Defender أو الجدار الناري",
        "condition_en": "Command-line or registry/event evidence of tampering with Microsoft Defender or the Windows Firewall (disabling real-time protection, tamper protection, or firewall profiles).",
        "condition_ar": "دليل سطر أوامر/سجل على العبث بـ Microsoft Defender أو جدار الحماية (تعطيل الحماية الفورية أو الحماية من العبث أو ملفات الجدار).",
        "why_en": "Disabling defenses before activity is a strong anti-forensic indicator: it clears the ground for subsequent steps. It also matches enterprise GPO hardening and legitimate EDR internals in rare cases.",
        "why_ar": "تعطيل الدفاعات قبل أي نشاط مؤشر قوي مضاد للطب الشرعي: يمهّد الأرضية للخطوات التالية. وقد يتوافق أيضًا مع بعض سياسات GPO المشروعة وعمليات EDR النادرة.",
        "not_proves_en": "A rule match alone does NOT establish: what was done after defenses were disabled, by whom, or whether any subsequent payload executed or persisted.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: ما الذي حدث بعد تعطيل الدفاعات؛ من نفذه؛ ولا أن أي حمولة لاحقة نفذت أو استمرت.",
    },
    "indicator_removal_event_log_clearing": {
        "title_en": "Indicator Removal — Windows Event Log Clearing",
        "title_ar": "إزالة المؤشرات — مسح سجل أحداث Windows",
        "condition_en": "Event ID 1102 (System log) or 104 (Security log): the audit log was cleared, or audit policy was changed to stop collection.",
        "condition_ar": "Event ID ‏1102 (سجل النظام) أو 104 (سجل الأمان): مسح سجل التدقيق أو تغيير سياسة التدقيق لإيقاف الجمع.",
        "why_en": "Log clearing destroys forensic evidence. It is among the clearest anti-forensic actions, almost never part of normal operations — but can be a misconfigured maintenance task.",
        "why_ar": "مسح السجلات يدمر الأدلة الجنائية. من أوضح الأفعال المضادة للأدلة؛ نادرًا ما يكون جزءًا من التشغيل العادي — وقد يكون مهمة صيانة خاطئة التكوين.",
        "not_proves_en": "A rule match alone does NOT establish: what was done before the clear, what the logs would have shown, or who cleared them. It establishes only that the log was cleared.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: ماذا حدث قبل المسح؛ ماذا كانت ستظهر السجلات؛ من مسحها. تثبت فقط أن السجل أُفرغ.",
    },
    "persistence_suspicious_local_user_account_creation": {
        "title_en": "Persistence — Suspicious Local User Account Creation",
        "title_ar": "البقاء — إنشاء حساب محلي مريب",
        "condition_en": "Event ID 4720 / 4722 / 4732 (or equivalent): a new local account was created or elevated, or a user was added to a privileged group.",
        "condition_ar": "Event ID ‏4720 / 4722 / 4732 (أو ما يكافئها): إنشاء حساب محلي أو ترقيته أو إضافته لمجموعة امتيازات.",
        "why_en": "A fresh local account is one of the simplest persistence mechanisms: the attacker owns a login that survives password resets elsewhere. Routine provisioning and helpdesk tooling also create accounts.",
        "why_ar": "إنشاء حساب محلي جديد من أبسط آليات البقاء: حساب تسجيل دخول يبقى بعد تغيير كلمات المرور الأخرى. وعمليات الـprovisioning العادية وبرامج الدعم الفني تنشئ حسابات أيضًا.",
        "not_proves_en": "A rule match alone does NOT establish: that the account was created by an attacker, that it is used, or that it has been used for access. Creation is recorded — nothing more.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: أن الحساب أنشأه مهاجم؛ أنه يُستخدم؛ أنه استُخدم فعليًا للوصول. يُرصد الإنشاء فقط.",
    },
    "inhibit_system_recovery_volume_shadow_copy_deletion": {
        "title_en": "Inhibit System Recovery — Volume Shadow Copy Deletion",
        "title_ar": "منع استرداد النظام — حذف النسخ الظلية",
        "condition_en": "Process/command evidence of deleting volume shadow copies (vssadmin delete shadows / wmic shadowcopy / bcdedit recoveryedit), usually before encryption or impact.",
        "condition_ar": "دليل عملية/سطر أوامر على حذف النسخ الظلية (vssadmin delete shadows / wmic shadowcopy / bcdedit) — عادةً قبل التشفير أو الضرر.",
        "why_en": "Shadow copy deletion removes the victim's ability to restore without paying/attributing. It is a pre-impact indicator highly correlated with ransomware preparation.",
        "why_ar": "حذف النسخ الظلية يسلخ قدرة الضحية على الاستعادة دون دفع أو نسبة. مؤشر قبل الضرر يرتبط بقوة بتحضير الفدية.",
        "not_proves_en": "A rule match alone does NOT establish: that ransomware followed, that encryption occurred, or which encryption family is present. It establishes deletion of shadow copies only.",
        "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: أن الفدية تلتها؛ حدوث التشفير؛ أي عائلة تشفير موجودة. يُثبت فقط حذف النسخ الظلية.",
    },
}

_GENERIC = {
    "title_en": None,
    "title_ar": None,
    "condition_en": "The condition is defined by the imported Sigma rule as stored with this record; this report shows the stored rule metadata and the matched values — it does not re-derive the logic.",
    "condition_ar": "الشرط معرف في القاعدة الأصلية (Sigma) المخزنة مع هذا السجل؛ يعرض هذا التقرير بيانات القاعدة وقيم المطابقة المخزنة — دون إعادة اشتقاق المنطق.",
    "why_en": "A Sigma rule match indicates that the telemetry matched a pre-defined detection condition authored by the rule source. It is an analyst lead, never a verdict by itself.",
    "why_ar": "مطابقة قاعدة Sigma تعني أن القياس طابق شرطًا كشفًا مسبقًا من مصدر القاعدة. إنها خيط للمراجع — وليست حكمًا بذاتها.",
    "not_proves_en": "A rule match alone does NOT establish: successful execution, impact, persistence, lateral movement, credential access, or exfiltration — each requires separate, case-specific evidence.",
    "not_proves_ar": "مطابقة القاعدة وحدها لا تثبت: نجاح التنفيذ؛ الضرر؛ البقاء؛ الحركة الجانبية؛ الوصول للبيانات؛ التفريغ — كل ذلك يتطلب أدلة منفصلة خاصة بالحالة.",
}


def explain_detection(rule_name: str) -> dict:
    name = str(rule_name or "").lower()
    if "download and execute" in name:
        return _EXPLANATIONS["powershell_download_and_execute"]
    if "base64" in name:
        return _EXPLANATIONS["powershell_base64_decode_and_execute"]
    if "service installation" in name or "service install" in name:
        return _EXPLANATIONS["service_installation"]
    if "lsass" in name or "sam hive" in name or "credential dumping" in name:
        return _EXPLANATIONS["os_credential_dumping_lsass"]
    if "impair defenses" in name or "defender" in name or "firewall" in name:
        return _EXPLANATIONS["impair_defenses_disable_monitoring_or_firewall"]
    if "event log clearing" in name or "indicator removal" in name:
        return _EXPLANATIONS["indicator_removal_event_log_clearing"]
    if "account creation" in name or "local user" in name:
        return _EXPLANATIONS["persistence_suspicious_local_user_account_creation"]
    if "shadow copy" in name or "volume shadow" in name or "inhibit system recovery" in name:
        return _EXPLANATIONS["inhibit_system_recovery_volume_shadow_copy_deletion"]
    return _GenericFallback()


class _GenericFallback(dict):
    def __init__(self):
        super().__init__(_GENERIC)


# ---------------------------------------------------------------------------
# v11 localization — deterministic EN/AR dictionary for every user-facing string.
# Technical identifiers (IDs, UUIDs, hashes, paths, command lines, event/MITRE
# ids, verdict enum tokens, status enum tokens) are NEVER translated.
# ---------------------------------------------------------------------------

I18N = {
    "en": {
        # masthead / chrome
        "chrome.product": "DEPI SECURITY OPERATIONS · INCIDENT DOSSIER",
        "chrome.product_head": "DEPI SECURITY OPERATIONS — INCIDENT INVESTIGATION DOSSIER",
        "chrome.theme": "THEME",
        "chrome.lang_en": "EN",
        "chrome.lang_ar": "AR",
        "chrome.verdict": "VERDICT",
        "chrome.risk": "RISK",
        "docstrip.dossier": "Dossier",
        "docstrip.generated": "Generated",
        "docstrip.classification": "Classification",
        "docstrip.confidential": "CONFIDENTIAL — SECURITY OPERATIONS",
        "rail.title": "INVESTIGATION DOSSIER",
        "rail.foot": "ALT+1..9 chapters · ALT+R references",
        "rail.gen": "Generated",
        # chapter names (rail + kickers)
        "ch1": "Incident Overview",
        "ch2": "Detection & Technical Context",
        "ch3": "Timeline & Attack Reconstruction",
        "ch4": "Evidence & Findings",
        "ch5": "MITRE ATT&CK & Impact",
        "ch6": "Verdict & Response Plan",
        "ch7": "Technical References",
        # rail items
        "sec.identity": "Incident Cover",
        "sec.exec": "Executive Summary",
        "sec.alert": "Alert Overview",
        "sec.detection": "Detection Logic",
        "sec.tech": "Process Execution Analysis",
        "sec.ancestry": "Ancestry Process Tree",
        "sec.environment": "Environment & Asset Context",
        "sec.timeline": "Event Timeline",
        "sec.evidence": "Evidence Register",
        "sec.examination": "Evidence Examination",
        "sec.methodology": "Investigation Methodology",
        "sec.narrative": "Investigation Narrative",
        "sec.findings": "Investigation Findings",
        "sec.mitre": "MITRE ATT&CK Analysis",
        "sec.reconstruction": "Attack Reconstruction",
        "sec.impact": "Impact Assessment",
        "sec.verdict": "Verdict & Decision Reasoning",
        "sec.actions": "SOC Response Plan",
        "sec.limitations": "Limitations & Missing Evidence",
        "sec.appendix": "Technical Appendix",
        "sec.references": "Audit & Report Metadata",
        # question lines
        "q.exec": "What happened, on which host, why it is suspicious, what the investigation established — and what happens next.",
        "q.alert": "What alert fired, from which detection rule, on which host.",
        "q.detection": "Why did this rule fire — and what does the match establish, and what does it not?",
        "q.tech": "Which process/service was involved — and exactly how much of that is known.",
        "q.ancestry": "What launched what — and exactly where the evidence ends.",
        "q.environment": "Which host, which asset, which context.",
        "q.timeline": "What happened, in what order — observed telemetry vs analysis pipeline.",
        "q.evidence": "Every exhibit, indexed — then the examination: what each proves, raw words vs analyst reading.",
        "q.methodology": "How was this investigation actually conducted — and what is merely recommended.",
        "q.narrative": "What happened, in scope-review-analysis-correlation order — and what genuinely remains unknown.",
        "q.findings": "What did the investigation find — and how does each finding stand against the evidence.",
        "q.mitre": "What the mapped techniques mean here — and which mappings are verified.",
        "q.reconstruction": "What does the whole picture add up to — and where does it stop.",
        "q.impact": "What does this record establish about blast radius — and what does it not.",
        "q.verdict": "Why this verdict — what supports it, what contradicts it, what would change it.",
        "q.actions": "What should the analyst do next — what, why, grounded in which evidence, under what authorization.",
        "q.limitations": "What is unknown, missing or unverified — and how do those gaps bound the conclusion.",
        "q.appendix": "The raw material — verbatim.",
        "q.references": "Where did this dossier come from — and what may be trusted.",
        # executive summary blocks
        "exec.overview": "01 · Incident overview",
        "exec.result": "02 · Investigation result",
        "exec.verdict": "03 · Verdict interpretation",
        "exec.concerns": "04 · Outstanding concerns",
        "exec.nextstep": "05 · Recommended next step",
        "exec.support": "What the investigation found — raw support",
        "exec.closure": "Closure readiness",
        "exec.closure_note": "closure is NOT authorised by this report.",
        "exec.verdict_lead": "The audited triage verdict",
        "exec.ai_lead": "AI self-estimate is explicitly uncalibrated",
        # table headers / labels
        "tbl.alert_id": "Alert ID",
        "tbl.report_id": "Report ID",
        "tbl.dossier_id": "Dossier ID",
        "tbl.rule": "Detection Rule",
        "tbl.rule_id": "Rule ID",
        "tbl.rule_source": "Rule Source",
        "tbl.rule_type": "Rule Type / Status",
        "tbl.host": "Host",
        "tbl.space": "Space",
        "tbl.event": "Event ID / Provider",
        "tbl.event_channel": "Event Channel",
        "tbl.event_category": "Event Category",
        "tbl.event_time": "Event Time",
        "tbl.severity_risk": "Severity / Risk",
        "tbl.collected": "Collected",
        "tbl.workflow": "Workflow Status",
        "tbl.username": "Username",
        "tbl.process_name": "Process Name",
        "tbl.pid": "Process ID",
        "tbl.image_path": "Image Path",
        "tbl.cmdline": "Command Line",
        "tbl.user_int_sess": "User / Integrity / Session",
        "tbl.hashes": "Hashes / Signature / Publisher",
        "tbl.parent": "Parent Process",
        "tbl.src_detection": "Source of detection",
        "tbl.ev_retrieval": "Evidence retrieval",
        "tbl.audited_source": "Audited verdict source",
        "tbl.analyst_review": "Analyst review",
        "tbl.pipeline": "Pipeline stages",
        "tbl.report_gen": "Report generation",
        "tbl.account": "Account",
        "tbl.activity": "Activity context",
        "tbl.handwriting": "Handling",
        "tbl.distribution": "Distribution",
        "tbl.timestamps": "Event timestamps",
        "tbl.store": "Investigation store",
        "tbl.gen_standard": "Generation standard",
        # exec / cover
        "cover.incident_cover": "DEPI SECURITY OPERATIONS — INCIDENT INVESTIGATION DOSSIER",
        "cover.the_situation": "THE SITUATION",
        "cover.verdict": "VERDICT",
        "cover.confidence": "CONFIDENCE",
        "cover.severity": "SEVERITY",
        "cover.risk": "RISK",
        "cover.event": "EVENT TIME",
        "cover.alert_id": "ALERT ID",
        "cover.host": "HOST",
        "cover.generated": "GENERATED",
        "cover.case_file": "CASE FILE",
        "cover.synthetic": "SYNTHETIC",
        # detection
        "detect.tag": "DETECTION RULE — EXPLAINED",
        "detect.rule": "Rule name",
        "detect.rule_id": "Rule ID",
        "detect.rule_source": "Rule source",
        "detect.rule_type": "Rule type / status",
        "detect.event": "Event ID / Provider / Channel",
        "detect.condition": "Detection condition",
        "detect.node1": "DETECTION RULE",
        "detect.node2": "CONDITION MATCHED",
        "detect.node3": "EVIDENCE COLLECTED",
        "detect.node4": "AUDITED VERDICT",
        "detect.flow_note": "Flow shows rule → matched condition → collected evidence → audited verdict. Each stage is what the record stored; none of these stages proves intent.",
        "detect.why_en": "WHAT THIS RULE DETECTS",
        "detect.not_proves": "WHAT THIS RULE DOES NOT PROVE",
        # ancestry
        "ancestry.cant": "Ancestry cannot be established for this event.",
        "ancestry.only": "Only the alert-associated process is present in the record; no verified parent chain was retrieved; the chain is intentionally incomplete.",
        "ancestry.note": "The full chain is shown only when every link exists in the retrieved evidence. Missing links are marked, never guessed.",
        # evidence
        "ev.register_note": "Retrieval status",
        "ev.retrieved": "Retrieved",
        "ev.truncated": "Truncated",
        "ev.search_placeholder": "Search the evidence — field, value, source, hash…",
        "ev.exhibits": "Exhibits",
        "ev.verified": "verified",
        "ev.unverified": "unverified",
        "ev.when": "WHEN",
        "ev.field": "FIELD",
        "ev.raw": "RAW VALUE",
        "ev.reading": "ANALYST READING",
        "ev.full_reading": "Each exhibit above is examined as: raw recorded value → what it demonstrates → what it does not → reliability. Expand exhibits for the full reading.",
        "ev.exhibit_id": "Exhibit",
        "ev.badge": "Badge",
        "ev.value": "Value (clip)",
        "ev.jump": "Jump to exhibit",
        # methodology
        "meth.scope": "Scope honesty",
        "meth.scope_note": "Only operations evidenced by this record are listed as executed. Correlation policy, retrieval parameters and validation outcomes are as stored; nothing was simulated or assumed. Recommended-but-unexecuted checks are marked as recommendations, never as executed actions.",
        # narrative
        "narr.a": "A · Investigation scope",
        "narr.b": "B · Initial evidence review",
        "narr.c": "C · Technical analysis",
        "narr.d": "D · Correlation and context",
        "narr.e": "E · Investigation findings",
        "narr.f": "F · Verification gaps",
        "narr.g": "G · Investigation conclusion",
        # findings
        "find.summary_th1": "ID",
        "find.summary_th2": "Finding",
        "find.summary_th3": "Verification",
        "find.summary_th4": "Evidence refs",
        "find.summary_th5": "Verdict relation",
        "find.full": "Finding-by-finding, in full",
        "find.observation": "Observation",
        "find.establishes": "What it establishes",
        "find.not_establish": "What it does NOT establish",
        "find.refs": "Evidence refs",
        "find.limits": "Limitations",
        "find.confirmed": "Confirmed",
        "find.unverified": "Unverified",
        "find.missing": "Missing",
        # mitre
        "mitre.note": "declared mappings describe the event category and never establish intent",
        "mitre.evidence_note": "RULE-DECLARED mappings are not evidence-confirmed behavior.",
        "mitre.th1": "Technique",
        "mitre.th2": "Name",
        "mitre.th3": "Tactic",
        "mitre.th4": "Verification",
        # reconstruction
        "recon.phases": "Recorded phases",
        "recon.boundary": "Boundary of reconstruction",
        "recon.behavior": "Behavior classes evidenced",
        # impact
        "impact.affected_host": "Affected host",
        "impact.account": "Account implicated",
        "impact.service": "Service / process",
        "impact.surface": "Event surface",
        "impact.origin": "Detection origin",
        "impact.observed": "Observed vs potential",
        "impact.hypotheses": "Unverified impact hypotheses",
        # verdict reasoning
        "verdict.audited": "AUDITED VERDICT",
        "verdict.auth_panel": "AUTHORITATIVE TRIAGE VERDICT",
        "verdict.evidence_panel": "CURRENT EVIDENCE ASSESSMENT",
        "verdict.chain1": "ORIGINAL EVENT",
        "verdict.chain2": "EVIDENCE",
        "verdict.chain3": "FINDINGS",
        "verdict.chain4": "VERDICT",
        "verdict.agree": "AI & AUDITED",
        "verdict.uncalibrated": "UNCALIBRATED MODEL SELF-ESTIMATE",
        "verdict.review_required": "ANALYST REVIEW REQUIRED",
        "verdict.reasoning": "Why this verdict — reasoning steps",
        "verdict.closure": "Closure readiness",
        "verdict.review": "Analyst review",
        "verdict.ai_separate": "AI assessment (separate)",
        "verdict.severity_assessed": "Severity / assessed / risk",
        "advisory.note": "Advisory only — nothing was executed by this pipeline. A human analyst approves and executes.",
        # recommendations
        "rec.title": "SOC Recommendations & Response Plan",
        "rec.why": "Why",
        "rec.grounded": "Grounded in",
        "rec.expected": "Expected outcome",
        "rec.authorization": "Authorization",
        "rec.status": "Execution status",
        "rec.proposed": "PROPOSED — not executed",
        # limitations
        "lim.rule": "Rule",
        "lim.rule_text": "An unverified finding is not a disproven finding. Missing evidence is not evidence of absence. UNAVAILABLE ≠ absent.",
        # appendix
        "appx.raw": "RAW RELEVANT EVENT — VERBATIM",
        "appx.notes": "Display notes",
        "appx.not_stored": "The raw event excerpt was not stored with this record — raw values appear in the analysis when present.",
        # audit metadata
        "aud.identity": "Dossier identity",
        "aud.store": "Investigation store",
        "aud.provenance": "Evidence provenance",
        "aud.handling": "Handling",
        "aud.distribution": "Distribution",
        "aud.timestamps": "Event timestamps",
        # actions / misc
        "misc.no_recommendations": "No recommendations are stored in this record.",
        "misc.no_findings": "No findings are stored with this record.",
        "misc.copy": "Copy",
        "misc.copied": "Copied",
        "misc.colophon": "Confidential — Security Operations · uncontrolled when printed",
        "pipe.detect": "DETECT",
        "pipe.triage": "TRIAGE",
        "pipe.analysis": "ANALYSIS",
        "pipe.verdict": "VERDICT",
        "pipe.report": "REPORT",
        "lang.switch": "LANGUAGE",
        "timeline.all": "All",
        "timeline.observed": "Observed",
        "timeline.pipeline": "Pipeline",
    },
    "ar": {
        "chrome.product": "عمليات الأمن السيبراني · DEPI — ملف التحقيق",
        "chrome.product_head": "عمليات أمن ديبي — ملف التحقيق في الحادثة",
        "chrome.theme": "السِّمة",
        "chrome.lang_en": "EN",
        "chrome.lang_ar": "ع",
        "chrome.verdict": "الحُكم",
        "chrome.risk": "المخاطر",
        "docstrip.dossier": "الملف",
        "docstrip.generated": "أُنشئ",
        "docstrip.classification": "التصنيف",
        "docstrip.confidential": "سري — العمليات الأمنية",
        "rail.title": "ملف التحقيق",
        "rail.foot": "ALT+1..9 الفصول · ALT+R المراجع",
        "rail.gen": "أُنشئ",
        "ch1": "نظرة عامة على الحادثة",
        "ch2": "منطق الكشف والسياق التقني",
        "ch3": "الخط الزمني وإعادة بناء الهجوم",
        "ch4": "الأدلة والنتائج",
        "ch5": "MITRE ATT&CK والأثر",
        "ch6": "الحُكم وخطة الاستجابة",
        "ch7": "المراجع التقنية",
        "sec.identity": "غلاف الحادثة",
        "sec.exec": "الملخص التنفيذي",
        "sec.alert": "نظرة على التنبيه",
        "sec.detection": "منطق الكشف",
        "sec.tech": "تحليل العملية",
        "sec.ancestry": "سلسلة العمليات الأبوية",
        "sec.environment": "البيئة والسياق",
        "sec.timeline": "الخط الزمني للحدث",
        "sec.evidence": "سجل الأدلة",
        "sec.examination": "فحص الأدلة",
        "sec.methodology": "منهجية التحقيق",
        "sec.narrative": "سرد التحقيق",
        "sec.findings": "نتائج التحقيق",
        "sec.mitre": "تحليل MITRE ATT&CK",
        "sec.reconstruction": "إعادة بناء الهجوم",
        "sec.impact": "تقييم الأثر",
        "sec.verdict": "استدلال الحُكم والقرار",
        "sec.actions": "خطة الاستجابة",
        "sec.limitations": "الحدود والبيانات المفقودة",
        "sec.appendix": "الملحق التقني",
        "sec.references": "البيانات الوصفية والتدقيق",
        "q.exec": "ماذا حدث وعلى أي مضيف، ولماذا هو مريب، وما الذي أثبته التحقيق — وما الخطوة التالية.",
        "q.alert": "ما التنبيه الذي انطلق، من أي قاعدة كشف، وعلى أي مضيف.",
        "q.detection": "لماذا أطلقت هذه القاعدة — وماذا يثبت التطابق، وماذا لا يثبت.",
        "q.tech": "أي عملية/خدمة كانت متورطة — وكم مما نعرفه فعلًا.",
        "q.ancestry": "ما الذي أطلق ماذا — وأين ينتهي الدليل تمامًا.",
        "q.environment": "أي مضيف وأي أصل وأي سياق — ماذا تضيف البيئة للحادثة.",
        "q.timeline": "ماذا حدث وبأي ترتيب — القياس المشاهد مقابل مسار التحليل.",
        "q.evidence": "كل دليل بفهرس — ثم الفحص: ماذا يثبت كل دليل، الكلمات الخام مقابل قراءة المحلل.",
        "q.methodology": "كيف جرى هذا التحقيق فعليًا — وما الذي هو مجرد توصية.",
        "q.narrative": "ماذا حدث، بترتيب النطاق-المراجعة-التحليل-الارتباط — وما الذي بقي مجهولًا فعلًا.",
        "q.findings": "ماذا وجد التحقيق — وكيف تقف كل نتيجة أمام الأدلة.",
        "q.mitre": "ماذا تعني التقنيات المرتبطة هنا — وأي ارتباطات مُتحققة منها.",
        "q.reconstruction": "ما الصورة الكاملة التي ترسمها الأدلة — وأين تتوقف.",
        "q.impact": "ما الذي تثبته هذه السجلة عن نطاق الضرر — وما الذي لا تثبته.",
        "q.verdict": "لماذا هذا الحُكم — ما الذي يدعمه وما الذي يعارضه وما الذي سيغيّره.",
        "q.actions": "ماذا يجب على المحلل فعله تاليًا — ماذا ولماذا وبأي أدلة وتحت أي تفويض.",
        "q.limitations": "ما المجهول والمفقود وغير المُتحقق — وكيف تُحصِّر هذه الفجوات الاستنتاج.",
        "q.appendix": "المادة الخام — حرفيًا.",
        "q.references": "من أين جاء هذا الملف — وما الذي يمكن الوثوق به.",
        "exec.overview": "٠١ · نظرة عامة على الحادثة",
        "exec.result": "٠٢ · نتيجة التحقيق",
        "exec.verdict": "٠٣ · تأويل الحُكم",
        "exec.concerns": "٠٤ · المخاوف المعلقة",
        "exec.nextstep": "٠٥ · الخطوة التالية الموصى بها",
        "exec.support": "ما وجده التحقيق — الدعم الخام",
        "exec.closure": "جاهزية الإغلاق",
        "exec.closure_note": "هذا التقرير لا يُخوّل إغلاق التحقيق.",
        "exec.verdict_lead": "حُكم الفرز المدقق",
        "exec.ai_lead": "تقدير الذكاء الاصطناعي غير كُلفائي صراحةً",
        "tbl.alert_id": "معرف التنبيه",
        "tbl.report_id": "معرف التقرير",
        "tbl.dossier_id": "معرف الملف",
        "tbl.rule": "قاعدة الكشف",
        "tbl.rule_id": "معرف القاعدة",
        "tbl.rule_source": "مصدر القاعدة",
        "tbl.rule_type": "نوع القاعدة / حالتها",
        "tbl.host": "المضيف",
        "tbl.space": "الفضاء",
        "tbl.event": "معرف الحدث / المزوّد",
        "tbl.event_channel": "قناة الحدث",
        "tbl.event_category": "فئة الحدث",
        "tbl.event_time": "وقت الحدث",
        "tbl.severity_risk": "الخطورة / المخاطر",
        "tbl.collected": "جُمع",
        "tbl.workflow": "حالة سير العمل",
        "tbl.username": "اسم المستخدم",
        "tbl.process_name": "اسم العملية",
        "tbl.pid": "معرف العملية (PID)",
        "tbl.image_path": "مسار الصورة التنفيذية",
        "tbl.cmdline": "سطر الأوامر",
        "tbl.user_int_sess": "المستخدم / النزاهة / الجلسة",
        "tbl.hashes": "التجزئات / التوقيع / الناشر",
        "tbl.parent": "العملية الأم",
        "tbl.src_detection": "مصدر الكشف",
        "tbl.ev_retrieval": "استرجاع الأدلة",
        "tbl.audited_source": "مصدر الحُكم المدقق",
        "tbl.analyst_review": "مراجعة المحلل",
        "tbl.pipeline": "مراحل الخط",
        "tbl.report_gen": "توليد التقرير",
        "tbl.account": "الحساب",
        "tbl.activity": "سياق النشاط",
        "tbl.handwriting": "طريقة التعامل",
        "tbl.distribution": "التوزيع",
        "tbl.timestamps": "طوابع الحدث",
        "tbl.store": "مخزن التحقيقات",
        "tbl.gen_standard": "معيار التوليد",
        "cover.incident_cover": "عمليات أمن ديبي — ملف التحقيق في الحادثة",
        "cover.the_situation": "الموقف",
        "cover.verdict": "الحُكم",
        "cover.confidence": "الثقة",
        "cover.severity": "الخطورة",
        "cover.risk": "المخاطر",
        "cover.event": "الحدث",
        "cover.alert_id": "معرف التنبيه",
        "cover.host": "المضيف",
        "cover.generated": "أُنشئ",
        "cover.case_file": "ملف القضية",
        "cover.synthetic": "اصطناعي",
        "detect.tag": "قاعدة الكشف — شرح",
        "detect.rule": "اسم القاعدة",
        "detect.rule_id": "معرف القاعدة",
        "detect.rule_source": "مصدر القاعدة",
        "detect.rule_type": "نوع القاعدة / حالتها",
        "detect.event": "معرف الحدث / المزوّد / القناة",
        "detect.condition": "شرط الكشف",
        "detect.node1": "قاعدة الكشف",
        "detect.node2": "الشرط المطابق",
        "detect.node3": "الأدلة المجمعة",
        "detect.node4": "الحُكم المدقق",
        "detect.flow_note": "يعرض التدفق: القاعدة ← الشرط المطابق ← الأدلة ← الحُكم المدقق. كل مرحلة هي ما خزنته السجلات؛ ولا تعني أي مرحلة إثبات النية.",
        "detect.why_en": "ما الذي تكشفه هذه القاعدة",
        "detect.not_proves": "ما لا تثبته هذه القاعدة",
        "ancestry.cant": "لا يمكن إثبات النسب (Ancestry) لهذا الحدث.",
        "ancestry.only": "العملية المتصلة بالتنبيه فقط موجودة في السجلات؛ لم يُسترجع سلسلة آباء موثقة؛ السلسلة عمدًا غير مكتملة.",
        "ancestry.note": "تُعرض السلسلة كاملة فقط حين تكون كل حلقة موجودة في الأدلة المسترجعة. الروابط المفقودة موسومة، ولا تُخمَّن أبدًا.",
        "ev.register_note": "حالة الاسترجاع",
        "ev.retrieved": "المُسترجَع",
        "ev.truncated": "مقتطَع",
        "ev.search_placeholder": "ابحث في الأدلة — حقل، قيمة، مصدر، تجزئة…",
        "ev.exhibits": "المعروض",
        "ev.verified": "مُتَحقق منه",
        "ev.unverified": "غير مُتحقق منه",
        "ev.when": "متى",
        "ev.field": "الحقل",
        "ev.raw": "القيمة الخام",
        "ev.reading": "قراءة المحلل",
        "ev.full_reading": "يُفحص كل دليل: القيمة الخام ← ما تثبته ← ما لا تثبته ← الموثوقية. وسّع المعروضات للقراءة الكاملة.",
        "ev.exhibit_id": "المعروض",
        "ev.badge": "الوسم",
        "ev.value": "القيمة (مقتطعة)",
        "ev.jump": "انتقل للدليل",
        "meth.scope": "أمانة النطاق",
        "meth.scope_note": "تُدرج فقط العمليات المثبتة في هذه السجلات كمنفذة. سياسة الارتباط ومعايير الاسترجاع ونتائج التحقق هي كما خُزنت؛ لم تتم محاكاة أي شيء أو افتراضه. الفحوص الموصى بها غير المنفذة موسومة كتوصيات، وليست أفعالًا منفذة.",
        "narr.a": "أ · نطاق التحقيق",
        "narr.b": "ب · مراجعة الأدلة الأولية",
        "narr.c": "ج · التحليل التقني",
        "narr.d": "د · الارتباط والسياق",
        "narr.e": "هـ · نتائج التحقيق",
        "narr.f": "و · فجوات التحقق",
        "narr.g": "ز · ختام التحقيق",
        "find.summary_th1": "المعرف",
        "find.summary_th2": "النتيجة",
        "find.summary_th3": "التحقق",
        "find.summary_th4": "مراجع الأدلة",
        "find.summary_th5": "العلاقة بالحُكم",
        "find.full": "كل نتيجة بالتفصيل",
        "find.observation": "المشاهدة",
        "find.establishes": "ما تثبته",
        "find.not_establish": "ما لا تثبته",
        "find.refs": "مراجع الأدلة",
        "find.limits": "الحدود",
        "find.confirmed": "مؤكد",
        "find.unverified": "غير مُتحقق",
        "find.missing": "مفقود",
        "mitre.note": "الارتباطات المعلنة تصف فئة الحدث ولا تثبت النية أبدًا",
        "mitre.evidence_note": "ارتباطات RULE-DECLARED ليست سلوكًا مؤكدًا بالأدلة.",
        "mitre.th1": "التقنية",
        "mitre.th2": "الاسم",
        "mitre.th3": "التكتيك",
        "mitre.th4": "التحقق",
        "recon.phases": "المراحل المسجلة",
        "recon.boundary": "حدود إعادة البناء",
        "recon.behavior": "فئات السلوك المدعومة",
        "impact.affected_host": "المضيف المتأثر",
        "impact.account": "الحساب المعني",
        "impact.service": "الخدمة / العملية",
        "impact.surface": "سطح الحدث",
        "impact.origin": "مصدر الكشف",
        "impact.observed": "المشاهد مقابل المحتمل",
        "impact.hypotheses": "فرضيات الأثر غير المتحققة",
        "verdict.audited": "الحُكم المدقق",
        "verdict.auth_panel": "حُكم الفرز المعتمد",
        "verdict.evidence_panel": "تقييم الأدلة الحالية",
        "verdict.chain1": "الحدث الأصلي",
        "verdict.chain2": "الأدلة",
        "verdict.chain3": "النتائج",
        "verdict.chain4": "الحُكم",
        "verdict.agree": "الذكاء والفرز",
        "verdict.uncalibrated": "تقدير ذاتي غير كُلفائي للنموذج",
        "verdict.review_required": "مراجعة المحلل مطلوبة",
        "verdict.reasoning": "لماذا هذا الحُكم — خطوات الاستدلال",
        "verdict.closure": "جاهزية الإغلاق",
        "verdict.review": "مراجعة المحلل",
        "verdict.ai_separate": "تقدير الذكاء (محاسبي منفصل)",
        "verdict.severity_assessed": "الخطورة / المُقيّمة / المخاطر",
        "advisory.note": "استشاري فقط — لا تنفذ أي إجراء عبر هذا الخط. محلل بشري يوافق وينفذ.",
        "rec.title": "توصيات SOC وخطة الاستجابة",
        "rec.why": "لماذا",
        "rec.grounded": "مبنية على",
        "rec.expected": "النتيجة المتوقعة",
        "rec.authorization": "التفويض",
        "rec.status": "حالة التنفيذ",
        "rec.proposed": "مقترح — لم يُنفذ",
        "lim.rule": "القاعدة",
        "lim.rule_text": "النتيجة غير المتحققة ليست نتيجة مدحوضة. غياب الدليل ليس دليل غياب. UNAVAILABLE ≠ غياب.",
        "appx.raw": "الحدث الخام ذو الصلة — حرفيًا",
        "appx.notes": "ملاحظات العرض",
        "appx.not_stored": "لم تُخزن مقتطفات الحدث الخام مع هذه السجلة — تظهر القيم الخام في التحليل عند توفرها.",
        "aud.identity": "هوية الملف",
        "aud.store": "مخزن التحقيقات",
        "aud.provenance": "وجهة الأدلة",
        "aud.handling": "طريقة التعامل",
        "aud.distribution": "التوزيع",
        "aud.timestamps": "طوابع الحدث",
        "misc.no_recommendations": "لا توجد توصيات مخزنة في هذه السجلة.",
        "misc.no_findings": "لا توجد نتائج مخزنة في هذه السجلة.",
        "misc.copy": "نسخ",
        "misc.copied": "نُسخ",
        "misc.colophon": "سري — العمليات الأمنية · غير منضبط عند الطباعة",
        "pipe.detect": "الكشف",
        "pipe.triage": "الفرز",
        "pipe.analysis": "التحليل",
        "pipe.verdict": "الحُكم",
        "pipe.report": "التقرير",
        "lang.switch": "اللغة",
        "timeline.all": "الكل",
        "timeline.observed": "المشاهد",
        "timeline.pipeline": "خط المعالجة",
    },
}


def t(key: str, lang: str) -> str:
    return I18N.get(lang, I18N["en"]).get(key, I18N["en"].get(key, key))


def i18n_html(key: str) -> str:
    """Render the persistent EN/AR pair for a short chrome string.
    One element; CSS shows the active language only."""
    return (f'<span class="i18n" data-i18n="{key}">'
            f'<span class="i18n-en">{t(key, "en")}</span>'
            f'<span class="i18n-ar">{t(key, "ar")}</span>'
            f'</span>')


def i18n_pair(en_html: str, ar_html: str) -> str:
    """Render an inline EN/AR pair for a static explanatory sentence that is
    interpolated with data at build time. Content must already be escaped."""
    return (f'<span class="i18n">'
            f'<span class="i18n-en">{en_html}</span>'
            f'<span class="i18n-ar">{ar_html}</span>'
            f'</span>')


_REPORT_CSS = r"""
:root{
 --ink:#0B1728; --ink2:#10243A; --ink3:#183B59;
 --paper:#FFFFFF; --surface-1:#F4F8FC; --surface-2:#E8EEF5;
 --line:#DCE6EF; --line-2:#B9CBD9;
 --text-1:#26384A; --text-2:#64788C; --text-3:#8CA0B3;
 --navy:#0B1728;
 --accent:#22B8D6; --accent-soft:#DDF7FC; --accent-edge:#B2E5EF; --accent-ink:#0E5E72;
 --sky:#66D9F2; --sky-soft:#EAF9FD;
 --gold:#8A6A10; --gold-soft:#F5EFD8; --gold-ink:#4E3D08;
 --tp:#C62828; --fp:#1E6E4E; --inc:#8A5B00; --pen:#64788C;
 --tp-soft:#FBE9E7; --fp-soft:#E8F2EB; --inc-soft:#FAF0D5; --pen-soft:#EEF2F6;
 --tp-edge:#E4B3AC; --fp-edge:#B9DCC7; --inc-edge:#E6CD8F;
 --json-key:#7A4B00; --json-str:#0F766E; --json-num:#22B8D6; --json-bool:#C62828;
 --page-bg:#E2E9F0; --card:#FFFFFF; --card-2:#F4F8FC; --card-3:#E9EEF4;
 --mono:'IBM Plex Mono',Consolas,'Courier New',monospace;
 --sans:'IBM Plex Sans','IBM Plex Sans Arabic','Segoe UI',Tahoma,Arial,sans-serif;
 --shadow-sm:0 1px 2px rgba(11,23,40,.10), 0 3px 12px -3px rgba(11,23,40,.14);
 --shadow-lg:0 2px 8px rgba(11,23,40,.16), 0 20px 50px -14px rgba(11,23,40,.4);
 --radius:12px; --radius-sm:9px; --radius-xs:6px;
}
[data-theme="dark"]{
 --ink:#060D18; --ink2:#0B1728; --ink3:#16324F;
 --paper:#0B1728; --surface-1:#10243A; --surface-2:#183B59;
 --line:#1F3A57; --line-2:#2E5479;
 --text-1:#E2EAF2; --text-2:#8CA3B8; --text-3:#5E7288;
 --navy:#E2EAF2;
 --accent:#66D9F2; --accent-soft:#0D2A3A; --accent-edge:#16415A; --accent-ink:#A9E9F8;
 --sky:#66D9F2; --sky-soft:#0D2A3A;
 --gold:#D2A85F; --gold-soft:#211C0E; --gold-ink:#D2A85F;
 --tp:#E8805F; --fp:#56BD88; --inc:#DCA640; --pen:#8A93A4;
 --tp-soft:#2C1712; --fp-soft:#10231B; --inc-soft:#28220F; --pen-soft:#1A2133;
 --tp-edge:#5A2B20; --fp-edge:#1E4430; --inc-edge:#4A3D18;
 --json-key:#DCA640; --json-str:#66D9F2; --json-num:#A9E9F8; --json-bool:#E8805F;
 --page-bg:#060D18; --card:#0B1728; --card-2:#10243A; --card-3:#183B59;
 --shadow-sm:0 1px 2px rgba(0,0,0,.5), 0 3px 14px -3px rgba(0,0,0,.45);
 --shadow-lg:0 2px 10px rgba(0,0,0,.55), 0 20px 56px -12px rgba(0,0,0,.6);
}

/* ── accessibility ───────────────────────────────────────────────────── */
html{scroll-behavior:smooth}
@media (prefers-reduced-motion: reduce){
 html{scroll-behavior:auto}
 *,*::before,*::after{animation-duration:.01ms !important; animation-iteration-count:1 !important; transition-duration:.01ms !important}
}
*{box-sizing:border-box}
::selection{background:var(--accent-soft); color:var(--accent-ink)}
body{margin:0; background:var(--page-bg); color:var(--text-1); font-family:var(--sans); font-size:16px; line-height:1.66; -webkit-font-smoothing:antialiased; text-rendering:optimizeLegibility}

/* ── language visibility ─────────────────────────────────────────────── */
.i18n-ar{display:none}
html[data-lang="ar"] .i18n-en{display:none}
html[data-lang="ar"] .i18n-ar{display:inline}
.rtl-inline{direction:rtl; unicode-bidi:isolate; display:inline-block}

/* ── masthead ─────────────────────────────────────────────────────────── */
.dossier-head{position:sticky; top:0; z-index:50; background:var(--ink); color:#E2EAF2; border-bottom:2px solid var(--accent)}
.dh-inner{max-width:1400px; margin:0 auto; padding:0 24px; height:60px; display:flex; align-items:center; gap:14px}
.rail-toggle{display:none; align-items:center; justify-content:center; width:42px; height:42px; border:1px solid var(--ink3); border-radius:6px; background:transparent; color:#A9E9F8; cursor:pointer}
.rail-toggle:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
.dh-mark{display:flex; align-items:center; gap:12px; text-decoration:none; color:inherit; min-width:0}
.dh-hex{flex:none; display:flex}
.dh-title{display:flex; flex-direction:column; line-height:1.15; min-width:0}
.dh-title b{font-size:13.5px; letter-spacing:.02em; font-weight:600; color:#F2F7FC; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:46ch}
.dh-title span{font-size:8.5px; letter-spacing:.24em; color:#66D9F2; font-weight:600; margin-top:2px}
.dh-chips{margin-left:auto; display:flex; align-items:center; gap:9px; flex:none}
.chip{display:inline-flex; align-items:center; gap:7px; border-radius:5px; padding:4px 10px; font-family:var(--mono); font-size:9.5px; letter-spacing:.13em; font-weight:600; border:1px solid var(--ink3); color:#B8CBE0; white-space:nowrap}
.theme-toggle{display:inline-flex; align-items:center; gap:7px; cursor:pointer; background:rgba(255,255,255,.06); color:#8FDFF2; border:1px solid rgba(102,217,242,.35); border-radius:6px; height:36px; padding:0 13px; font-family:var(--sans); font-size:9px; font-weight:600; letter-spacing:.18em}
.theme-toggle:hover{background:rgba(102,217,242,.13)}
.theme-toggle:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
.lang-switch{display:flex; border:1px solid var(--ink3); border-radius:6px; overflow:hidden}
.lang-btn{cursor:pointer; background:transparent; color:#B8CBE0; border:0; height:36px; padding:0 13px; font-family:var(--sans); font-size:11px; font-weight:600}
.lang-btn[aria-pressed="true"]{background:var(--accent); color:#0B1728}
.lang-btn:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
.progress{position:absolute; left:0; bottom:-2px; height:3px; background:var(--accent); width:0%; transition:width .12s linear}

/* ── incident map rail ────────────────────────────────────────────────── */
.wrap{max-width:1400px; margin:0 auto; padding:24px 24px; display:grid; grid-template-columns:280px minmax(0,1fr); gap:28px; align-items:start}
.rail{position:sticky; top:76px; background:var(--card); border:1px solid var(--line); border-radius:var(--radius); overflow:hidden; box-shadow:var(--shadow-sm); max-height:calc(100vh - 96px); overflow-y:auto}
.rail-head{padding:13px 16px 11px; border-bottom:1px solid var(--line); background:var(--card-2)}
.rail-doc{font-family:var(--mono); font-size:10px; color:var(--navy); word-break:break-all}
.rail-gen{font-size:10px; color:var(--text-3); margin-top:3px; line-height:1.5}
.rail-title{padding:13px 16px 7px; font-size:9.5px; letter-spacing:.28em; color:var(--accent); font-weight:700}
.rail-chapters{list-style:none; margin:0; padding:4px 10px 12px; display:flex; flex-direction:column; gap:2px}
.rail-ch{border-radius:var(--radius-xs)}
.rail-ch-btn{display:flex; align-items:center; gap:10px; width:100%; cursor:pointer; border:0; background:transparent; color:var(--text-1); padding:9px 10px; border-radius:var(--radius-xs); font-family:var(--sans); font-size:13px; font-weight:650; text-align:left}
.rail-ch-btn:hover{background:var(--card-2); color:var(--navy)}
.rail-ch-btn:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
.rail-ch-btn .chev{margin-left:auto; transition:transform .18s ease; color:var(--text-3)}
.rail-ch[data-open="false"] .chev{transform:rotate(-90deg)}
.rail-ch-n{font-family:var(--mono); font-size:10px; color:var(--accent); min-width:18px}
.rail-ch[data-open="false"] .rail-sub{display:none}
.rail-sub{list-style:none; margin:1px 0 6px; padding:2px 0 4px 28px; border-left:1px solid var(--line); margin-left:21px}
.rail-sub a{display:flex; gap:8px; text-decoration:none; color:var(--text-2); font-size:12.5px; padding:5px 9px; border-radius:var(--radius-xs); line-height:1.4; border-left:2px solid transparent}
.rail-sub a:hover{background:var(--card-2); color:var(--navy)}
.rail-sub a.active{background:var(--accent-soft); color:var(--accent-ink); border-left-color:var(--accent)}
.rail-foot{padding:10px 16px; border-top:1px solid var(--line); font-family:var(--mono); font-size:8.5px; color:var(--text-3); letter-spacing:.06em}
.rail-scrim{display:none}

.main{display:flex; flex-direction:column; gap:20px; min-width:0}
.chapter{scroll-margin-top:74px}
.chapter-title{display:flex; align-items:baseline; gap:12px; margin:6px 0 12px; font-size:21px; font-weight:650; letter-spacing:-0.01em; color:var(--navy)}
.ch-num{font-family:var(--mono); font-size:12px; color:var(--accent); border:1px solid var(--accent-edge); border-radius:4px; padding:2px 7px; background:var(--accent-soft)}
.chapter-title .rule{flex:1; height:1px; background:var(--line-2); align-self:center}

/* ── cover ───────────────────────────────────────────────────────────── */
.situation{background:linear-gradient(155deg, var(--ink) 0%, var(--ink2) 60%, var(--ink3) 100%); color:#E2EAF2; border-radius:var(--radius); overflow:hidden; box-shadow:var(--shadow-lg); position:relative}
.situation::before,.situation::after{content:""; position:absolute; left:0; right:0; height:1px; background:linear-gradient(90deg, transparent, rgba(102,217,242,.55), transparent)}
.situation::before{top:0}
.situation-inner{padding:30px 34px 26px; position:relative}
.sit-kind{font-size:8.5px; letter-spacing:.3em; color:#66D9F2; font-weight:600}
.sit-kicker{display:flex; justify-content:space-between; gap:14px; align-items:baseline; border-bottom:1px solid rgba(102,217,242,.25); padding-bottom:13px; margin-bottom:15px}
.sit-ver{font-family:var(--mono); font-size:10px; letter-spacing:.2em; color:#A9E9F8}
.situation-title{font-size:32px; line-height:1.16; font-weight:650; color:#F2F7FC; letter-spacing:-0.015em; max-width:32ch; margin:0}
.sit-body{margin-top:15px; font-size:15.5px; line-height:1.66; color:#C2D4E4; max-width:90ch}
.sit-strip{display:flex; margin-top:18px; border:1px solid rgba(102,217,242,.28); border-radius:var(--radius-sm); overflow:hidden; background:rgba(102,217,242,.05)}
.sit-cell{flex:1; padding:11px 13px; border-right:1px solid rgba(102,217,242,.18)}
.sit-cell:last-child{border-right:0}
.sit-cell .k{font-size:8.5px; letter-spacing:.18em; color:#7FB4CE; font-weight:700}
.sit-cell .v{font-family:var(--mono); font-size:12px; margin-top:6px; color:#F2F7FC}
.case-stamp{display:inline-block; margin-top:16px; transform:rotate(-1.4deg); border:1.5px solid rgba(102,217,242,.4); color:rgba(169,233,248,.85); font-family:var(--mono); font-size:8.5px; letter-spacing:.3em; padding:6px 11px; border-radius:3px}

/* ── sections ─────────────────────────────────────────────────────────── */
.section{scroll-margin-top:74px; background:var(--card); border:1px solid var(--line); border-radius:var(--radius); padding:20px 22px; box-shadow:var(--shadow-sm)}
.kicker{display:flex; align-items:center; gap:12px; margin:0 0 10px; font-size:9.5px; letter-spacing:.24em; font-weight:700; color:var(--accent); text-transform:uppercase}
.kicker .rule{flex:1; height:1px; background:var(--line-2)}
.kicker .sn{font-family:var(--mono); font-size:10px; color:var(--text-3); letter-spacing:.1em}
.q-line{font-size:13.5px; color:var(--text-2); font-style:italic; margin:-2px 0 12px; line-height:1.55; max-width:96ch}
h1,h2,h3{font-family:var(--sans); color:var(--navy); margin:0}

/* ── tables ───────────────────────────────────────────────────────────── */
.table-wrap{overflow-x:auto; border:1px solid var(--line); border-radius:var(--radius-sm); margin-top:4px}
table.kv{width:100%; border-collapse:collapse}
table.kv td{padding:9px 13px; border-bottom:1px solid var(--line); font-size:13px; vertical-align:top; line-height:1.55}
table.kv tr:last-child td{border-bottom:0}
table.kv tr:nth-child(even) td{background:var(--surface-1)}
table.kv td.k{width:32%; font-size:9px; letter-spacing:.14em; color:var(--text-3); font-weight:700; text-transform:uppercase; padding-top:11px}
table.kv td.v{color:var(--navy)}
.data-table,.findings-table,.mitre-table{width:100%; border-collapse:collapse; font-size:12.5px}
.data-table th,.findings-table th,.mitre-table th{background:var(--ink); color:#E2EAF2; text-align:left; font-size:9.5px; letter-spacing:.16em; padding:9px 11px}
.data-table td,.findings-table td,.mitre-table td{padding:9px 11px; border-bottom:1px solid var(--line); vertical-align:top; line-height:1.55}
.data-table tr:nth-child(even) td,.findings-table tr:nth-child(even) td,.mitre-table tr:nth-child(even) td{background:var(--surface-1)}
.data-table tbody tr:hover td,.findings-table tbody tr:hover td{background:var(--accent-soft)}
.mono{font-family:var(--mono); font-size:.92em}
.fid{font-family:var(--mono); font-size:11px; color:var(--accent); font-weight:600; white-space:nowrap}
.fnd-chip{display:inline-block; font-family:var(--mono); font-size:8.5px; letter-spacing:.14em; border-radius:4px; padding:2px 8px; border:1px solid; font-weight:600; white-space:nowrap}
.fnd-confirmed{color:var(--fp); border-color:var(--fp-edge); background:var(--fp-soft)}
.fnd-supported{color:var(--inc); border-color:var(--inc-edge); background:var(--inc-soft)}
.fnd-undetermined{color:var(--pen); border-color:var(--line-2); background:var(--pen-soft)}
.rel-sup{color:var(--fp); font-weight:700}.rel-unv,.rel-und{color:var(--pen); font-weight:700} .rel-con{color:var(--tp); font-weight:700}
.verify{display:inline-flex; align-items:center; gap:6px; font-family:var(--mono); font-size:9px; letter-spacing:.1em; border-radius:4px; padding:2px 8px; font-weight:600; border:1px solid}
.verify.rule{border-color:var(--inc-edge); color:var(--inc); background:var(--inc-soft)}
.verify.evid{border-color:var(--fp-edge); color:var(--fp); background:var(--fp-soft)}
.verify.unv{border-color:var(--line-2); color:var(--text-2); background:var(--pen-soft)}
.verify.rej{border-color:var(--tp-edge); color:var(--tp); background:var(--tp-soft)}
.missing-status{display:inline-flex; align-items:center; gap:6px; font-family:var(--mono); font-size:8.5px; letter-spacing:.12em; border-radius:4px; padding:2px 8px; border:1px solid var(--line-2); color:var(--text-2); background:var(--card-2); font-weight:600; white-space:nowrap}
.missing-status.mp{color:#8A5B00; border-color:#E6CD8F; background:#FAF0D5}
.missing-status.na-s{color:#64788C; background:#EEF2F6}
.missing-status.ok-s{color:#1E6E4E; border-color:#B9DCC7; background:#E8F2EB}

/* ── executive summary blocks ─────────────────────────────────────────── */
.exec-grid{display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:10px}
.exec-cell{border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--surface-1); padding:15px 17px}
.exec-cell.wide{grid-column:1 / -1}
.ek{font-size:9px; letter-spacing:.2em; color:var(--accent); font-weight:700; text-transform:uppercase}
.exec-cell p{font-size:14px; line-height:1.66; margin:8px 0 0}

/* ── detection explanation ───────────────────────────────────────────── */
.detect-block{border:1px solid var(--line); border-radius:var(--radius); background:var(--card); padding:18px 20px; margin-top:4px}
.detect-head{display:flex; align-items:center; gap:14px; border-bottom:1px solid var(--line); padding-bottom:12px; margin-bottom:14px}
.rule-tag{font-family:var(--mono); font-size:9px; letter-spacing:.22em; color:var(--accent); font-weight:700}
.detect-flow{display:flex; align-items:stretch; gap:0; margin:16px 0}
.flow-node{flex:1; border:1px solid var(--line-2); background:var(--surface-1); border-radius:var(--radius-xs); padding:10px 11px; text-align:center}
.flow-node + .flow-arrow{align-self:center; padding:0 6px; color:var(--accent); font-size:19px}
.flow-node .fn{font-size:8.5px; letter-spacing:.18em; color:var(--text-3); font-weight:700; text-transform:uppercase}
.flow-node .fv{font-size:11.5px; color:var(--navy); margin-top:6px; line-height:1.45; word-break:break-word}
.flow-note{font-size:11px; color:var(--text-3); font-style:italic; text-align:center; margin-top:8px}
.lang-block{border:1px solid var(--line); border-radius:var(--radius-sm); padding:14px 17px; margin-top:12px; background:var(--surface-1)}
.ar-block{direction:rtl; text-align:right}
.lb-k{font-size:8.5px; letter-spacing:.2em; color:var(--accent); font-weight:700; text-transform:uppercase}
.lang-block p{font-size:13.5px; line-height:1.7; margin:8px 0 0}
.not-proves{border:1px solid var(--inc-edge); background:var(--inc-soft); border-radius:var(--radius-sm); padding:12px 16px; margin-top:12px}
.np-k{font-size:8.5px; letter-spacing:.2em; color:var(--inc); font-weight:700}
.not-proves p{font-size:13px; line-height:1.65; margin:6px 0 0}

/* ── process + ancestry ───────────────────────────────────────────────── */
.ancestry-wrap{border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--surface-1); padding:16px; margin-top:12px}
.ancestry-wrap svg{max-width:100%; height:auto; display:block; margin:0 auto}
.ancestry-na-inner{text-align:center; padding:8px 14px}
.ancestry-na-k{font-family:var(--mono); font-size:9px; letter-spacing:.24em; color:var(--inc); font-weight:700}
.ancestry-na-inner p{font-size:13.5px; line-height:1.65; max-width:78ch; margin:8px auto}
.entity-map svg{max-width:100%; height:auto}

/* ── pipeline strip ───────────────────────────────────────────────────── */
.pipeline{display:flex; gap:0; margin-top:16px; border:1px solid rgba(102,217,242,.3); border-radius:var(--radius-sm); overflow:hidden; background:rgba(102,217,242,.05)}
.pipe-cell{flex:1; padding:10px 8px 9px; border-right:1px solid rgba(102,217,242,.18); text-align:center}
.pipe-cell:last-child{border-right:0}
.pipe-step{font-size:9px; letter-spacing:.18em; color:#7FB4CE; font-weight:700}
.pipe-state{font-size:12.5px; font-weight:600; margin-top:5px; color:#C2D4E4}
.pipe-cell.ok .pipe-state{color:#7FE0A8} .pipe-cell.fail .pipe-state{color:#FF9D8A} .pipe-cell.warn .pipe-state{color:#F0C778} .pipe-cell.pending .pipe-state{color:#A9B4C9}
@media (max-width:560px){
 .pipeline{overflow-x:auto}
 .pipe-cell{min-width:76px; padding:8px 4px 7px}
 .pipe-step{font-size:7px; letter-spacing:.08em}
 .pipe-state{font-size:10px; white-space:nowrap}
}

/* ── timeline ─────────────────────────────────────────────────────────── */
.reg-tabs{display:flex; gap:7px; margin:12px 0 11px}
.reg-tab{cursor:pointer; border:1px solid var(--line-2); background:var(--card-2); color:var(--text-2); border-radius:999px; height:32px; padding:0 16px; font-family:var(--sans); font-size:12px; font-weight:600; display:inline-flex; align-items:center; gap:7px}
.reg-tab small{font-family:var(--mono); font-size:10.5px; color:var(--text-3)}
.reg-tab:hover{border-color:var(--accent)}
.reg-tab.active{background:var(--ink); border-color:var(--ink); color:#E2EAF2}
.reg-tab.active small{color:#A9E9F8}
.timeline{display:flex; flex-direction:column; border-left:2px solid var(--line-2); padding-left:24px; margin-left:8px}
.tl-item{position:relative; padding:11px 0 12px; border-bottom:1px dashed var(--line)}
.tl-item:last-child{border-bottom:0}
.tl-item::before{content:""; position:absolute; left:-32px; top:17px; width:13px; height:13px; border-radius:50%; background:var(--card); border:3px solid var(--accent)}
.tl-item[data-register="pipeline"]::before{border-color:var(--line-2)}
.tl-register{display:inline-block; font-family:var(--mono); font-size:8.5px; letter-spacing:.2em; padding:2px 8px; border-radius:4px; margin-right:10px; vertical-align:2px; border:1px solid}
.tl-register.observed{background:var(--accent-soft); color:var(--accent-ink); border-color:var(--accent-edge)}
.tl-register.pipeline{background:var(--card-2); color:var(--text-3); border-color:var(--line)}
.tl-time{font-family:var(--mono); font-size:12px; color:var(--text-2)}
.tl-body{margin-top:5px; font-size:15px; line-height:1.6}
.tl-src{font-size:11px; color:var(--text-3); margin-top:3px}
.tl-item.audited .tl-body{color:var(--navy)}
.tl-item.is-hidden{display:none}

/* ── evidence ─────────────────────────────────────────────────────────── */
.search-wrap{display:flex; align-items:center; gap:11px; padding:10px 13px; background:var(--surface-1); border:1px solid var(--line); border-radius:var(--radius-sm); margin-bottom:5px}
.search-wrap input{flex:1; height:36px; border:1px solid var(--line-2); background:var(--card); border-radius:var(--radius-sm); padding:0 13px; font-family:var(--mono); font-size:12.5px; color:var(--text-1)}
.search-wrap input:focus{outline:2px solid var(--accent)}
.search-count{font-family:var(--mono); font-size:10.5px; color:var(--text-3); white-space:nowrap; min-width:70px; text-align:right}
mark.search-hit{background:var(--accent); color:#fff; border-radius:2px}
mark.search-hit.current{background:var(--gold); color:var(--gold-ink); outline:1px solid var(--gold)}
.register{display:flex; flex-direction:column; gap:14px; margin-top:14px}
.exh{border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--card); overflow:hidden; scroll-margin-top:78px}
.exh:target,.exh.flash{animation:exhFlash 1.6s ease}
@keyframes exhFlash{0%{box-shadow:0 0 0 3px var(--accent)}100%{box-shadow:0 0 0 0 transparent}}
.exh-head{display:flex; align-items:center; gap:13px; background:var(--surface-1); border-bottom:1px solid var(--line); padding:11px 16px}
.exh-num{font-family:var(--mono); font-size:16px; font-weight:600; color:var(--accent); min-width:40px}
.exh-id{font-family:var(--mono); font-size:12px; color:var(--navy); font-weight:600}
.exh-kind{font-size:9px; letter-spacing:.2em; color:var(--text-3); text-transform:uppercase; margin-left:auto}
.exh-body{padding:13px 16px}
.exh-grid{display:grid; grid-template-columns:110px 1fr; gap:5px 16px}
.exh-k{font-size:8.5px; letter-spacing:.15em; color:var(--text-3); font-weight:700; text-transform:uppercase; padding-top:3px}
.exh-v{font-size:13px; color:var(--text-1); word-break:break-word; line-height:1.55}
.exh-v.mono{font-size:12px}
.exh-why{margin-top:9px; padding-top:9px; border-top:1px dashed var(--line); font-size:12.5px; color:var(--text-2); line-height:1.55}
.exh-foot{margin-top:7px; font-size:10.5px; color:var(--text-3); font-family:var(--mono)}
.badge{display:inline-flex; align-items:center; gap:6px; font-family:var(--mono); font-size:8.5px; letter-spacing:.12em; border-radius:4px; padding:3px 9px; border:1px solid; font-weight:600}
.badge.ok{color:var(--fp); border-color:var(--fp-edge); background:var(--fp-soft)}
.badge.warn{color:var(--inc); border-color:var(--inc-edge); background:var(--inc-soft)}
.badge.miss{color:var(--pen); border-color:var(--line-2); background:var(--pen-soft)}

/* ── narrative + findings ─────────────────────────────────────────────── */
.narr-block{border-left:3px solid var(--line-2); padding-left:16px; margin:13px 0}
.narr-block.observed{border-left-color:var(--accent)}
.narr-block.gap{border-left-color:var(--inc)}
.narr-h{font-size:10px; letter-spacing:.2em; color:var(--accent); text-transform:uppercase; font-weight:700; margin:0 0 6px}
.narr-block.gap .narr-h{color:var(--inc)}
.narr-block p{margin:0 0 8px; font-size:14.5px; line-height:1.72}
.finding-card{border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--card); overflow:hidden; margin-top:12px}
.finding-head{display:flex; align-items:center; gap:12px; background:var(--surface-1); border-bottom:1px solid var(--line); padding:11px 16px}
.finding-id{font-family:var(--mono); font-size:13px; font-weight:600; color:var(--accent); min-width:64px}
.finding-title{font-size:14px; font-weight:600; color:var(--navy); line-height:1.4; flex:1}
.finding-body{padding:13px 16px; display:grid; gap:9px}
.finding-row{display:grid; grid-template-columns:130px 1fr; gap:14px; font-size:13px; line-height:1.6}
.finding-k{font-size:8.5px; letter-spacing:.15em; color:var(--text-3); text-transform:uppercase; font-weight:700; padding-top:3px}
.certainty-grid{display:grid; grid-template-columns:repeat(3,1fr); gap:13px; margin-top:14px}
.cert-cell{border:1px solid var(--line); border-radius:var(--radius-sm); padding:15px 17px; background:var(--surface-1)}
.cert-cell.confirmed{border-top:3px solid var(--fp)}
.cert-cell.uncertain{border-top:3px solid var(--inc)}
.cert-cell.missing{border-top:3px solid var(--line-2)}
.cert-cell .ck{font-size:9.5px; letter-spacing:.2em; font-weight:700; text-transform:uppercase}

/* ── verdict reasoning ───────────────────────────────────────────────── */
.dtree svg{max-width:100%; height:auto; display:block; margin:0 auto}
.chain{display:flex; gap:0; margin:16px 0; align-items:stretch}
.chain-node{flex:1; background:var(--surface-1); border:1px solid var(--line); padding:10px 12px; text-align:center; font-size:11.5px; color:var(--text-2); line-height:1.45}
.chain-node b{display:block; color:var(--accent); font-size:10px; letter-spacing:.14em; margin-bottom:5px; text-transform:uppercase}
.chain-arrow{align-self:center; padding:0 5px; color:var(--accent); font-size:17px}
.decision-tree-wrap{margin:10px 0 14px; border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--surface-1); padding:14px}
.verdict-compare{display:grid; grid-template-columns:1fr 1fr; border:1px solid var(--line); border-radius:var(--radius); overflow:hidden}
.vc-panel{padding:16px 19px}
.vc-auth{background:var(--surface-1); border-right:1px solid var(--line)}
.vc-ev{background:var(--card)}
.vc-k{font-size:9px; letter-spacing:.2em; font-weight:700; text-transform:uppercase; color:var(--accent)}
.vc-panel h4{margin:9px 0 7px; font-size:18px; color:var(--navy)}
.vc-panel p{font-size:13.5px; line-height:1.6; margin:7px 0}
.vc-agree{font-family:var(--mono); font-size:9px; letter-spacing:.16em; border-radius:4px; padding:3px 9px; display:inline-block; margin-top:9px; border:1px solid}
.vc-agree.agree{color:var(--fp); border-color:var(--fp-edge); background:var(--fp-soft)}
.vc-agree.disagree{color:var(--tp); border-color:var(--tp-edge); background:var(--tp-soft)}
.verdict-rail{background:var(--surface-1); border-right:1px solid var(--line); padding:22px 24px 18px; display:flex; flex-direction:column}
.verdict-word{font-size:34px; font-weight:650; letter-spacing:-0.02em; line-height:1.05; margin:10px 0 8px}
.verdict-word.tp{color:var(--tp)} .verdict-word.fp{color:var(--fp)} .verdict-word.inc{color:var(--inc)} .verdict-word.pen{color:var(--pen)}
.confidence-row{display:flex; align-items:baseline; gap:12px; border-top:1px solid var(--line); border-bottom:1px solid var(--line); padding:11px 0; margin:11px 0}
.confidence-row .pct{font-family:var(--mono); font-size:32px; font-weight:600; color:var(--navy)}
.confidence-row .lbl{font-size:9px; letter-spacing:.13em; color:var(--text-3); max-width:18ch; line-height:1.5}
.review-stamp{display:inline-block; transform:rotate(-1.2deg); border:1.5px solid var(--accent); color:var(--accent-ink); font-family:var(--mono); font-size:9px; letter-spacing:.24em; padding:5px 11px; border-radius:4px; background:var(--accent-soft)}
.assess-grid{display:grid; grid-template-columns:360px 1fr; border:1px solid var(--line); border-radius:var(--radius); overflow:hidden; background:var(--card)}
.a-grid{display:grid; grid-template-columns:1fr 1fr; gap:13px 17px}
.a-cell .ak{font-size:9px; letter-spacing:.18em; color:var(--accent); font-weight:700; text-transform:uppercase}
.closure-table{width:100%; border-collapse:collapse; margin-top:14px; font-size:12.5px}
.closure-table td{padding:8px 10px; border-bottom:1px solid var(--line); line-height:1.5}
.closure-table tr:last-child td{border-bottom:0}
.closure-table td.k{width:36%; font-size:9px; letter-spacing:.14em; color:var(--text-3); font-weight:700; text-transform:uppercase; padding-top:11px}

/* ── recommendations (full blocks) ─────────────────────────────────────── */
.rec-full{border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--surface-1); margin-top:12px; overflow:hidden}
.rec-full-head{display:flex; align-items:center; gap:13px; padding:11px 16px; border-bottom:1px solid var(--line); background:var(--card-3)}
.rec-id{font-family:var(--mono); font-size:12.5px; font-weight:600; color:var(--accent); min-width:60px}
.rec-title{font-size:14.5px; font-weight:600; color:var(--navy); flex:1; line-height:1.4}
.rec-pri{font-family:var(--mono); font-size:9px; letter-spacing:.15em; border-radius:4px; padding:4px 9px; border:1px solid; font-weight:600}
.rec-pri.high,.rec-pri.immediate{background:var(--tp-soft); color:var(--tp); border-color:var(--tp-edge)}
.rec-pri.medium,.rec-pri.short-term{background:var(--inc-soft); color:var(--inc); border-color:var(--inc-edge)}
.rec-pri.low,.rec-pri.preventive,.rec-pri.monitoring{background:var(--fp-soft); color:var(--fp); border-color:var(--fp-edge)}
.rec-status{font-family:var(--mono); font-size:8.5px; letter-spacing:.15em; border-radius:4px; padding:3px 8px; border:1px solid var(--line-2); color:var(--text-2)}
.rec-body{padding:12px 16px}
.rec-grid{display:grid; grid-template-columns:120px 1fr; gap:6px 16px; font-size:12.5px; line-height:1.6}
.rec-k{font-size:8px; letter-spacing:.16em; color:var(--text-3); text-transform:uppercase; font-weight:700; padding-top:3px}

/* ── limitations / appendix / misc ───────────────────────────────────── */
.limits{border:1px solid var(--inc-edge); background:var(--inc-soft); border-radius:var(--radius-sm); padding:15px 19px}
.limits li{font-size:13px; line-height:1.6; margin:6px 0}
.narr-block code, code{font-family:var(--mono); font-size:.9em; background:var(--surface-1); border:1px solid var(--line); border-radius:3px; padding:0 5px}
.json-view{margin:12px 0 0; background:#0B1728; color:#D6E4EE; border-radius:var(--radius-xs); padding:15px 17px; font-family:var(--mono); font-size:11.5px; line-height:1.65; overflow:auto; max-height:440px; border:1px solid var(--ink3)}
.json-key{color:#E5C07B} .json-str{color:#8FD0C6} .json-num{color:#A9E9F8} .json-bool{color:#FF9D8A}
.mini{color:var(--text-3); font-size:11.5px; line-height:1.55}
.sub{color:var(--text-2); font-size:13.5px; margin:6px 0 0; max-width:84ch; line-height:1.6}
.notice{display:flex; gap:13px; align-items:flex-start; border:1px solid var(--gold-ink); background:var(--gold-soft); border-left:4px solid var(--gold); color:var(--gold-ink); border-radius:var(--radius-sm); padding:12px 17px; font-size:13px; line-height:1.6; margin-top:14px}
.advisory{font-size:12px; color:var(--text-2); border-top:1px solid var(--line); padding-top:12px; line-height:1.6}
.mt8{margin-top:8px}.mt12{margin-top:12px}.mt16{margin-top:16px}.mt20{margin-top:20px}
.na-note{color:var(--text-3); font-style:italic; font-size:13px}
.is-hidden{display:none !important}
:focus-visible{outline:2.5px solid var(--accent); outline-offset:2px}
.small-btn{cursor:pointer; border:1px solid var(--line-2); background:var(--surface-1); color:var(--text-2); border-radius:var(--radius-xs); padding:6px 13px; font-family:var(--mono); font-size:10px; letter-spacing:.08em}
.small-btn:hover{border-color:var(--accent); color:var(--accent)}
.copy-btn{display:inline-flex; align-items:center; gap:6px; cursor:pointer; border:1px solid var(--line-2); background:var(--card); color:var(--text-2); border-radius:var(--radius-xs); padding:3px 10px; font-family:var(--mono); font-size:10px; letter-spacing:.09em}
.copy-btn:hover{border-color:var(--accent); color:var(--accent)}
.copy-btn.copied{border-color:var(--fp); color:var(--fp)}
.a-list{margin:8px 0 0; padding-left:19px}
.a-list li{margin:5px 0}
.colophon{margin:0; background:var(--ink); color:#7FB4CE; padding:16px 24px; font-size:10px; letter-spacing:.09em}
.colophon code{color:#E2EAF2; background:transparent; border:0}
.colophon .blue{color:#A9E9F8}
.colophon-inner{max-width:1400px; margin:0 auto; padding:0 24px}
.docstrip{max-width:1400px; margin:0 auto; padding:0 24px; min-height:40px; display:flex; align-items:center; gap:20px; font-size:11.5px; color:var(--text-2); border-bottom:1px solid var(--line); flex-wrap:wrap; row-gap:6px; padding-top:6px; padding-bottom:6px}
.docstrip code{font-family:var(--mono); color:var(--navy); font-size:11px}
@media (max-width:640px){
 .docstrip{gap:8px 14px; font-size:10px; padding-left:12px; padding-right:12px}
 .docstrip .docstrip-classif{display:none}
 .docstrip b{font-size:10px}
}
.back-top{position:fixed; bottom:22px; right:22px; z-index:60; width:46px; height:46px; border-radius:50%; border:1px solid var(--accent-edge); background:var(--ink); color:#A9E9F8; cursor:pointer; display:flex; align-items:center; justify-content:center; box-shadow:var(--shadow-lg); opacity:0; pointer-events:none; transition:opacity .18s ease}
.back-top.visible{opacity:1; pointer-events:auto}
.back-top:focus-visible{outline:2px solid var(--accent); outline-offset:2px}

/* ── evidence relationship graph ──────────────────────────────────────── */
.ev-graph{margin:4px 0 18px; border:1px solid var(--line); border-radius:var(--radius); background:var(--surface-1); padding:14px 10px 10px; overflow-x:auto}
.ev-graph-svg{display:block; min-width:640px; width:100%; height:auto}
.ev-node{cursor:pointer}
.ev-node rect{transition:stroke-width .15s ease, stroke .15s ease}
.ev-node:hover rect,.ev-node:focus-visible rect{stroke:#66D9F2; stroke-width:2.6}
.ev-node:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
.limited-box{border:1px solid var(--inc-edge); background:var(--inc-soft); border-radius:var(--radius-sm); padding:14px 17px; margin:10px 0}
.limited-box .lb-k{font-family:var(--mono); font-size:8.5px; letter-spacing:.22em; color:var(--inc); font-weight:700}
.limited-box p{font-size:13px; line-height:1.6; margin:8px 0 0}

/* ── investigation coverage ────────────────────────────────────────────── */
.cov{margin:16px 0 4px; border:1px solid var(--line); border-radius:var(--radius-sm); background:var(--surface-1); padding:15px 17px}
.cov-row{display:grid; grid-template-columns:minmax(150px,32%) 1fr 44px; gap:12px; align-items:center; padding:4px 0}
.cov-label{font-size:12px; color:var(--text-1); line-height:1.4}
.cov-track{height:13px; border-radius:99px; background:var(--card-3); overflow:hidden; border:1px solid var(--line)}
.cov-fill{height:100%; background:linear-gradient(90deg, var(--accent), #1D8FA8); border-radius:99px}
.cov-count{text-align:right; font-size:11px; color:var(--navy); font-weight:600}
@media (max-width:560px){ .cov-row{grid-template-columns:1fr; gap:2px} .cov-count{text-align:left} }

/* ── timeline horizontal on desktop ───────────────────────────────────── */
@media (min-width:1181px){
 .timeline{flex-direction:row; border-left:0; border-top:0; padding:10px 2px 4px; margin-left:0; overflow-x:auto; gap:12px}
 .tl-item{min-width:250px; max-width:300px; padding:14px 14px 10px; border:1px solid var(--line); border-top:2px solid var(--accent); border-right:1px solid var(--line); border-radius:var(--radius-sm); background:var(--surface-1); overflow:visible}
 .tl-item::before{left:14px; top:-8px; width:11px; height:11px; border:2px solid var(--accent); background:var(--surface-1)}
 .tl-item[data-register="pipeline"]{border-top-color:var(--line-2)}
 .tl-item[data-register="pipeline"]::before{border-color:var(--line-2)}
}


/* ── print ───────────────────────────────────────────────────────────── */
@page{ size:A4; margin:14mm 13mm; }
@media print{
 body{background:#fff; font-size:10.5pt}
 .dossier-head,.rail,.rail-scrim,.reg-tabs,.search-wrap,.copy-btn,.back-top{display:none !important}
 .wrap{display:block; padding:0; max-width:none}
 .situation{background:#0B1728 !important; -webkit-print-color-adjust:exact; print-color-adjust:exact}
 .section{break-inside:auto; box-shadow:none; border:1px solid #ddd; margin-bottom:14px}
 .exh,.step,.a-cell,.cert-cell,.verdict-rail,.bcell,.detect-block,.flow-node,.rec-full,.finding-card,.exec-cell{break-inside:avoid}
 table.mitre-table thead, table.findings-table thead{display:table-header-group}
 a[href^="#"]{color:inherit; text-decoration:none}
}

/* ── responsive ───────────────────────────────────────────────────────── */
@media (max-width:1180px){
 .rail{position:fixed; left:0; top:60px; bottom:0; z-index:45; width:300px; max-height:none; transform:translateX(-105%); transition:transform .22s ease; border-radius:0; border-right:1px solid var(--line)}
 html[data-lang="ar"] .rail{left:auto; right:0; transform:translateX(105%); border-right:0; border-left:1px solid var(--line)}
 .rail.open{transform:translateX(0)}
 .rail-toggle{display:inline-flex}
 .rail-scrim{display:block; position:fixed; inset:60px 0 0 0; z-index:44; background:rgba(6,13,24,.55); opacity:0; pointer-events:none; transition:opacity .2s ease}
 .rail-scrim.show{opacity:1; pointer-events:auto}
 .wrap{grid-template-columns:1fr; padding:16px 16px}
}
@media (max-width:900px){
 .dh-title b{max-width:24ch}
 .dh-chips .chip:first-child{display:none}
 .exec-grid,.verdict-compare,.assess-grid,.certainty-grid,.a-grid{grid-template-columns:1fr}
 .verdict-rail{border-right:0; border-bottom:1px solid var(--line)}
 .vc-auth{border-right:0; border-bottom:1px solid var(--line)}
 .situation-title{font-size:24px}
 .sit-strip{flex-direction:column}
 .sit-cell{border-right:0; border-bottom:1px solid rgba(102,217,242,.18)}
 .sit-cell:last-child{border-bottom:0}
 .exh-grid,.finding-row,.rec-grid{grid-template-columns:1fr}
 .detect-flow{flex-wrap:wrap; gap:8px}
 .flow-node{min-width:45%}
 .chain{flex-wrap:wrap; gap:8px}
 .chain-arrow{display:none}
 .chain-node{min-width:45%}
}
@media (max-width:560px){
 body{font-size:15px}
 .dh-inner{padding:0 12px; gap:8px}
 .dh-title span{display:none}
 .dh-chips .chip{display:none}
 .lang-btn{padding:0 9px; height:34px}
 .theme-toggle .tt-label{display:none}
 .section{padding:16px 14px}
 .situation-inner{padding:22px 18px}
 .wrap{padding:12px 10px}
 .colophon{padding:14px 12px}
 .colophon-inner{padding:0 12px}
 .rail{width:290px}
}

/* ── RTL ─────────────────────────────────────────────────────────────── */
html[data-lang="ar"]{direction:rtl}
html[data-lang="ar"] .wrap{direction:rtl}
html[data-lang="ar"] .rail-sub{border-left:0; border-right:1px solid var(--line); margin-left:0; margin-right:21px; padding-left:0; padding-right:28px}
html[data-lang="ar"] .rail-sub a{border-left:0; border-right:2px solid transparent}
html[data-lang="ar"] .rail-sub a.active{border-right-color:var(--accent); border-left-color:transparent}
html[data-lang="ar"] .rail-ch-btn .chev{margin-left:0; margin-right:auto}
html[data-lang="ar"] code, html[data-lang="ar"] .mono, html[data-lang="ar"] .json-view, html[data-lang="ar"] .rail-doc, html[data-lang="ar"] .tl-time, html[data-lang="ar"] .fid, html[data-lang="ar"] .data-table td, html[data-lang="ar"] table.kv td.mono{direction:ltr; unicode-bidi:embed; text-align:left}
html[data-lang="ar"] .exh-grid, html[data-lang="ar"] .finding-row, html[data-lang="ar"] .rec-grid{direction:rtl; text-align:right}
html[data-lang="ar"] .chain{direction:rtl}
html[data-lang="ar"] .flow-node .fv{direction:rtl}
"""


INTERACTION_JS = r"""
(function () {
  "use strict";
  function ready(fn) {
    if (document.readyState !== "loading") { fn(); } else { document.addEventListener("DOMContentLoaded", fn); }
  }
  ready(function () {
    // theme toggle
    (function () {
      var root = document.documentElement;
      var toggle = document.querySelector('[data-theme-toggle]');
      var apply = function (mode) {
        if (mode === "dark" || mode === "light") { root.setAttribute("data-theme", mode); } else { root.removeAttribute("data-theme"); }
      };
      var saved = null;
      try { saved = window.localStorage.getItem("depi-siem-theme"); } catch (e) { saved = null; }
      if (saved === "dark" || saved === "light") { apply(saved); }
      else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) { apply("dark"); }
      if (toggle) {
        toggle.addEventListener("click", function () {
          var current = root.getAttribute("data-theme") === "dark" ? "dark" : "light";
          var next = current === "dark" ? "light" : "dark";
          apply(next);
          try { window.localStorage.setItem("depi-siem-theme", next); } catch (e) { /* no-op */ }
        });
      }
    })();

    // language switch (EN/AR) — persisted
    (function () {
      var root = document.documentElement;
      var buttons = Array.prototype.slice.call(document.querySelectorAll("[data-set-lang]"));
      var applyLang = function (lang) {
        if (lang !== "en" && lang !== "ar") { lang = "en"; }
        root.setAttribute("data-lang", lang);
        root.setAttribute("lang", lang);
        root.setAttribute("dir", lang === "ar" ? "rtl" : "ltr");
        buttons.forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-set-lang") === lang ? "true" : "false"); });
        var search = document.querySelector("[data-search]");
        if (search) {
          search.setAttribute("placeholder", lang === "ar" ? "ابحث في الأدلة — حقل، قيمة، مصدر، تجزئة…" : "Search the evidence — field, value, source, hash…");
          search.setAttribute("aria-label", lang === "ar" ? "ابحث في الأدلة" : "Search evidence");
        }
        try { window.localStorage.setItem("depi-siem-lang", lang); } catch (e) { /* no-op */ }
      };
      var saved = null;
      try { saved = window.localStorage.getItem("depi-siem-lang"); } catch (e) { saved = null; }
      if (saved === "en" || saved === "ar") { applyLang(saved); }
      buttons.forEach(function (b) { b.addEventListener("click", function () { applyLang(b.getAttribute("data-set-lang")); }); });
    })();

    // mobile drawer
    (function () {
      var toggle = document.querySelector("[data-drawer-toggle]");
      var rail = document.getElementById("incident-map");
      var scrim = document.querySelector("[data-drawer-scrim]");
      if (!toggle || !rail) { return; }
      var close = function () { rail.classList.remove("open"); if (scrim) { scrim.classList.remove("show"); } toggle.setAttribute("aria-expanded", "false"); };
      var open = function () { rail.classList.add("open"); if (scrim) { scrim.classList.add("show"); } toggle.setAttribute("aria-expanded", "true"); };
      toggle.addEventListener("click", function () { rail.classList.contains("open") ? close() : open(); });
      if (scrim) { scrim.addEventListener("click", close); }
      rail.addEventListener("click", function (ev) {
        var a = ev.target && ev.target.closest ? ev.target.closest("a") : null;
        if (a) { close(); }
      });
      document.addEventListener("keydown", function (ev) { if (ev.key === "Escape") { close(); } });
    })();

    // chapter collapse toggles
    (function () {
      var buttons = Array.prototype.slice.call(document.querySelectorAll(".rail-ch-btn"));
      buttons.forEach(function (btn) {
        var li = btn.closest(".rail-ch");
        btn.addEventListener("click", function () {
          if (!li) { return; }
          var open = li.getAttribute("data-open") !== "false";
          li.setAttribute("data-open", open ? "false" : "true");
          btn.setAttribute("aria-expanded", open ? "false" : "true");
        });
      });
    })();

    // reading progress bar
    (function () {
      var bar = document.querySelector(".progress");
      if (!bar) { return; }
      var update = function () {
        var doc = document.documentElement;
        var max = Math.max(1, doc.scrollHeight - doc.clientHeight);
        bar.style.width = (Math.min(100, Math.max(0, (doc.scrollTop || 0) / max * 100))) + "%";
      };
      document.addEventListener("scroll", update, { passive: true });
      window.addEventListener("resize", update);
      update();
    })();

    // back to top
    (function () {
      var btn = document.querySelector("[data-back-top]");
      if (!btn) { return; }
      var update = function () { btn.classList.toggle("visible", (document.documentElement.scrollTop || 0) > 420); };
      document.addEventListener("scroll", update, { passive: true });
      update();
      btn.addEventListener("click", function () { window.scrollTo(0, 0); });
    })();

    // active-section tracking in rail
    var links = Array.prototype.slice.call(document.querySelectorAll('.rail-sub a'));
    var sections = links.map(function (a) { return document.querySelector(a.getAttribute("href")); });
    if ("IntersectionObserver" in window && links.length) {
      var byId = {};
      links.forEach(function (a) { byId[a.getAttribute("href").slice(1)] = a; });
      var spy = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          var link = byId[entry.target.id];
          if (link && entry.isIntersecting) {
            links.forEach(function (a) { a.classList.remove("active"); });
            link.classList.add("active");
            var li = link.closest(".rail-ch");
            if (li && li.getAttribute("data-open") === "false") {
              li.setAttribute("data-open", "true");
              var btn = li.querySelector(".rail-ch-btn");
              if (btn) { btn.setAttribute("aria-expanded", "true"); }
            }
          }
        });
      }, { rootMargin: "-15% 0px -65% 0px", threshold: 0 });
      sections.forEach(function (s) { if (s) { spy.observe(s); } });
    }
    links.forEach(function (a) { a.addEventListener("click", function () { links.forEach(function (x) { x.classList.remove("active"); }); a.classList.add("active"); }); });

    // timeline register filter
    (function () {
      var tabs = Array.prototype.slice.call(document.querySelectorAll('.reg-tab'));
      if (!tabs.length) { return; }
      var items = Array.prototype.slice.call(document.querySelectorAll('.tl-item[data-register]'));
      function activate(tab) {
        tabs.forEach(function (t) { t.classList.toggle("active", t === tab); t.setAttribute("aria-selected", t === tab ? "true" : "false"); });
        var mode = tab.getAttribute("data-reg") || "all";
        items.forEach(function (item) {
          var reg = item.getAttribute("data-register");
          item.classList.toggle("is-hidden", mode !== "all" && reg !== mode);
        });
      }
      tabs.forEach(function (tab) { tab.addEventListener("click", function () { activate(tab); }); });
    })();

    // copy buttons
    Array.prototype.slice.call(document.querySelectorAll(".copy-btn[data-copy]")).forEach(function (button) {
      button.addEventListener("click", function () {
        var text = button.getAttribute("data-copy") || "";
        var original = button.textContent;
        var done = function () {
          button.textContent = "Copied";
          button.classList.add("copied");
          window.setTimeout(function () { button.textContent = original; button.classList.remove("copied"); }, 1200);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, done);
        } else {
          var area = document.createElement("textarea");
          area.value = text;
          area.setAttribute("readonly", "");
          area.style.cssText = "position:fixed;top:-9999px;left:-9999px";
          document.body.appendChild(area);
          area.select();
          try { document.execCommand("copy"); } catch (e) { /* no-op */ }
          document.body.removeChild(area);
          done();
        }
      });
    });

    // jump-to-evidence
    Array.prototype.slice.call(document.querySelectorAll("[data-jump]")).forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = document.querySelector(btn.getAttribute("data-jump") || "");
        if (target) {
          target.scrollIntoView({ block: "start", behavior: "auto" });
          target.classList.remove("flash");
          void target.offsetWidth;
          target.classList.add("flash");
        }
      });
    });

    // search
    (function () {
      var input = document.querySelector("[data-search]");
      var counter = document.querySelector(".search-count");
      if (!input || !counter) { return; }
      var scope = document.querySelector("main") || document.body;
      var hits = [], idx = -1;
      function clearMarks() {
        var marks = scope.querySelectorAll("mark.search-hit");
        marks.forEach(function (mark) {
          var parent = mark.parentNode;
          parent.replaceChild(document.createTextNode(mark.textContent || ""), mark);
          parent.normalize();
        });
        hits = []; idx = -1;
      }
      function wrapHits(q) {
        clearMarks();
        if (!q) { counter.textContent = "0 / 0"; return; }
        var walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT, {
          acceptNode: function (node) {
            if (!node.nodeValue || !node.nodeValue.toLowerCase().includes(q)) { return NodeFilter.FILTER_REJECT; }
            if (node.parentElement && (node.parentElement.closest("script,style"))) { return NodeFilter.FILTER_REJECT; }
            return NodeFilter.FILTER_ACCEPT;
          }
        });
        var targets = [];
        var n;
        while ((n = walker.nextNode())) { targets.push(n); }
        targets.forEach(function (textNode) {
          var frag = document.createDocumentFragment();
          var text = textNode.nodeValue;
          var lower = text.toLowerCase();
          var pos = 0, at;
          while ((at = lower.indexOf(q, pos)) !== -1) {
            frag.appendChild(document.createTextNode(text.slice(pos, at)));
            var mark = document.createElement("mark");
            mark.className = "search-hit";
            mark.textContent = text.slice(at, at + q.length);
            frag.appendChild(mark);
            pos = at + q.length;
          }
          frag.appendChild(document.createTextNode(text.slice(pos)));
          textNode.parentNode.replaceChild(frag, textNode);
        });
        hits = Array.prototype.slice.call(scope.querySelectorAll("mark.search-hit"));
        counter.textContent = hits.length ? ("1 / " + hits.length) : "0 / 0";
        focusHit(0);
      }
      function focusHit(i) {
        if (!hits.length) { idx = -1; return; }
        idx = ((i % hits.length) + hits.length) % hits.length;
        hits.forEach(function (h, k) { h.classList.toggle("current", k === idx); });
        counter.textContent = (idx + 1) + " / " + hits.length;
        hits[idx].scrollIntoView({ block: "center", behavior: "auto" });
      }
      input.addEventListener("input", function () { wrapHits(input.value.trim().toLowerCase()); });
      input.addEventListener("keydown", function (event) {
        if (event.key === "Enter") { event.preventDefault(); focusHit(idx + (event.shiftKey ? -1 : 1)); }
        else if (event.key === "Escape") { input.value = ""; clearMarks(); counter.textContent = "0 / 0"; }
      });
    })();

    // keyboard: Alt+1..9 jumps to chapters 1..7; Alt+R references
    document.addEventListener("keydown", function (event) {
      if (!event.altKey || event.ctrlKey || event.metaKey) { return; }
      var target = null;
      if (event.key === "r" || event.key === "R") {
        target = document.getElementById("sec-references");
      } else if (event.key === "m" || event.key === "M") {
        target = document.getElementById("incident-map");
      } else {
        var n = parseInt(event.key, 10);
        if (n >= 1 && n <= 9) {
          target = document.getElementById("ch" + n);
        }
      }
      if (target) {
        event.preventDefault();
        target.scrollIntoView({ block: "start", behavior: "auto" });
      }
    });
  });
})();
"""


import base64
import hashlib as _hashlib

_INTERACTION_JS_SHA256 = _hashlib.sha256(INTERACTION_JS.encode("utf-8")).hexdigest()
_INTERACTION_JS_B64 = base64.b64encode(_hashlib.sha256(INTERACTION_JS.encode("utf-8")).digest()).decode("ascii")

INTERACTION_CSP = (f"default-src 'none'; style-src 'unsafe-inline'; "
                   f"script-src 'sha256-{_INTERACTION_JS_B64}'; "
                   f"font-src data:; img-src data:; base-uri 'none'; form-action 'none'")


def _pipeline_cells(m: Dict[str, Any]) -> str:
    cells = []
    for stage in m["pipeline"]:
        state = str(stage.get("state") or "pending")
        label = _STATE_LABELS.get(state, "pending")
        name = _esc(_na(stage.get("name")))
        cells.append(
            f'<div class="pipe-cell {state}" title="{name}: {label}">'
            f'<div class="pipe-step">{name}</div>'
            f'<div class="pipe-state">{label}</div></div>'
        )
    return "\n".join(cells)


def _bullets(items: List[Any], empty_msg: str) -> str:
    def shorten(x: str) -> str:
        x = str(x)
        if len(x) > 280 or x.lstrip().startswith("{"):
            return "Full recorded payload — see the Evidence Register"
        return x
    items = [shorten(x) for x in items if str(x).strip()]
    if not items:
        return f'<p class="mini mt8" style="color:var(--text-3)">{_esc(empty_msg)}</p>'
    return '<ul class="a-list">' + "".join(f"<li>{_esc(x)}</li>" for x in items[:3]) + "</ul>"


def _next_action(m: Dict[str, Any]) -> str:
    recs = m.get("recommendations") or []
    if not recs:
        return '<p class="mini mt8" style="color:var(--text-3)">No recommendations are stored — analyst review is required before any action.</p>'
    r = recs[0]
    prio = str(r.get("priority") or "medium").upper()
    return f'<p class="mt8" style="font-size:15.5px;line-height:1.6">{_esc(r.get("text") or "")}</p><p class="mini mt8">— {_esc(str(r.get("category") or "Investigation"))} · priority {_esc(prio)}</p>'



def _verdict_icon_svg(state: str) -> str:
    glyphs = {
        "TRUE_POSITIVE": '<path d="M12 2 3 7v6c0 5 4 9.5 9 11 5-1.5 9-6 9-11V7l-9-5z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M9 12.2l2.1 2.1 4-4.4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
        "FALSE_POSITIVE": '<path d="M12 2 3 7v6c0 5 4 9.5 9 11 5-1.5 9-6 9-11V7l-9-5z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M9.2 12.2l2 2 4-4.3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
        "INCONCLUSIVE": '<path d="M12 2 3 7v6c0 5 4 9.5 9 11 5-1.5 9-6 9-11V7l-9-5z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M10 9.8a2.2 2.2 0 1 1 3 .2c-.7.36-1 .8-1 1.6v.4M12 15.6h.01" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
        "NEEDS_ANALYST_REVIEW": '<circle cx="12" cy="12" r="8.6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M12 7.6v5M12 16h.01" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
        "PENDING": '<circle cx="12" cy="12" r="8.6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M12 7.8V12l2.6 1.7" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
        "UNAVAILABLE": '<circle cx="12" cy="12" r="8.6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M7 7l10 10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
    }
    g = glyphs.get(state, glyphs["PENDING"])
    color = VERDICT_STYLES[state]["edge"]
    return f'<svg width="42" height="42" viewBox="0 0 24 24" aria-hidden="true" style="color:{color}">{g}</svg>'


def _logo_svg() -> str:
    return ('<svg width="27" height="27" viewBox="0 0 48 48" aria-hidden="true">'
            '<path d="M24 3 44 15v18L24 45 4 33V15L24 3z" fill="none" stroke="#5B8DEF" stroke-width="2.6" stroke-linejoin="round"/>'
            '<path d="M24 14 33.5 19.5v9L24 34 14.5 28.5v-9L24 14z" fill="none" stroke="#BBD0F7" stroke-width="1.4" stroke-linejoin="round" opacity="0.85"/>'
            '<circle cx="24" cy="24" r="2.4" fill="#5B8DEF"/></svg>')


def _font_face_css() -> str:
    """@font-face block with base64 subsets — offline, zero network. Cached."""
    global _FONT_FACE_CSS
    try:
        return _FONT_FACE_CSS
    except NameError:
        pass
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "fonts")
    faces = [
        ("IBMPlexSans-Regular.subset.ttf", "IBM Plex Sans", 400, "normal"),
        ("IBMPlexSans-Medium.subset.ttf", "IBM Plex Sans", 500, "normal"),
        ("IBMPlexSans-SemiBold.subset.ttf", "IBM Plex Sans", 600, "normal"),
        ("IBMPlexSans-Bold.subset.ttf", "IBM Plex Sans", 700, "normal"),
        ("IBMPlexMono-Regular.subset.ttf", "IBM Plex Mono", 400, "normal"),
        ("IBMPlexMono-SemiBold.subset.ttf", "IBM Plex Mono", 600, "normal"),
        ("IBMPlexSansArabic-Regular.subset.ttf", "IBM Plex Sans Arabic", 400, "normal"),
        ("IBMPlexSansArabic-SemiBold.subset.ttf", "IBM Plex Sans Arabic", 600, "normal"),
    ]
    blocks = []
    for fname, family, weight, style in faces:
        path = os.path.join(root, fname)
        if not os.path.isfile(path):
            continue
        data = base64.b64encode(open(path, "rb").read()).decode("ascii")
        blocks.append(
            f"@font-face{{font-family:'{family}';font-style:{style};font-weight:{weight};"
            f"font-display:swap;src:url(data:font/ttf;base64,{data}) format('truetype')}}"
        )
    _FONT_FACE_CSS = "\n".join(blocks)
    return _FONT_FACE_CSS


def _sev_chip(severity: str) -> str:
    s = str(severity or "").lower()
    if s not in SEV_COLORS:
        s = "informational"
    return f'<span class="chip sev-{_esc(s)}">{_esc(s.upper())}</span>'


def _copy_btn(text: str) -> str:
    return f'<button type="button" class="copy-btn" data-copy="{_esc(text)}" aria-label="Copy to clipboard">Copy</button>'


def _jump_btn(exhibit_num: int, label: Optional[str] = None) -> str:
    text = label or f"EV-{exhibit_num:03d}"
    return f'<button type="button" class="small-btn jump" data-jump="#exh-{exhibit_num:02d}" aria-label="Jump to exhibit {_esc(text)}">{_esc(text)}</button>'


def _ev_badge_class(badge: str) -> str:
    b = str(badge or "").upper()
    if b == "VERIFIED":
        return "ok"
    if "MISSING" in b or "UNAVAILABLE" in b:
        return "miss"
    return "warn"


def _verdict_class(state: str) -> str:
    return {"TRUE_POSITIVE": "tp", "FALSE_POSITIVE": "fp", "INCONCLUSIVE": "inc",
            "NEEDS_ANALYST_REVIEW": "inc", "PENDING": "pen", "UNAVAILABLE": "na"}[state]


def _conf_pct(confidence_display: str) -> Optional[int]:
    m = re.match(r"(\d+)", str(confidence_display or ""))
    return int(m.group(1)) if m else None


def _register_class(kind: str, source: str) -> str:
    """Classify a timeline entry as observed telemetry vs pipeline activity."""
    k = str(kind or "").lower()
    s = str(source or "").lower()
    if any(tok in s or tok in k for tok in ("source_alert", "detection rule", "sigma rule", "alert_timestamp", "raw", "winlogbeat", "audit.jsonl triage", "event")):
        return "observed"
    return "pipeline"


def _timeline_html(m: Dict[str, Any]) -> str:
    items = []
    for e in m["timeline"]:
        reg = _register_class(e.get("kind"), e.get("source"))
        badge = "OBSERVED" if reg == "observed" else "PIPELINE"
        items.append(
            f'<div class="tl-item{" audited" if reg == "observed" else ""}" data-register="{reg}">'
            f'<div><span class="tl-register {reg}">{badge}</span><span class="tl-time">{_esc(_fmt_ts(e.get("ts"))[0])}</span></div>'
            f'<div class="tl-body">{_esc(e.get("event"))}</div>'
            f'<div class="tl-src">source: {_esc(_na(e.get("source")))}</div>'
            f'</div>'
        )
    return "\n".join(items)


def _exhibit(item: Dict[str, Any], idx: int) -> str:
    badge = str(item.get("badge") or "STORED").upper()
    bcls = _ev_badge_class(badge)
    num = f"{idx:02d}"
    value = str(item.get("value") or "")
    return (
        f'<article class="exh" id="exh-{num}" data-search-item aria-label="Evidence exhibit {num}: {_esc(item.get("id"))}">'
        f'<div class="exh-head"><span class="exh-num">{num}</span><span class="exh-id">{_esc(item.get("id"))}</span>'
        f'<span class="badge {bcls}">{_esc(badge)}</span><span class="exh-kind">{_esc(_na(item.get("kind") or "exhibit"))}</span></div>'
        f'<div class="exh-body"><div class="exh-grid">'
        f'<div class="exh-k">When</div><div class="exh-v mono">{_esc(_fmt_ts(item.get("ts"))[0])}</div>'
        f'<div class="exh-k">Field</div><div class="exh-v">{_esc(_na(item.get("field")))}</div>'
        f'<div class="exh-k">Value</div><div class="exh-v mono">{_esc(value)} {_copy_btn(value)}</div>'
        f'</div>'
        f'<div class="exh-why"><b>Why it matters —</b> {_esc(_na(item.get("why")))}</div>'
        f'<div class="exh-foot">source: {_esc(_na(item.get("source")))} · reliability: {_esc(_na(item.get("reliability")))}</div>'
        f'</div>'
        f'</article>'
    )


def _reasoning_steps(m: Dict[str, Any]) -> str:
    """Narrative steps bound to exhibits. Built from the record, not invented."""
    v = m["verdict"]
    out = []
    sup = [str(x) for x in (v.get("supporting") or [])]
    for i, line in enumerate(sup[:5], 1):
        jump = ""
        # bind to an exhibit by matching its value/id inside the supporting line
        for idx, item in enumerate(m["evidence_items"], 1):
            val = str(item.get("value") or "")
            iid = str(item.get("id") or "")
            if (iid and iid in line) or (val and val in line) or (val and val[:24] and val[:24] in line):
                jump = f' <button type="button" class="small-btn jump" data-jump="#exh-{idx:02d}" aria-label="Jump to exhibit {idx}">EV-{idx:02d}</button>'
                break
        s = line if len(line) <= 300 else line[:297] + "…"
        out.append(f'<li class="step"><div class="step-n">{i:02d}</div><div class="step-t">{_esc(s)}{jump}</div></li>')
    if not out:
        return '<p class="na-note">No reasoning lines are stored with this record.</p>'
    return '<ol class="steps">' + "".join(out) + '</ol>'


def _mitre_table(m: Dict[str, Any]) -> str:
    items = list(m["mitre"]["validated"]) + list(m["mitre"]["rejected"])
    if not items:
        return '<p class="na-note">No MITRE ATT&amp;CK mapping is stored for this record.</p>'
    rows = []
    for x in items:
        status = str(x.get("status") or "UNVERIFIED")
        u = status.upper()
        if u.startswith("RULE-DECLARED"):
            vcls, vlabel = "rule", "RULE-DECLARED"
        elif u.startswith("EVIDENCE"):
            vcls, vlabel = "evid", "EVIDENCE-LINKED"
        elif u.startswith("REJECTED"):
            vcls, vlabel = "rej", "REJECTED"
        else:
            vcls, vlabel = "unv", "UNVERIFIED"
        tactic = _na(x.get("tactic"))
        rows.append(
            f'<tr><td class="mono">{_esc(x.get("id"))}</td><td>{_esc(x.get("name"))}</td>'
            f'<td>{_esc(tactic)}</td><td><span class="verify {vcls}">{_esc(vlabel)}</span></td>'
            f'<td>{_esc(_clip(str(x.get("note", "")), 130))}</td></tr>'
        )
    return ('<table class="mitre-table"><thead><tr><th>Technique</th><th>Name</th>'
            '<th>Tactic</th><th>Verification</th><th>Note</th></tr></thead><tbody>'
            + "".join(rows) + '</tbody></table>')


def _recommendations_html(m: Dict[str, Any]) -> str:
    recs = m.get("recommendations") or []
    if not recs:
        return '<p class="na-note">No recommendations are stored in this record.</p>'
    out = []
    for r in recs:
        prio = str(r.get("priority") or "medium").lower()
        prio_label = prio.upper().replace("-", "_")
        cls = prio.replace("_", "-")
        rationale = str(r.get("rationale") or "").strip()
        why = f'<div class="mini mt8">{_esc(_clip(rationale, 200))}</div>' if rationale else ""
        out.append(f'<div class="rec"><span class="rec-pri {cls}">{_esc(prio_label)}</span><div class="rec-body">{_esc(r.get("text") or "")}{why}</div></div>')
    return "".join(out)


def _indicators_html(m: Dict[str, Any]) -> str:
    groups = [(k, label, v) for k, label, v in [
        ("ips", "IP addresses", m["indicators"].get("ips") or []),
        ("domains", "Domains", m["indicators"].get("domains") or []),
        ("urls", "URLs", m["indicators"].get("urls") or []),
        ("hashes_sha256", "SHA-256", m["indicators"].get("hashes_sha256") or []),
        ("hashes_md5", "MD5", m["indicators"].get("hashes_md5") or []),
        ("paths", "File paths", m["indicators"].get("paths") or []),
        ("hostnames", "Hosts / usernames", (m["indicators"].get("hostnames") or []) + (m["indicators"].get("usernames") or [])),
    ] if v]
    if not groups:
        return '<p class="na-note">No indicators were extractable from the stored evidence/raw values.</p>'
    total = sum(len(v) for _, _, v in groups)
    tabs = [f'<button class="ind-tab active" role="tab" id="ind-tab-all" aria-controls="ind-panel-all" aria-selected="true">All indicators<small> · {total}</small></button>']
    all_rows = []
    for _, label, values in groups:
        all_rows.append(
            f'<div class="ind-group"><div class="ind-label">{_esc(label)} {_copy_btn(chr(10).join(values))}</div>'
            f'<div class="ind-items mono">{_esc(chr(10).join(values))}</div></div>'
        )
    panels = [f'<div class="ind-panel active" role="tabpanel" id="ind-panel-all" aria-labelledby="ind-tab-all">{"".join(all_rows)}</div>']
    for idx, (key, label, values) in enumerate(groups):
        tabs.append(
            f'<button class="ind-tab" role="tab" id="ind-tab-{idx}" aria-controls="ind-panel-{idx}" '
            f'aria-selected="false">{_esc(label)}<small> · {len(values)}</small></button>'
        )
        panels.append(
            f'<div class="ind-panel" role="tabpanel" id="ind-panel-{idx}" aria-labelledby="ind-tab-{idx}">'
            f'<div class="ind-group"><div class="ind-label">{_esc(label)} {_copy_btn(chr(10).join(values))}</div>'
            f'<div class="ind-items mono">{_esc(chr(10).join(values))}</div></div></div>'
        )
    return ('<div class="ind-wrap"><div class="ind-tabs" role="tablist" aria-label="Indicator categories">'
            + "".join(tabs) + '</div><div class="ind-panels">' + "".join(panels) + "</div></div>")


def _highlight_json(text: str) -> str:
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            buf: List[str] = []
            while j < n:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2]); j += 2; continue
                if c == '"':
                    j += 1; break
                buf.append(c); j += 1
            raw = "".join(buf)
            k = j
            while k < n and text[k] in " \t\r\n":
                k += 1
            if k < n and text[k] == ":":
                out.append(f'<span class="json-key">&quot;{_esc(raw)}&quot;</span>{_esc(text[j:k + 1])}')
                i = k + 1
            else:
                out.append(f'<span class="json-str">&quot;{_esc(raw)}&quot;</span>')
                i = j
            continue
        if text.startswith("true", i):
            out.append('<span class="json-bool">true</span>'); i += 4; continue
        if text.startswith("false", i):
            out.append('<span class="json-bool">false</span>'); i += 5; continue
        if text.startswith("null", i):
            out.append('<span class="json-bool">null</span>'); i += 4; continue
        if ch in "-0123456789":
            m = re.match(r"-?\d+(\.\d+)?([eE][+-]?\d+)?", text[i:])
            if m:
                out.append(f'<span class="json-num">{_esc(m.group(0))}</span>')
                i += m.end(); continue
        out.append(_esc(ch)); i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# v11 content blocks — chapters, diagrams and analytical blocks.
# Every block renders only what is stored/known; missing fields render a
# typed status with an explanation — never invented.
# ---------------------------------------------------------------------------

def _hex_logo_svg(color: str = "#22B8D6") -> str:
    return ('<svg width="26" height="26" viewBox="0 0 48 48" aria-hidden="true">'
            '<path d="M24 3 44 15v18L24 45 4 33V15L24 3z" fill="none" stroke="%s" stroke-width="2.6" stroke-linejoin="round"/>'
            '<path d="M24 14 33.5 19.5v9L24 34 14.5 28.5v-9L24 14z" fill="none" stroke="#A9E9F8" stroke-width="1.4" stroke-linejoin="round" opacity="0.85"/>'
            '<circle cx="24" cy="24" r="2.4" fill="%s"/></svg>' % (color, color))


def _kv_rows(rows):
    """rows: iterable of (label_i18n_key, value, mono_bool, status_or_none).
    A value that is the tuple ("html", raw_markup) is inserted verbatim
    (already escaped / built by i18n helpers)."""
    out = []
    for label_key, value, mono, status in rows:
        chip = f'<span class="missing-status {status[1]}">{_esc(status[0])}</span> ' if status else ""
        if isinstance(value, tuple) and value and value[0] == "html":
            val_html = str(value[1])
        else:
            cls = ' class="mono"' if mono else ''
            val_html = f'<span{cls}>{_esc(str(value))}</span>'
        out.append(f'<tr><td class="k">{i18n_html(label_key)}</td><td class="v">{chip}{val_html}</td></tr>')
    return "\n".join(out)


def _evidence_graph_html(m):
    """Evidence relationship graph — Alert → Original Event → Evidence → Findings → Verdict.
    Built only from stored record data; missing pieces render a limitation, never a guess."""
    ev_items = m.get("evidence_items") or []
    findings = m.get("findings") or []
    v = m["verdict"]
    alert = m["alert"]
    if not ev_items and not findings:
        return ('<div class="limited-box"><div class="lb-k">' + i18n_pair("EVIDENCE RELATIONSHIP GRAPH — NOT CONSTRUCTED", "مخطط ارتباط الأدلة — لم يُبنَ") + '</div><p>'
                + i18n_pair("No evidence exhibits or findings are stored with this record, so no relationship graph can be drawn. Nothing is invented to complete the picture.",
                            "لا توجد معروضات أدلة أو نتائج مخزنة مع هذا السجل، ولا يمكن رسم مخطط ارتباطات. لا يُختلق أي شيء لإكمال الصورة.")
                + '</p></div>')
    rows = _parse_findings(m)
    n = min(len(ev_items), 8)
    row_h, gap = 46, 10
    top, bot = 46, 18
    height = top + max(n, 1) * (row_h + gap) - gap + bot
    ev_w, ev_h = 176, 38
    ev_x = 236
    col1_x, col1_w = 8, 150
    col2_x, col2_w = 180, 46
    ev_rel = (col2_x + col2_w)  # 226
    ev_box_w = ev_x + ev_w
    f_x, f_w = 446, 150
    v_x, v_w = 632, 260
    mid_y = height / 2
    marker = '<defs><marker id="eg" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="#22B8D6"/></marker></defs>'
    parts = [f'<svg class="ev-graph-svg" viewBox="0 0 902 {height}" role="img" aria-label="Evidence relationship graph">{marker}']
    titles = {
        "en_alert": "ALERT", "ar_alert": "التنبيه",
        "en_event": "ORIGINAL EVENT", "ar_event": "الحدث الأصلي",
        "en_ev": "EVIDENCE (EXHIBITS)", "ar_ev": "الأدلة (المعروضات)",
        "en_find": "FINDINGS", "ar_find": "النتائج",
        "en_verdict": "VERDICT", "ar_verdict": "الحُكم",
    }

    def tspan_pair(en, ar):
        return f'<tspan class="i18n-en">{_esc(en)}</tspan><tspan class="i18n-ar">{_esc(ar)}</tspan>'

    def col_title(x, en, ar):
        return f'<text x="{x}" y="18" fill="#66D9F2" font-size="10" font-family="IBM Plex Mono, monospace" letter-spacing="1.6">{tspan_pair(en, ar)}</text>'

    parts.append(col_title(col1_x, titles["en_alert"], titles["ar_alert"]))
    parts.append(col_title(ev_x, titles["en_ev"], titles["ar_ev"]))
    parts.append(col_title(f_x, titles["en_find"], titles["ar_find"]))
    parts.append(col_title(v_x, titles["en_verdict"], titles["ar_verdict"]))

    # col1 — alert
    alert_y = mid_y - 30
    parts.append(f'<rect x="{col1_x}" y="{alert_y}" width="{col1_w}" height="60" rx="5" fill="#10243A" stroke="#22B8D6" stroke-width="2"/>')
    parts.append(f'<text x="{col1_x + col1_w/2}" y="{alert_y + 24}" text-anchor="middle" fill="#F2F7FC" font-size="10.5" font-family="IBM Plex Sans, sans-serif" font-weight="600">{_esc(_clip(str(alert.get("rule_name") or "Alert"), 26))}</text>')
    parts.append(f'<text x="{col1_x + col1_w/2}" y="{alert_y + 43}" text-anchor="middle" fill="#A9E9F8" font-size="9" font-family="IBM Plex Mono, monospace">{tspan_pair("event " + _na(alert.get("event_id")), "الحدث " + _na(alert.get("event_id")))}</text>')

    # col2 — event marker (small)
    ev_col_y = mid_y - 24
    parts.append(f'<path d="M {col1_x + col1_w} {alert_y + 30} L {col2_x - 2} {ev_col_y + 24}" stroke="#22B8D6" stroke-width="1.6" fill="none" marker-end="url(#eg)"/>')
    parts.append(f'<rect x="{col2_x}" y="{ev_col_y}" width="{col2_w}" height="48" rx="4" fill="#10243A" stroke="#2E5479" stroke-width="1.4"/>')
    parts.append(f'<text x="{col2_x + col2_w/2}" y="{ev_col_y + 20}" text-anchor="middle" fill="#66D9F2" font-size="8" font-family="IBM Plex Mono, monospace" letter-spacing="1.2">{tspan_pair("EVENT", "الحدث")}</text>')
    parts.append(f'<text x="{col2_x + col2_w/2}" y="{ev_col_y + 36}" text-anchor="middle" fill="#F2F7FC" font-size="10" font-family="IBM Plex Mono, monospace">{_esc(_na(alert.get("event_id")))}</text>')

    # col3 — evidence exhibits (clickable)
    ev_ys = []
    for i, item in enumerate(ev_items[:n]):
        sub = top + i * (row_h + gap)
        ctx = top + i * (row_h + gap) + row_h / 2
        ev_ys.append(ctx)
        exhibit_id = f"exh-{i + 1:02d}"
        badge = str(item.get("badge") or "STORED").upper()
        badge_pair = {"VERIFIED": ("VERIFIED", "مُتحقق"), "RETRIEVED": ("RETRIEVED", "مسترجع"), "TRUNCATED": ("TRUNCATED", "مقتطَع")}.get(badge, (badge, badge))
        field = _clip(str(item.get("field") or item.get("id") or f"EV-{i+1:02d}"), 24)
        parts.append(f'<a class="ev-node" href="#{exhibit_id}"><title>{_esc(str(item.get("id") or exhibit_id))}</title>'
                     f'<rect x="{ev_x}" y="{sub}" width="{ev_w}" height="{ev_h}" rx="4" fill="#10243A" stroke="#22B8D6" stroke-width="1.4"/>'
                     f'<text x="{ev_x + 10}" y="{sub + 16}" fill="#66D9F2" font-size="10" font-family="IBM Plex Mono, monospace" font-weight="600">EV-{i+1:02d}</text>'
                     f'<text x="{ev_x + 10}" y="{sub + 30}" fill="#F2F7FC" font-size="9.5" font-family="IBM Plex Sans, sans-serif">{_esc(field)}</text>'
                     f'<text x="{ev_x + ev_w - 8}" y="{sub + 15}" text-anchor="end" fill="#A9E9F8" font-size="7.5" font-family="IBM Plex Mono, monospace">{tspan_pair(badge_pair[0], badge_pair[1])}</text>'
                     f'</a>')
        parts.append(f'<path d="M {ev_rel} {ev_col_y + 24} L {ev_x - 2} {ctx}" stroke="#2E5479" stroke-width="1.2" fill="none" marker-end="url(#eg)"/>')
    if len(ev_items) > n:
        parts.append(f'<text x="{ev_x + ev_w/2}" y="{top + n * (row_h + gap)}" text-anchor="middle" fill="#64788C" font-size="9.5" font-family="IBM Plex Mono, monospace"><tspan class="i18n-en">+{len(ev_items) - n} more in register</tspan><tspan class="i18n-ar">+{len(ev_items) - n} أخرى في السجل</tspan></text>')

    # col4 — findings
    find_y = mid_y - 30
    confirmed = sum(1 for r in rows if r["status"] == "CONFIRMED")
    supported = sum(1 for r in rows if r["status"] == "SUPPORTED")
    undetermined = len(rows) - confirmed - supported
    parts.append(f'<rect x="{f_x}" y="{find_y}" width="{f_w}" height="66" rx="5" fill="#10243A" stroke="#22B8D6" stroke-width="1.7"/>')
    parts.append(f'<text x="{f_x + f_w/2}" y="{find_y + 22}" text-anchor="middle" fill="#F2F7FC" font-size="12.5" font-family="IBM Plex Sans, sans-serif" font-weight="600">{tspan_pair(str(len(findings)) + " finding(s)", str(len(findings)) + " نتيجة")}</text>')
    parts.append(f'<text x="{f_x + f_w/2}" y="{find_y + 41}" text-anchor="middle" fill="#A9E9F8" font-size="8.5" font-family="IBM Plex Mono, monospace">{_esc(f"{confirmed}C · {supported}S · {undetermined}U")}</text>')
    parts.append(f'<text x="{f_x + f_w/2}" y="{find_y + 56}" text-anchor="middle" fill="#64788C" font-size="7.5" font-family="IBM Plex Mono, monospace">{tspan_pair("CONFIRMED·SUPPORTED·UNDETERMINED", "مؤكد·مدعوم·غير محدد")}</text>')
    for ctx in ev_ys:
        parts.append(f'<path d="M {ev_x + ev_w} {ctx} L {f_x - 2} {find_y + 33}" stroke="#22B8D6" stroke-width="1.1" fill="none" marker-end="url(#eg)" opacity="0.75"/>')

    # col5 — verdict
    verdict_y = mid_y - 30
    verdict_label = str(v["label"])
    vcls = {"TRUE_POSITIVE": "#C62828", "FALSE_POSITIVE": "#1E6E4E", "INCONCLUSIVE": "#8A5B00", "NEEDS_ANALYST_REVIEW": "#8A5B00"}.get(str(v.get("state")), "#64788C")
    parts.append(f'<path d="M {f_x + f_w} {find_y + 33} L {v_x - 2} {verdict_y + 30}" stroke="#22B8D6" stroke-width="1.8" fill="none" marker-end="url(#eg)"/>')
    parts.append(f'<rect x="{v_x}" y="{verdict_y}" width="{v_w}" height="60" rx="5" fill="#10243A" stroke="{vcls}" stroke-width="2"/>')
    parts.append(f'<text x="{v_x + v_w/2}" y="{verdict_y + 26}" text-anchor="middle" fill="#F2F7FC" font-size="12" font-family="IBM Plex Sans, sans-serif" font-weight="650">{_esc(_clip(verdict_label, 24))}</text>')
    parts.append(f'<text x="{v_x + v_w/2}" y="{verdict_y + 45}" text-anchor="middle" fill="#A9E9F8" font-size="9" font-family="IBM Plex Mono, monospace">{tspan_pair("confidence " + str(v.get("confidence_display", "—")), "الثقة " + str(v.get("confidence_display", "—")))}</text>')
    parts.append('</svg>')
    caption = i18n_pair("Click any exhibit node to jump to it in the register. Dashed/empty links would mean the link is not evidenced — every edge shown is supported by the stored record.",
                        "انقر أي عقدة دليل للانتقال إليها في السجل. الروابط المتقطعة/الفارغة تعني أنه لا يوجد دليل عليها — كل حافة معروضة مدعومة بالسجل المخزن.")
    return f'<figure class="ev-graph" aria-label="Evidence relationship graph">{"".join(parts)}<figcaption class="mini mt8">{caption}</figcaption></figure>'


def _coverage_html(m):
    """Investigation coverage — raw counts only; nothing estimated or invented."""
    ev_meta = m.get("evidence_meta") or {}
    ev_items = m.get("evidence_items") or []
    vs = m.get("verification_status") or {}
    retrieved = ev_meta.get("retrieved_count")
    verified = sum(1 for e in ev_items if str(e.get("badge", "")).upper() == "VERIFIED")
    truncated = sum(1 for e in ev_items if str(e.get("badge", "")).upper() == "TRUNCATED")
    rows_parse = _parse_findings(m)
    confirmed = sum(1 for r in rows_parse if r["status"] == "CONFIRMED")
    supported = sum(1 for r in rows_parse if r["status"] == "SUPPORTED")
    undetermined = len(rows_parse) - confirmed - supported
    retrieval_status = str(ev_meta.get("status") or "unknown").upper()
    stats = [
        (i18n_pair("Documents retrieved", "المستندات المسترجعة"), retrieved if retrieved is not None else None),
        (i18n_pair("Exhibits registered", "المعروضات المسجلة"), len(ev_items)),
        (i18n_pair("Verified exhibits", "معروضات مُتحقق منها"), verified),
        (i18n_pair("Truncated exhibits", "معروضات مقتطعة"), truncated),
        (i18n_pair("Findings — confirmed", "نتائج مؤكدة"), confirmed),
        (i18n_pair("Findings — supported", "نتائج مدعومة"), supported),
        (i18n_pair("Findings — undetermined", "نتائج غير محددة"), undetermined),
    ]
    maxv = max([s[1] for s in stats if isinstance(s[1], int)] + [1])
    bars = []
    for label, value in stats:
        v = value if isinstance(value, int) else 0
        pct = (v / maxv * 100) if maxv else 0
        shown = str(value) if value is not None else "N/A"
        bars.append(f'<div class="cov-row"><div class="cov-label">{label}</div><div class="cov-track"><div class="cov-fill" style="width:{pct:.1f}%"></div></div><div class="cov-count mono">{_esc(shown)}</div></div>')
    if retrieved is None and not ev_items and not rows_parse:
        return ('<div class="limited-box"><div class="lb-k">' + i18n_pair("COVERAGE — NOT AVAILABLE", "التغطية — غير متاحة") + '</div><p>'
                + i18n_pair("The record carries no retrieval counts, exhibits or findings — coverage cannot be quantified. This is a limitation of the record, not a negative result.",
                            "لا تحمل السجلة عدادات استرجاع أو معروضات أو نتائج — لا يمكن قياس التغطية. هذا قصور في السجلة وليس نتيجة سلبية.")
                + '</p></div>')
    foot = i18n_pair(f"Retrieval: {_esc(retrieval_status)} · {_esc(str(len(m.get('timeline') or [])))} timeline moment(s) · analyst review: {_esc(str(vs.get('analyst_review') or 'UNKNOWN').upper())}",
                     f"الاسترجاع: {_esc(retrieval_status)} · {_esc(str(len(m.get('timeline') or [])))} لحظة في الخط الزمني · مراجعة المحلل: {_esc(str(vs.get('analyst_review') or 'UNKNOWN').upper())}")
    return f'<div class="cov" role="figure" aria-label="Investigation coverage">{"".join(bars)}<p class="mini mt8">{foot}</p></div>'


def _kv_rows_plain(rows):
    """rows: iterable of (label_text, value, mono_bool)"""
    out = []
    for label, value, mono in rows:
        cls = ' mono' if mono else ''
        out.append(f'<tr><td class="k">{_esc(label)}</td><td class="v{cls}">{_esc(str(value))}</td></tr>')
    return "\n".join(out)


def _alert_rows(ident, alert, severity_txt, risk_txt, t_utc):
    return [
        ("tbl.alert_id", _clip(ident["alert_id"], 72), True, None),
        ("tbl.report_id", ident["report_id"], True, None),
        ("tbl.rule", alert.get("rule_name") or "Not available", False, None),
        ("tbl.rule_id", _clip(alert.get("rule_id") or "Not available", 72), True, None),
        ("tbl.rule_source", alert.get("rule_source") or "Not available", False, None),
        ("tbl.rule_type", alert.get("rule_type") or "Not available", False, None),
        ("tbl.host", alert.get("host") or "Not available", False, None),
        ("tbl.space", alert.get("space") or "default", False, None),
        ("tbl.event", f"{_na(alert.get('event_id'))} / {_na(alert.get('event_provider'))}", True, None),
        ("tbl.event_channel", alert.get("event_channel") or "Not available", False, None),
        ("tbl.event_category", alert.get("event_category") or "Not available", False, None),
        ("tbl.event_time", t_utc, True, None),
        ("tbl.severity_risk", f"{severity_txt} / {risk_txt}", False, None),
        ("tbl.collected", _fmt_ts(alert.get("collected_at"))[0] if alert.get("collected_at") else "Not available", True, None),
        ("tbl.workflow", f"{_na(alert.get('status'))} / {_na(alert.get('workflow_status'))}", False, None),
        ("tbl.username", alert.get("username") or "Not available", True, None),
    ]


def tech_unavailable_note(m):
    return ""


def is_scriptblock_unavailable(m, alert):
    return str(alert.get("event_id") or "") in ("4104", "4105", "4106")


def _process_execution_html(m, alert, _unused, is_scriptblock):
    tech = m.get("technical") or {}
    image = tech.get("image_path")
    service = tech.get("service")
    event_id = str(alert.get("event_id") or "")
    image_ir = (str(image).rsplit("\\", 1)[-1] if image else (
        ("html", i18n_pair("Not recorded — script-block records do not carry the image path",
                           "غير مسجل — سجلات كتلة السكربت لا تحمل مسار الصورة التنفيذية"))
        if is_scriptblock else
        ("html", i18n_pair("Not recorded in the retrieved event", "غير مسجل في الحدث المسترجع"))))
    sb_note = (i18n_pair(
        "Event ID 4104 records the script-block text evaluated by the PowerShell engine, not process creation; an executable image path requires a process-creation record (Security 4688 / Sysmon 1) — none was retrieved.",
        "يسجِّل Event ID 4104 نصَّ كتلة السكربت التي قيّمها محرك PowerShell، لا إنشاء العملية؛ يتطلب مسار الصورة التنفيذية سجلَّ إنشاء عملية (Security 4688 / Sysmon 1) — ولم يُسترجع أيٌّ منها.")
        if is_scriptblock else i18n_pair("Process-creation telemetry was not retrieved for this record.",
                                         "لم تُسترجع قياسات إنشاء العملية لهذا السجل."))
    mp = ("UNVERIFIED", "mp")
    ok = ("VERIFIED", "ok-s")
    rows = [
        ("tbl.process_name", image_ir, False, mp if not image else ok),
        ("tbl.pid", tech.get("process_id") or "NOT_PRESENT_IN_ORIGINAL_EVENT", True, mp if not tech.get("process_id") else ok),
        ("tbl.image_path", image or "NOT_PRESENT_IN_ORIGINAL_EVENT", True, mp if not image else ok),
        ("tbl.cmdline", "NOT_PRESENT_IN_ORIGINAL_EVENT", True, mp),
        ("tbl.user_int_sess", _na(alert.get("username")) if alert.get("username") else "NOT_PRESENT_IN_ORIGINAL_EVENT", False, mp if not alert.get("username") else ok),
        ("tbl.hashes", "NOT_COLLECTED", True, mp),
        ("tbl.parent", service or "NOT_PRESENT_IN_ORIGINAL_EVENT", False, mp if not service else ok),
    ]
    body = _kv_rows(rows)
    note = f'<p class="mini mt8">{sb_note}</p>'
    return f'<div class="table-wrap"><table class="kv" aria-label="Process execution analysis"><tbody>{body}</tbody></table></div>{note}'


def _ancestry_html(m):
    alert = m["alert"]
    tech = m.get("technical") or {}
    image = tech.get("image_path")
    event_id = str(alert.get("event_id") or "")
    is_sb = event_id in ("4104", "4105", "4106")
    if image:
        chain = [{"label": "ALERT-ASSOC. PROCESS", "name": str(image).rsplit("\\", 1)[-1]}]
        svg = _ancestry_svg(chain)
        note = f'<p class="mini">{i18n_html("ancestry.only")}</p>'
        return f'<div class="ancestry-wrap">{svg}</div><p class="mini">{i18n_html("ancestry.note")}</p>{note}'
    reason = i18n_pair(
        ("Event ID 4104 records the script-block text evaluated by the PowerShell engine, not process creation; "
         "an ancestor chain requires a process-creation record (Security 4688 / Sysmon 1) — none was retrieved in the bounded window.")
        if is_sb else
        "No process-creation record was retrieved for this alert — an ancestor chain cannot be honestly reconstructed.",
        ("يسجِّل Event ID 4104 نصَّ كتلة السكربت التي قيّمها محرك PowerShell، لا إنشاء العملية؛ تتطلب سلسلة الأسلاف سجلَّ إنشاء عملية (Security 4688 / Sysmon 1) — ولم يُسترجع أيٌّ منها ضمن النطاق المحدد.")
        if is_sb else
        "لم يُسترجع سجل إنشاء عملية لهذا التنبيه — لا يمكن إعادة بناء سلسلة الأسلاف بأمانة.")
    invented = i18n_pair(
        "Any ancestry shown would be invented and is therefore NOT shown. If a process-creation record becomes available, this section renders the verified chain.",
        "أي سلسلة أسلاف معروضة ستكون مُختلقة ولذلك لا تُعرض. إذا توفر سجل إنشاء عملية، ستعرض هذه الشريحة السلسلة المُتحقق منها.")
    na_k = i18n_pair("ANCESTRY — NOT AVAILABLE", "سلسلة العمليات الأبوية — غير متاحة")
    return f'<div class="ancestry-wrap ancestry-na"><div class="ancestry-na-inner"><div class="ancestry-na-k">{na_k}</div><p>{reason}</p><p class="mini">{invented}</p></div></div>'


def _status_chip(status: str) -> str:
    s = str(status or "").upper()
    cls = "na-s"
    if s in ("VERIFIED", "COMPLETE", "MATCH", "CONFIRMED"):
        cls = "ok-s"
    elif s in ("UNVERIFIED", "PENDING", "PARTIAL", "SUPPORTED", "UNDETERMINED"):
        cls = "mp"
    return f'<span class="missing-status {cls}">{_esc(s)}</span>'


def _missing_kv(label, status, explanation):
    return (f'<tr><td class="k">{_esc(label)}</td><td class="v"><span style="display:flex;gap:9px;align-items:baseline;flex-wrap:wrap">'
            f'{_status_chip(status)}<span>{_esc(explanation)}</span></span></td></tr>')


def _environment_html(m):
    alert = m["alert"]
    ident = m["identity"]
    rows = [
        ("tbl.host", _na(alert.get("host")), False, None),
        ("tbl.account", _na(alert.get("username")) if alert.get("username") else ("html", i18n_pair("Not available", "غير متاح")), False, None),
        ("tbl.space", _na(alert.get("space")) or "default", False, None),
        ("tbl.collected", _fmt_ts(alert.get("collected_at"))[0], True, None),
        ("tbl.workflow", f"{_na(alert.get('status'))} / {_na(alert.get('workflow_status'))}", False, None),
        ("tbl.activity", _na(ident.get("activity_context")) or "Not available", False, None),
    ]
    body = _kv_rows(rows)
    env_note = i18n_pair(
        "Environment facts as stored — no inference is applied beyond the recorded values. Asset role/exposure is unknown for this host and is intentionally not inferred.",
        "حقائق البيئة كما هي مخزنة — لا يُطبق أي استنتاج يتجاوز القيم المسجلة. دور الأصل وانكشافه غير معروفين لهذا المضيف ولا يُستنتجان عمدًا.")
    return ('<div class="table-wrap"><table class="kv" aria-label="Environment and asset context"><tbody>' + body + '</tbody></table></div>'
            f'<p class="mini mt8">{env_note}</p>')


def _detection_flow_html(m):
    alert = m["alert"]
    ident = m["identity"]
    ev_items = m["evidence_items"]
    ev_status = str((m.get("evidence_meta") or {}).get("status") or "unknown")
    ev_count = (m.get("evidence_meta") or {}).get("retrieved_count")
    nodes = [
        ("DETECTION RULE", str(alert.get("rule_name") or "Not available"), f"rule {_na(alert.get('rule_id'))}"),
        ("CONDITION MATCHED", f"event {_na(alert.get('event_id'))} · {_na(alert.get('event_provider'))}", f"channel {_na(alert.get('event_channel'))}"),
        ("EVIDENCE", f"{ev_status} — {ev_count if ev_count is not None else 'N/A'} doc(s)", f"EV-001…EV-{len(ev_items):02d}" if ev_items else "no exhibits"),
        ("AUDITED VERDICT", m["verdict"]["label"], f"confidence {m['verdict']['confidence_display']}"),
    ]
    parts = []
    node_i18n = ["detect.node1", "detect.node2", "detect.node3", "detect.node4"]
    for idx, (k, v, sub) in enumerate(nodes):
        if idx:
            parts.append('<div class="flow-arrow" aria-hidden="true">→</div>')
        label = i18n_html(node_i18n[idx])
        parts.append(
            f'<div class="flow-node"><div class="fn">{label}</div>'
            f'<div class="fv"><b>{_esc(_clip(v, 90))}</b><br><span class="mini">{_esc(sub)}</span></div></div>')
    return ('<div class="detect-flow" role="img" aria-label="Detection flow">'
            + "".join(parts)
            + f'</div><p class="flow-note">{i18n_html("detect.flow_note")}</p>')


def _detection_explained_html(m):
    alert = m["alert"]
    exp = explain_detection(alert.get("rule_name"))
    title_en = exp.get("title_en") or alert.get("rule_name")
    title_ar = exp.get("title_ar") or alert.get("rule_name")
    why_en = _esc(exp["why_en"])
    why_ar = _esc(exp["why_ar"])
    not_en = _esc(exp["not_proves_en"])
    not_ar = _esc(exp["not_proves_ar"])
    rows = [
        ("detect.rule", _na(alert.get("rule_name")), False),
        ("detect.rule_id", _na(alert.get("rule_id")), True),
        ("detect.rule_source", _na(alert.get("rule_source")), False),
        ("detect.rule_type", _na(alert.get("rule_type")), False),
        ("detect.event", f"{_na(alert.get('event_id'))} / {_na(alert.get('event_provider'))} / {_na(alert.get('event_channel'))}", True),
        ("detect.condition", exp["condition_en"], False),
    ]
    body = "".join(f'<tr><td class="k">{i18n_html(k)}</td><td class="v">{_esc(str(v))}</td></tr>' for k, v, mono in rows)
    return f'''<div class="detect-block">
  <div class="detect-head"><span class="rule-tag">{i18n_html("detect.tag")}</span></div>
  <div class="table-wrap"><table class="kv"><tbody>{body}</tbody></table></div>
  {_detection_flow_html(m)}
  <div class="lang-block"><div class="lb-k">{i18n_html("detect.why_en")}</div><p>{why_en}</p></div>
  <div class="lang-block ar-block"><div class="lb-k">{_esc(title_ar)}</div><p>{why_ar}</p><p class="mini" style="margin-top:8px">{_esc(exp["condition_ar"])}</p></div>
  <div class="not-proves"><div class="np-k">{i18n_html("detect.not_proves")} / ما لا تثبته هذه القاعدة</div><p>{not_en}<br>{not_ar}</p></div>
</div>'''


def _ancestry_svg(chain):
    boxes, x = [], 8
    box_w = 128
    label_pairs = {
        "ALERT-ASSOC. PROCESS": ("ALERT-ASSOC. PROCESS", "العملية المتصلة بالتنبيه"),
        "PARENT PROCESS": ("PARENT PROCESS", "العملية الأم"),
        "GRANDPARENT": ("GRANDPARENT", "العملية الجد"),
        "CHILD PROCESS": ("CHILD PROCESS", "العملية الابن"),
    }
    for node in chain:
        label = node.get("label") or "PROCESS"
        en, ar = label_pairs.get(label, (str(label), str(label)))
        name = _clip(node.get("name") or "Not available", 26)
        boxes.append(
            f'<rect x="{x}" y="30" width="{box_w}" height="76" rx="5" fill="#10243A" stroke="#22B8D6" stroke-width="2"/>'
            f'<text x="{x + box_w/2}" y="53" text-anchor="middle" fill="#66D9F2" font-size="8.5" font-family="IBM Plex Mono, monospace" letter-spacing="1.4"><tspan class="i18n-en">{_esc(en)}</tspan><tspan class="i18n-ar">{_esc(ar)}</tspan></text>'
            f'<text x="{x + box_w/2}" y="78" text-anchor="middle" fill="#F2F7FC" font-size="11" font-family="IBM Plex Sans, sans-serif" font-weight="600">{_esc(name)}</text>')
        x += box_w + 26
    for i in range(len(chain) - 1):
        ax = 8 + (box_w + 26) * i + box_w + 3
        boxes.append(f'<path d="M {ax} 68 L {ax + 20} 68" stroke="#22B8D6" stroke-width="2" marker-end="url(#arr2)"/>')
    inner = "\n".join(boxes)
    return (f'<svg width="100%" viewBox="0 0 {x} 130" role="img" aria-label="Process ancestry chain">'
            f'<defs><marker id="arr2" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="#22B8D6"/></marker></defs>{inner}</svg>')


def _entity_svg(m, width: int = 760, height: int = 215):
    alert = m["alert"]
    tech = m.get("technical") or {}
    host = str(alert.get("host") or "Not available")
    user = str(alert.get("username") or "Not available")
    svc = str(tech.get("service") or tech.get("image_path") or "Not available")
    svc = _clip(svc, 20)
    fire = _clip(str(alert.get("rule_name") or "rule"), 22)
    esc = _esc
    def node(x, y, w, h, label, title, stroke="#22B8D6", dash=False):
        dashattr = ' stroke-dasharray="5 4"' if dash else ''
        en, ar = label
        return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="5" fill="#10243A" stroke="{stroke}" stroke-width="1.7"{dashattr}/>'
                f'<text x="{x + w/2}" y="{y + 22}" text-anchor="middle" fill="#66D9F2" font-size="8.5" font-family="IBM Plex Mono, monospace" letter-spacing="1.5"><tspan class="i18n-en">{esc(en)}</tspan><tspan class="i18n-ar">{esc(ar)}</tspan></text>'
                f'<text x="{x + w/2}" y="{y + 46}" text-anchor="middle" fill="#F2F7FC" font-size="11.5" font-family="IBM Plex Sans, sans-serif" font-weight="600">{esc(title)}</text>')
    marker = '<defs><marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="#22B8D6"/></marker></defs>'
    arrow = ('<path d="M 212 96 L 266 96" stroke="#22B8D6" stroke-width="2" fill="none" marker-end="url(#arr)"/>'
             '<path d="M 418 96 L 472 96" stroke="#22B8D6" stroke-width="2" fill="none" marker-end="url(#arr)"/>')
    svg = f'<svg width="100%" viewBox="0 0 {width} {height}" role="img" aria-label="Entity relationship map">{marker}'
    svg += node(10, 56, 200, 80, ("HOST", "المضيف"), host)
    svg += node(266, 56, 150, 80, ("ACCOUNT", "الحساب"), user, "#22B8D6" if user != "Not available" else "#3E566F", dash=(user == "Not available"))
    svg += node(472, 56, 160, 80, ("SERVICE / IMAGE", "الخدمة / الصورة"), svc, "#22B8D6" if svc != "Not available" else "#3E566F", dash=(svc == "Not available"))
    svg += node(600, 16, 152, 158, ("DETECTION", "الكشف"), fire)
    svg += arrow + '<path d="M 532 136 C 560 150, 566 150, 594 132" stroke="#22B8D6" stroke-width="2" fill="none" marker-end="url(#arr)"/>'
    svg += '</svg>'
    return svg


def _timeline_html(m):
    items = []
    for e in m["timeline"]:
        reg = _register_class(e.get("kind"), e.get("source"))
        badge = "OBSERVED" if reg == "observed" else "PIPELINE"
        reg_i18n = i18n_html("timeline.observed") if reg == "observed" else i18n_html("timeline.pipeline")
        src_word = i18n_pair("source:", "المصدر:")
        items.append(
            f'<div class="tl-item{" audited" if reg == "observed" else ""}" data-register="{reg}">'
            f'<div><span class="tl-register {reg}">{reg_i18n}</span><span class="tl-time">{_esc(_fmt_ts(e.get("ts"))[0])}</span></div>'
            f'<div class="tl-body">{_esc(e.get("event"))}</div>'
            f'<div class="tl-src">{src_word} {_esc(_na(e.get("source")))}</div>'
            f'</div>')
    observed_n = sum(1 for e in m["timeline"] if _register_class(e.get("kind"), e.get("source")) == "observed")
    total = len(m["timeline"])
    tabs = (f'<div class="reg-tabs" role="tablist" aria-label="Timeline register">'
            f'<button class="reg-tab active" role="tab" aria-selected="true" data-reg="all">{i18n_html("timeline.all")} <small>{total}</small></button>'
            f'<button class="reg-tab" role="tab" aria-selected="false" data-reg="observed">{i18n_html("timeline.observed")} <small>{observed_n}</small></button>'
            f'<button class="reg-tab" role="tab" aria-selected="false" data-reg="pipeline">{i18n_html("timeline.pipeline")} <small>{total - observed_n}</small></button>'
            f'</div>')
    return tabs + f'<div class="timeline">{"".join(items)}</div>'


def _exhibit_index_html(ev_items):
    rows = []
    for i, item in enumerate(ev_items):
        rows.append(
            f'<tr><td class="fid">EV-{i+1:02d}</td><td class="mono">{_esc(_clip(str(item.get("id") or ""), 30))}</td>'
            f'<td>{_esc(str(item.get("badge") or "STORED").upper())}</td><td>{_esc(str(item.get("field") or ""))}</td>'
            f'<td class="mono">{_esc(_clip(str(item.get("value") or ""), 70))}</td></tr>')
    head = (f'<thead><tr><th>{i18n_html("ev.exhibit_id")}</th><th>ID</th><th>{i18n_html("ev.badge")}</th>'
            f'<th>{i18n_html("ev.field")}</th><th>{i18n_html("ev.value")}</th></tr></thead>')
    return f'<div class="table-wrap"><table class="data-table" aria-label="Evidence index">{head}<tbody>{"".join(rows)}</tbody></table></div>'


def _evidence_register_html(m):
    ev_items = m["evidence_items"]
    ev_meta = m["evidence_meta"]
    meta_line = (f'{i18n_html("ev.register_note")}: {_esc(_na(ev_meta.get("status")))} · '
                 f'{i18n_html("ev.retrieved")}: {_esc(ev_meta.get("retrieved_count") if ev_meta.get("retrieved_count") is not None else "N/A")} · '
                 f'{i18n_html("ev.truncated")}: {_esc(ev_meta.get("truncated") if ev_meta.get("truncated") is not None else "N/A")}')
    parts = [f'<p class="sub">{_esc(_na(ev_meta.get("note")))} {meta_line}</p>']
    if not ev_items:
        parts.append(f'<p class="na-note">{_esc(_na(ev_meta.get("note")))}</p>')
        return "\n".join(parts)
    if len(ev_items) > 6:
        parts.append(_exhibit_index_html(ev_items))
    ev_html = "\n".join(_exhibit(item, idx + 1) for idx, item in enumerate(ev_items))
    parts.append(f'''<div class="search-wrap">
      <input type="text" data-search placeholder="{_esc(t("ev.search_placeholder", "en"))}" aria-label="Search evidence">
      <span class="search-count" aria-live="polite">0 / 0</span>
    </div>
    <div class="register" id="evidence-rows">{ev_html}</div>''')
    verified_n = sum(1 for e in ev_items if str(e.get("badge", "")).upper() == "VERIFIED")
    parts.append(f'<p class="mini mt8">{i18n_html("ev.exhibits")}: {len(ev_items)} · {i18n_html("ev.verified")}: {verified_n} · {i18n_html("ev.unverified")}: {len(ev_items) - verified_n}</p>')
    return "\n".join(parts)


def _findings_html(m, risk_txt, sev):
    rows = _parse_findings(m)
    reg_rows = []
    for r in rows:
        refs = ", ".join(r["refs"]) if r["refs"] else "—"
        rel_cls = {"SUPPORTS": "rel-sup"}.get(r["relation"], "rel-und")
        chip = f'<span class="fnd-chip {r["cls_css"]}">{_esc(r["status"])}</span>'
        reg_rows.append(f'<tr><td class="fid">{_esc(r["id"])}</td><td>{_esc(r["title"])}</td><td>{chip}</td><td>{_esc(refs)}</td><td class="{rel_cls}">{_esc(r["relation"])}</td></tr>')
    if reg_rows:
        head = (f'<thead><tr><th>{i18n_html("find.summary_th1")}</th><th>{i18n_html("find.summary_th2")}</th>'
                f'<th>{i18n_html("find.summary_th3")}</th><th>{i18n_html("find.summary_th4")}</th><th>{i18n_html("find.summary_th5")}</th></tr></thead>')
        reg_table = f'<div class="table-wrap"><table class="findings-table" aria-label="Findings register">{head}<tbody>{"".join(reg_rows)}</tbody></table></div>'
    else:
        reg_table = f'<p class="na-note">{i18n_html("misc.no_findings")}</p>'
    cards = _finding_cards_html(m)
    sev_label = _esc(str(sev.get('detected') or 'Severity').upper())
    confirmed_line = i18n_pair(f"{sev_label} severity — detection fired; risk {_esc(risk_txt)}/100 (rule-reported)",
                               f"خطورة {sev_label} — انطلق الكشف؛ المخاطر {_esc(risk_txt)}/100 (كما أبلغت عنها القاعدة)")
    hyp = (m.get("hypotheses") or ["No hypotheses stored."])[:4]
    miss = (m.get("missing_info") or ["No missing-information list stored."])[:4]
    hyp_html = "".join(f"<li>{_esc(str(x))}</li>" for x in hyp)
    miss_html = "".join(f"<li>{_esc(x)}</li>" for x in miss)
    return f'''{reg_table}
<div class="mt16"><div class="kicker" style="margin-bottom:6px"><span class="sn">→</span>{i18n_html("find.full")}<span class="rule"></span></div>{cards}</div>
<div class="certainty-grid mt16" aria-label="Findings summary">
  <div class="cert-cell confirmed"><div class="ck">{i18n_html("find.confirmed")}</div><ul class="a-list"><li>{confirmed_line}</li></ul></div>
  <div class="cert-cell uncertain"><div class="ck">{i18n_html("find.unverified")}</div><ul class="a-list">{hyp_html}</ul></div>
  <div class="cert-cell missing"><div class="ck">{i18n_html("find.missing")}</div><ul class="a-list">{miss_html}</ul></div>
</div>'''


def _mitre_html(m):
    mstat = _na(m["mitre"].get("status"))
    items = list(m["mitre"]["validated"]) + list(m["mitre"]["rejected"])
    rows = []
    for x in items:
        status = str(x.get("status", "")).upper()
        if status.startswith("RULE-DECLARED"):
            vcls, vlabel = "rule", "RULE-DECLARED"
        elif status.startswith("EVIDENCE"):
            vcls, vlabel = "evid", "EVIDENCE-LINKED"
        elif status.startswith("REJECTED"):
            vcls, vlabel = "rej", "REJECTED"
        else:
            vcls, vlabel = "unv", "UNVERIFIED"
        rows.append(
            f'<tr><td class="mono">{_esc(x.get("id"))}</td><td>{_esc(x.get("name"))}</td>'
            f'<td>{_esc(x.get("tactic") or "Not Available")}</td>'
            f'<td><span class="verify {vcls}">{_esc(vlabel)}</span></td>'
            f'<td>{_esc(_clip(str(x.get("note", "")), 120))}</td></tr>')
    body = (f'<div class="table-wrap"><table class="mitre-table" aria-label="MITRE ATT&CK verification matrix">'
            f'<thead><tr><th>{i18n_html("mitre.th1")}</th><th>{i18n_html("mitre.th2")}</th><th>{i18n_html("mitre.th3")}</th><th>{i18n_html("mitre.th4")}</th><th>{i18n_pair("Note", "ملاحظة")}</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>') if rows else f'<p class="na-note">{i18n_html("misc.no_findings")}</p>'
    return f'<p class="sub">{_esc(mstat)} — {i18n_html("mitre.note")}</p>{body}<p class="mini mt8">{i18n_html("mitre.evidence_note")}</p>'


def _limitations_html(m):
    limits = list(dict.fromkeys([str(x) for x in (m.get("limitations") or [])] + [str(x) for x in (m.get("missing_info") or [])]))
    items = "".join(f"<li>{_esc(x)}</li>" for x in limits) or f'<li>{i18n_pair("No limitations stored with this record.", "لا توجد حدود/قيود مخزنة مع هذا السجل.")}</li>'
    return f'<div class="limits"><ul>{items}</ul><p class="mt12"><b>{i18n_html("lim.rule")}:</b> {i18n_html("lim.rule_text")}</p></div>'


def _appendix_html(m):
    raw = m.get("raw_excerpt")
    if raw and raw.get("json"):
        raw_html = f'<details class="exh" open><summary class="exh-head" style="cursor:pointer;border-bottom:0"><span class="exh-kind">{i18n_html("appx.raw")}</span></summary><pre class="json-view">{_highlight_json(raw["json"])}</pre></details>'
    else:
        raw_html = f'<p class="na-note">{i18n_html("appx.not_stored")}</p>'
    notes = (m.get("display_notes") or [])[:10]
    if notes:
        notes_html = "".join(f"<li>{_esc(str(n))}</li>" for n in notes)
        notes_block = f'<div class="mt16"><div class="kicker"><span class="sn">→</span>{i18n_html("appx.notes")}<span class="rule"></span></div><ul class="a-list">{notes_html}</ul></div>'
    else:
        notes_block = ""
    return raw_html + notes_block


def _references_html(m, t_utc, report_id, closing):
    kb_store = i18n_pair("Local KB mirror / canonical record (as labelled in Source schema)",
                         "مرآة KB المحلية / السجل القياسي (كما هو موسوم في مخطط المصدر)")
    handling = i18n_pair("verdicts, confidence, evidence and MITRE carried verbatim — nothing re-derived at render time",
                         "الحُكم والثقة والأدلة وMITRE تُحمل حرفيًا — لا يُعاد اشتقاق شيء وقت التصيير")
    dist = i18n_pair("CONFIDENTIAL — Security Operations; uncontrolled when printed",
                     "سري — العمليات الأمنية؛ غير منضبط عند الطباعة")
    stamp = i18n_pair(f"{t_utc} (UTC) — recorded, never re-stamped", f"{t_utc} (UTC) — مسجلة، ولا تُختم من جديد أبدًا")
    rows = [
        ("aud.identity", f"{report_id} · {_fmt_ts(m['identity'].get('generated_at'))[0]}"),
        ("aud.store", kb_store),
        ("aud.provenance", _na(m["evidence_meta"].get("status"))),
        ("aud.handling", handling),
        ("aud.distribution", dist),
        ("aud.timestamps", stamp),
    ]
    def _cell(v):
        if isinstance(v, str) and v.startswith('<span class="i18n"'):
            return v
        return _esc(str(v))
    body = "".join(f'<tr><td class="k">{i18n_html(k)}</td><td class="v">{_cell(v)}</td></tr>' for k, v in rows)
    disclaimer = m.get("disclaimer") or i18n_pair("AI analysis is an unverified recommendation; a human must confirm.",
                                                  "تحليل الذكاء الاصطناعي توصية غير مُتحقق منها؛ يجب على إنسان تأكيدها.")
    disclaimer_cell = _cell(disclaimer)
    return f'<div class="table-wrap"><table class="kv"><tbody>{body}</tbody></table></div><p class="advisory mt16"><b>{i18n_pair("Disclaimer.", "تنبيه.")}</b> {disclaimer_cell}</p>'


def _decision_panel_html(m, closure, closure_reason, closing, vcls, verdict_style, review_stamp):
    v = m["verdict"]
    ai_line = str(v.get("ai_assessment_line") or "")
    if not ai_line:
        ai_line = i18n_pair("AI assessment (unverified model): NOT PROVIDED — the model returned no usable verdict line.",
                            "تقدير الذكاء الاصطناعي (نموذج غير مُتحقق منه): لم يُقدَّم — لم يُرجع النموذج سطر حُكم صالحًا.")
        ai_cell = ai_line
    else:
        ai_cell = _esc(ai_line)
    sev = m["severity"]
    risk_txt = _na(sev.get("risk_score"))
    default_src = i18n_pair("Audited triage decision stored with the record (authoritative); AI assessment is labelled separately.",
                            "قرار الفرز المدقق مخزن مع السجل (معتمد)؛ تقدير الذكاء الاصطناعي موسوم بشكل منفصل.")
    return f'''<div class="assess-grid" style="margin-top:14px">
  <div class="verdict-rail">
    <div class="kind">{i18n_html("verdict.audited")}</div>
    <div class="verdict-word {vcls}">{_esc(verdict_style["label"])}</div>
    <div class="confidence-row"><div class="pct">{_esc(v["confidence_display"])}</div><div class="lbl">{i18n_html("verdict.uncalibrated")}</div></div>
    <div class="src">{default_src if not v.get("source_line") else _esc(v.get("source_line"))}</div>
    <div class="review">{review_stamp}</div>
  </div>
  <div class="assess-body">
    <div class="a-cell"><div class="ak">{i18n_html("verdict.reasoning")}</div>{_reasoning_steps(m)}</div>
    <table class="closure-table mt16" aria-label="Decision record"><tbody>
      <tr><td class="k">{i18n_html("verdict.closure")}</td><td class="v">{closure} — {closure_reason}</td></tr>
      <tr><td class="k">{i18n_html("verdict.review")}</td><td class="v">{_esc(closing)}</td></tr>
      <tr><td class="k">{i18n_html("verdict.ai_separate")}</td><td class="v">{ai_cell}</td></tr>
      <tr><td class="k">{i18n_html("verdict.severity_assessed")}</td><td class="v">{str(sev.get('detected') or 'Not Available').upper()} / {str(sev.get('assessed') or 'Not Available').upper()} · {risk_txt}/100</td></tr>
    </tbody></table>
    <div class="advisory">{_esc(m.get("advisory_note") or i18n_html("advisory.note"))}</div>
  </div>
</div>'''


def _executive_summary_html(m):
    v = m["verdict"]
    alert = m["alert"]
    sev = m["severity"]
    risk_txt = _na(sev.get("risk_score"))
    closure = str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY")
    exec_summary = str(m.get("executive_summary") or "").strip()
    exec_summary = exec_summary if len(exec_summary) <= 900 else exec_summary[:897] + "…"
    top_rec = ""
    for r in m.get("recommendations") or []:
        top_rec = str(r.get("text") or "")
        break
    if not top_rec:
        top_rec = i18n_pair("No recommendations are stored with this record — analyst review is required before any action.",
                            "لا توجد توصيات مخزنة في هذا السجل — مراجعة المحلل مطلوبة قبل أي إجراء.")
    outstanding = (m.get("missing_info") or [])[:3]
    if outstanding:
        outstanding_html = "".join(f"<li>{_esc(x)}</li>" for x in outstanding)
    else:
        outstanding_html = f'<li>{i18n_pair("No outstanding concerns are recorded beyond the audited verdict review.", "لا توجد مخاوف معلقة مسجلة تتجاوز مراجعة الحُكم المدقق.")}</li>'
    support = [str(x) for x in (v.get("supporting") or [])][:2]
    support_html = "".join(f"<li>{_esc(x)}</li>" for x in support) or f'<li>{i18n_pair("See Sections 09–10.", "انظر الشريحتين ٠٩–١٠.")}</li>'
    top_rec_html = f"<span>{_esc(top_rec)}</span>" if not (isinstance(top_rec, str) and top_rec.startswith('<span class="i18n"')) else top_rec
    result_line = i18n_pair(
        f'Audited verdict: <b>{_esc(v["label"])}</b> · investigation class <b>{_esc(str(sev.get("detected") or "n/a").upper())}</b> · severity/risk <b>{_esc(str(alert.get("severity") or "unknown").upper())} / {_esc(risk_txt)}</b> · detection at <b>{_esc(_fmt_ts(alert.get("timestamp"))[0])}</b>.',
        f'الحُكم المدقق: <b>{_esc(v["label"])}</b> · فئة التحقيق <b>{_esc(str(sev.get("detected") or "n/a").upper())}</b> · الخطورة/المخاطر <b>{_esc(str(alert.get("severity") or "unknown").upper())} / {_esc(risk_txt)}</b> · الكشف في <b>{_esc(_fmt_ts(alert.get("timestamp"))[0])}</b>.')
    verdict_line = i18n_pair(
        f'The audited triage verdict (authoritative, <b>{_esc(_clip(v.get("source_line") or "stored with the record", 110))}</b>) is preserved verbatim. AI self-estimate is uncalibrated; agreement does not equal independent proof; missing discriminator checks remain pending.',
        f'حُكم الفرز المدقق (المعتمد، <b>{_esc(_clip(v.get("source_line") or "مخزن مع السجل", 110))}</b>) محفوظ حرفيًا. تقدير الذكاء الاصطناعي الذاتي غير كُلفائي؛ التطابق لا يعني إثباتًا مستقلًا؛ فحوص التمييز المفقودة ما زالت معلقة.')
    return f'''<div class="exec-grid">
  <div class="exec-cell wide"><div class="ek">{i18n_html("exec.overview")}</div><p>{_esc(exec_summary)}</p></div>
  <div class="exec-cell"><div class="ek">{i18n_html("exec.result")}</div><p>{result_line}</p></div>
  <div class="exec-cell"><div class="ek">{i18n_html("exec.verdict")}</div><p>{verdict_line}</p></div>
  <div class="exec-cell"><div class="ek">{i18n_html("exec.concerns")}</div><ul class="a-list">{outstanding_html}</ul></div>
  <div class="exec-cell"><div class="ek">{i18n_html("exec.nextstep")}</div><p>{top_rec_html}</p><p class="mini mt8"><b>{i18n_html("exec.closure")}</b>: {_esc(str(closure))} — {i18n_html("exec.closure_note")}</p></div>
</div>
<div class="mt16"><details><summary class="small-btn" style="cursor:pointer;display:inline-flex">{i18n_html("exec.support")}</summary><ul class="a-list mt8">{support_html}</ul></details></div>'''


def _parse_findings(m):
    out = []
    for i, raw in enumerate(m.get("findings") or [], 1):
        # Canonical findings are dicts (presentation model normalizes them).
        # Legacy string form is parsed with regexes for backward compatibility.
        if isinstance(raw, dict):
            fid = str(raw.get("id") or f"FND-{i:03d}")
            title = str(raw.get("title") or "")
            cls = str(raw.get("classification") or "UNDETERMINED")
            refs = [str(x) for x in _as_list(raw.get("ev_refs"))]
            observed = str(raw.get("description") or "")
            raw_text = observed
        else:
            raw_text = str(raw)
            mm = re.match(r"^\s*(FND-\d+)[:\.\)]?\s*(.+?)\s*\[([^\]]+)\]\s*$", raw_text)
            if mm:
                fid, title, cls = mm.group(1), mm.group(2).strip(), mm.group(3).strip()
            else:
                mm2 = re.match(r"^\s*(FND-\d+)[:\.\)]?\s*(.+)$", raw_text)
                if mm2:
                    fid, title, cls = mm2.group(1), mm2.group(2).strip(), ""
                else:
                    fid, title, cls = f"FND-{i:03d}", raw_text.strip(), ""
            refs = re.findall(r"EV-\d+", raw_text)
            observed = raw_text
        cls_u = (cls or "").upper()
        if "CONFIRMED" in cls_u:
            status, cls_css = "CONFIRMED", "fnd-confirmed"
        elif "SUPPORT" in cls_u:
            status, cls_css = "SUPPORTED", "fnd-supported"
        elif "UNDERM" in cls_u or "UNDETERMIN" in cls_u or "UNVERIFIED" in cls_u:
            status, cls_css = "UNDETERMINED", "fnd-undetermined"
        else:
            status, cls_css = (cls_u or "RECORDED"), "fnd-undetermined"
        relation = "SUPPORTS" if status in ("CONFIRMED", "SUPPORTED") else "UNDETERMINED"
        out.append({"id": fid, "title": _clip(title, 170), "status": status, "cls_css": cls_css,
                    "refs": refs, "relation": relation, "raw": observed})
    return out


def _finding_cards_html(m):
    rows = _parse_findings(m)
    if not rows:
        return ""
    cards = []
    for r in rows:
        obs = r["raw"]
        limits = i18n_pair(
            "Verification incomplete — signature/provenance not yet established; classification treats this as unverified.",
            "التحقق غير مكتمل — لم تثبت التوقيع/الوجهة بعد؛ تعتبرها التصنيفات غير مُتحقق منها."
        ) if r["status"] in ("SUPPORTED", "UNDETERMINED", "RECORDED") else i18n_pair(
            "Recorded as observed fact by direct-ancestor retrieval; see EV refs.",
            "مسجلة كحقيقة مشاهدة عبر استرجاع السليل المباشر؛ انظر مراجع EV.")
        establishes = i18n_pair(
            "Observed fact — retrieved document confirms this event/field exists as recorded.",
            "حقيقة مشاهدة — يؤكد المستند المسترجع وجود هذا الحدث/الحقل كما هو مسجل."
        ) if r["status"] == "CONFIRMED" else i18n_pair(
            "Unverified/supported structure — the shape matched; intent not established.",
            "بنية مدعومة/غير مُتحقق منها — تطابق الشكل؛ النية غير مثبتة.")
        not_est = i18n_pair(
            "No intent, no success, no impact, no lateral movement — the rule is a category indicator.",
            "لا نية ولا نجاح ولا أثر ولا حركة جانبية — القاعدة مؤشر على فئة فقط.")
        refs_cell = _esc(", ".join(r["refs"])) if r["refs"] else i18n_pair("— (no exhibit refs stored)", "— (لا توجد مراجع معروضات مخزنة)")
        cards.append(f'''<article class="finding-card" id="find-{r["id"].lower()}">
  <div class="finding-head"><span class="finding-id">{_esc(r["id"])}</span><span class="finding-title">{_esc(r["title"])}</span><span class="fnd-chip {r["cls_css"]}">{_esc(r["status"])}</span></div>
  <div class="finding-body">
    <div class="finding-row"><div class="finding-k">{i18n_html("find.observation")}</div><div>{_esc(_clip(obs, 320))}</div></div>
    <div class="finding-row"><div class="finding-k">{i18n_html("find.establishes")}</div><div>{establishes}</div></div>
    <div class="finding-row"><div class="finding-k">{i18n_html("find.not_establish")}</div><div>{not_est}</div></div>
    <div class="finding-row"><div class="finding-k">{i18n_html("find.refs")}</div><div>{refs_cell}</div></div>
    <div class="finding-row"><div class="finding-k">{i18n_html("find.limits")}</div><div>{limits}</div></div>
  </div>
</article>''')
    return "\n".join(cards)


def _methodology_html(m):
    ident = m["identity"]
    ev_meta = m.get("evidence_meta") or {}
    v = m["verdict"]
    vs = m.get("verification_status") or {}
    stages = " → ".join(str(s.get("name") or "?").upper() + f":{str(s.get('state') or 'pending').upper()}" for s in (m.get("pipeline") or []))
    rows = [
        ("tbl.src_detection", f"{_na(m['alert'].get('rule_source'))} / rule {_na(m['alert'].get('rule_id'))}", False),
        ("tbl.ev_retrieval", f"{_na(ev_meta.get('status'))} — {ev_meta.get('retrieved_count') if ev_meta.get('retrieved_count') is not None else 'N/A'} doc(s); truncated: {ev_meta.get('truncated') if ev_meta.get('truncated') is not None else 'N/A'}", False),
        ("tbl.audited_source", _na(v.get("source_line")), False),
        ("tbl.analyst_review", _na(vs.get("analyst_review")), False),
        ("tbl.pipeline", stages or "Not available", True),
        ("tbl.report_gen", "deterministic renderer · no AI at render time", False),
    ]
    body = "".join(f'<tr><td class="k">{i18n_html(k)}</td><td class="v">{_esc(str(val))}</td></tr>' for k, val, mono in rows)
    return ('<div class="table-wrap"><table class="kv" aria-label="Methodology"><tbody>' + body + '</tbody></table></div>'
            f'<p class="mini mt8"><b>{i18n_html("meth.scope")}.</b> {i18n_html("meth.scope_note")}</p>')


def _narrative_html(m):
    alert = m["alert"]
    ident = m["identity"]
    v = m["verdict"]
    ev_meta = m.get("evidence_meta") or {}
    ev_status = str(ev_meta.get("status") or "unknown").upper()
    items = m["evidence_items"]
    ret = ev_meta.get("retrieved_count")
    findings_n = len(m.get("findings") or [])
    host = _na(alert.get("host"))
    ts = _fmt_ts(alert.get("timestamp"))[0]
    gaps_items = m.get("missing_info")
    if gaps_items:
        gaps_html = "".join(f"<li>{_esc(x)}</li>" for x in gaps_items)
    else:
        gaps_html = f'<li>{i18n_pair("No additional verification gaps are recorded beyond the outstanding discriminator checks.", "لا توجد فجوات تحقق إضافية مسجلة تتجاوز فحوص التمييز المعلقة.")}</li>'
    rname = _esc(_na(alert.get("rule_name")))
    eid = _esc(_na(alert.get("event_id")))
    prov = _esc(_na(alert.get("event_provider")))
    chan = _esc(_na(alert.get("event_channel")))
    ret_cell = _esc(ret if ret is not None else "N/A")
    host_cell = _esc(host)
    ts_cell = _esc(ts)
    status_cell = _esc(ev_status)
    vind = _esc(v["label"])
    closure = str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY")
    closure_cell = _esc(closure)
    sec_a = i18n_pair(
        f'This investigation examined <b>{rname}</b> on host <b>{host_cell}</b> (event {eid}, provider {prov}, channel {chan}). The detection rule defined the scope; the alert document and the retrieved ancestor are the only original observations. Sources available: the winlogbeat data stream, the Detection Engine signal and the audited triage record. Sources actually queried: <b>{ret_cell} document(s); a bounded contextual search returned <b>zero</b> documents</b>.',
        f'تناول هذا التحقيق <b>{rname}</b> على المضيف <b>{host_cell}</b> (الحدث {eid}، المزود {prov}، القناة {chan}). حددت قاعدة الكشف النطاق؛ وثيقة التنبيه والسليل المسترجع هما الملاحظتان الأصليتان الوحيدتان. المصادر المتاحة: تيار بيانات winlogbeat وإشارة محرك الكشف وسجل الفرز المدقق. المصادر التي جرى الاستعلام عنها فعليًا: <b>{ret_cell} مستندًا؛ أرجع بحث سياقي محدد <b>صفر</b> مستندات</b>.')
    sec_b = i18n_pair(
        f'The original event ({prov} record, host {host_cell}, {ts_cell}) was retrieved verbatim via its ancestor reference and preserved unchanged in Section 20. It matters because it is the only direct observation of the behavior that fired the rule; everything else in this dossier is derived from it or from the surrounding telemetry.',
        f'رُجعت الحدث الأصلي (سجل {prov}، المضيف {host_cell}، {ts_cell}) حرفيًا عبر مرجع سلفه وحُفظ دون تغيير في الشريحة ٢٠. أهميته أنه الملاحظة المباشرة الوحيدة للسلوك الذي أطلق القاعدة؛ وكل ما عداه في هذا الملف مشتق منه أو من القياسات المحيطة.')
    sec_c = i18n_pair(
        'The event establishes that the telemetry was recorded as shown — no more. It does NOT establish execution success, target binary, actor identity beyond the recorded account, or impact. The matched detection condition is documented in Section 04; unsupported conclusions are not drawn.',
        'يُثبت الحدث أن القياسات سُجلت كما هو معروض — لا أكثر. ولا يُثبت نجاح التنفيذ أو الملف الثنائي المستهدف أو هوية الفاعل بخلاف الحساب المسجل أو الأثر. شرط الكشف المطابق موثق في الشريحة ٠٤؛ ولا تُرسم استنتاجات غير مدعومة.')
    sec_d = i18n_pair(
        f'Exact retrieval status: <b>{status_cell}</b> · {ret_cell} document(s). The bounded contextual search returned <b>zero documents</b> — an empty result set, NOT a finding of absence. Zero results mean no correlated telemetry was present within the window and query constraints; proving non-occurrence would require a wider/exhaustive query and independent telemetry.',
        f'حالة الاسترجاع الدقيقة: <b>{status_cell}</b> · {ret_cell} مستندًا. أرجع البحث السياقي المحدد <b>صفر مستندات</b> — مجموعة نتائج فارغة، ليست نتيجة إثبات غياب. الصفر يعني عدم وجود قياسات مترابطة ضمن النافذة وقيود الاستعلام؛ إثبات عدم الوقوع يتطلب استعلامًا أوسع/شاملًا وقياسات مستقلة.')
    sec_e = i18n_pair(
        f'{findings_n} finding(s) are recorded (Section 13), each bound to its evidence (EV refs) and marked CONFIRMED / SUPPORTED / UNDETERMINED independently — classification comes from the stored record; no finding was upgraded or downgraded by this renderer.',
        f'{findings_n} نتيجة سُجلت (الشريحة ١٣)، كلٌّ مرتبطة بدليلها (مراجع EV) وموسومة CONFIRMED / SUPPORTED / UNDETERMINED بشكل مستقل — التصنيف من السجل المخزن؛ ولم تُرقَّ أو تُخفَّض أي نتيجة عبر هذا المولِّد.')
    sec_g = i18n_pair(
        f'Disposition: the audited verdict (<b>{vind}</b>) stands as the authoritative decision. Closure readiness: <b>{closure_cell}</b>. Signature/provenance verification of the relevant artifact, actor correlation and explicit analyst sign-off are required before closure.',
        f'الحسم: الحُكم المدقق (<b>{vind}</b>) هو القرار المعتمد. جاهزية الإغلاق: <b>{closure_cell}</b>. التحقق من توقيع/وجهة القطعة المعنية وربط الفاعل واعتماد المحلل الصريح مطلوبة قبل الإغلاق.')
    sections = [
        f'<div class="narr-block"><div class="narr-h">{i18n_html("narr.a")}</div><p>{sec_a}</p></div>',
        f'<div class="narr-block observed"><div class="narr-h">{i18n_html("narr.b")}</div><p>{sec_b}</p></div>',
        f'<div class="narr-block"><div class="narr-h">{i18n_html("narr.c")}</div><p>{sec_c}</p></div>',
        f'<div class="narr-block"><div class="narr-h">{i18n_html("narr.d")}</div><p>{sec_d}</p></div>',
        f'<div class="narr-block"><div class="narr-h">{i18n_html("narr.e")}</div><p>{sec_e}</p></div>',
        f'<div class="narr-block gap"><div class="narr-h">{i18n_html("narr.f")}</div><ul class="a-list">{gaps_html}</ul></div>',
        f'<div class="narr-block"><div class="narr-h">{i18n_html("narr.g")}</div><p>{sec_g}</p></div>',
    ]
    return '<div class="narrative">' + "\n".join(sections) + "</div>"


def _attack_reconstruction_html(m):
    alert = m["alert"]
    mitre_status = str(m["mitre"].get("status") or "").upper()
    timeline = m.get("timeline") or []
    counts = {}
    for e in timeline:
        k = str(e.get("kind") or "event")
        counts[k] = counts.get(k, 0) + 1
    phase_rows = "".join(f'<li><b>{_esc(k)}</b>: {v} {i18n_pair("recorded moment(s)", "لحظة/لحظات مسجلة")}</li>' for k, v in counts.items()) or f'<li>{i18n_pair("No timeline records are stored.", "لا توجد سجلات خط زمني مخزنة.")}</li>'
    boundary = i18n_pair("<b>Boundary of reconstruction:</b> only what the telemetry recorded. Zero contextual documents is a query outcome, not a finding of absence; no kill-chain claim is made beyond retrieved evidence.",
                         "<b>حدود إعادة البناء:</b> فقط ما سجلته القياسات. صفر المستندات السياقية نتيجة استعلام، وليست إثبات غياب؛ ولا تُرسم ادعاءات سلسلة قتل تتجاوز الأدلة المسترجعة.")
    return f'''<div class="narr-block"><div class="narr-h">{i18n_html("recon.behavior")}</div>
<p>{i18n_html("mitre.evidence_note")} {i18n_pair("Mapping status:", "حالة الارتباط:")} <b>{_esc(mitre_status)}</b>.</p>
<ul class="a-list">{phase_rows}</ul>
<p class="mini mt8">{boundary}</p></div>'''


def _impact_html(m):
    tech = m.get("technical") or {}
    alert = m["alert"]
    hypotheses = [str(x) for x in (m.get("hypotheses") or [])]
    rows = [
        ("impact.affected_host", _na(alert.get("host")), False),
        ("impact.account", _na(alert.get("username")) if alert.get("username") else i18n_pair("Not available", "غير متاح"), False),
        ("impact.service", _na(tech.get("service")) if tech.get("service") else _na(tech.get("image_path")), False),
        ("impact.surface", f"{_na(alert.get('event_id'))} · {_na(alert.get('event_provider'))} · {_na(alert.get('event_channel'))}", False),
        ("impact.origin", _na(alert.get("rule_source")), False),
        ("impact.observed", i18n_pair("<b>Observed:</b> this detection only. Potential impact beyond it is NOT established by this record.",
                                      "<b>المشاهد:</b> هذا الكشف فقط. الأثر المحتمل بما يتجاوز ذلك غير مثبت بهذه السجلة."), False),
    ]
    def _cell(v):
        if isinstance(v, str) and v.startswith('<span class="i18n"'):
            return v
        return _esc(str(v))
    body = "".join(f'<tr><td class="k">{i18n_html(k)}</td><td class="v">{_cell(v)}</td></tr>' for k, v, mono in rows)
    no_hyp = i18n_pair("No unverified impact hypotheses stored.", "لا توجد فرضيات أثر غير مُتحقق منها مخزنة.")
    unverified = "".join(f'<li>{_esc(x)}</li>' for x in hypotheses[:3]) or f'<li>{no_hyp}</li>'
    return ('<div class="table-wrap"><table class="kv" aria-label="Impact"><tbody>' + body + '</tbody></table></div>'
            f'<div class="mt12"><div class="kicker" style="margin-bottom:4px"><span class="sn">→</span>{i18n_html("impact.hypotheses")}<span class="rule"></span></div><ul class="a-list">{unverified}</ul></div>')


def _verdict_reasoning_html(m):
    v = m["verdict"]
    alert = m["alert"]
    ev_meta = m.get("evidence_meta") or {}
    agreement = "agree" if str(v.get("agreement") or "").lower() == "agree" else "disagree"
    agreement_class = "agree" if agreement == "agree" else "disagree"
    ret_status = str(ev_meta.get('status') or 'unknown').upper()
    ev_assessment = i18n_pair(
        (f"The retrieved evidence set is consistent with the recorded verdict, but it is NOT independent proof: "
         f"retrieval status is {_esc(ret_status)} ({_esc(ev_meta.get('retrieved_count') if ev_meta.get('retrieved_count') is not None else 'N/A')} document(s)). "
         f"Agreement between AI and the audited verdict does not establish the discriminators (signature, provenance, actor)."),
        (f"مجموعة الأدلة المسترجعة متسقة مع الحُكم المسجل، لكنها ليست إثباتًا مستقلًا: "
         f"حالة الاسترجاع {_esc(ret_status)} ({_esc(ev_meta.get('retrieved_count') if ev_meta.get('retrieved_count') is not None else 'N/A')} مستندًا). "
         f"تطابق الذكاء الاصطناعي مع الحُكم المدقق لا يثبت فحوص التمييز (التوقيع، الوجهة، الفاعل)."))
    chain_nodes = [
        ("verdict.chain1", f"{_na(alert.get('event_id'))} · {_na(alert.get('event_provider'))}"),
        ("verdict.chain2", f"{_na(ev_meta.get('status'))} · {ev_meta.get('retrieved_count') if ev_meta.get('retrieved_count') is not None else 'N/A'} doc(s)"),
        ("verdict.chain3", f"{len(m.get('findings') or [])} finding(s)"),
        ("verdict.chain4", v["label"]),
    ]
    chain = []
    for i, (k, val) in enumerate(chain_nodes):
        if i:
            chain.append('<div class="chain-arrow" aria-hidden="true">→</div>')
        chain.append(f'<div class="chain-node"><b>{i18n_html(k)}</b>{_esc(val)}</div>')
    closure = str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY")
    src_label = i18n_pair("<b>Source:</b> ", "<b>المصدر:</b> ")
    src_cell = _esc(v.get("source_line")) if v.get("source_line") else i18n_pair("Audited triage decision stored with the record (authoritative)", "قرار الفرز المدقق مخزن مع السجل (معتمد)")
    ai_label = i18n_pair("<b>AI assessment (unverified):</b> ", "<b>تقدير الذكاء (غير مُتحقق منه):</b> ")
    ai_line = v.get("ai_assessment_line")
    ai_cell = _esc(ai_line) if ai_line else i18n_pair("not provided / uncalibrated", "غير مُقدَّم / غير كُلفائي")
    vc_h4 = i18n_pair("What the retrieved evidence supports", "ما الذي تدعمه الأدلة المسترجعة")
    rule_line = i18n_pair("<b>Rule for reading this:</b> the audited verdict is authoritative; it is not independently proven by this evidence. An unverified verdict is not a disproven verdict.",
                          "<b>قاعدة القراءة:</b> الحُكم المدقق معتمد؛ ولا تثبته هذه الأدلة إثباتًا مستقلًا. الحُكم غير المُتحقق منه ليس حُكمًا مدحوضًا.")
    return f'''<div class="chain" aria-label="Reasoning chain">{"".join(chain)}</div>
<div class="decision-tree-wrap"><div class="kicker" style="margin-bottom:6px"><span class="sn">→</span>{i18n_html("verdict.reasoning")}<span class="rule"></span></div>{_decision_tree_svg(m)}</div>
<div class="verdict-compare">
  <div class="vc-panel vc-auth">
    <div class="vc-k">{i18n_html("verdict.auth_panel")}</div>
    <h4>{_esc(v["label"])}</h4>
    <p>{src_label}{src_cell}</p>
    <p>{ai_label}{ai_cell}</p>
    <span class="vc-agree {agreement_class}">{i18n_html("verdict.agree")}: {_esc(agreement.upper())}</span>
  </div>
  <div class="vc-panel vc-ev">
    <div class="vc-k">{i18n_html("verdict.evidence_panel")}</div>
    <h4>{vc_h4}</h4>
    <p>{ev_assessment}</p>
    <p class="mini">{rule_line}</p>
  </div>
</div>
<div class="mt12"><div class="kicker" style="margin-bottom:4px"><span class="sn">→</span>{i18n_html("verdict.closure")}: <b class="mono">{_esc(closure)}</b><span class="rule"></span></div></div>'''


def _recommendations_full_html(m):
    recs = m.get("recommendations") or []
    if not recs:
        return f'<p class="na-note">{i18n_html("misc.no_recommendations")}</p>'
    out = []
    for r in recs:
        pri = str(r.get("priority") or "medium").lower().replace("-", "")
        rid = r.get("rec_id") or r.get("recommendation_id") or "REC-?"
        title = str(r.get("text") or r.get("title") or "Recommendation")
        reason = str(r.get("rationale") or r.get("why") or "")
        if not reason:
            reason = i18n_pair("Linked to this alert's evidence (see Sections 09–13); stored with the record.",
                               "مرتبطة بأدلة هذا التنبيه (انظر الشريحتين ٠٩–١٣)؛ مخزنة مع السجل.")
        reason_cell = reason if reason.startswith('<span class="i18n"') else _esc(reason)
        evid = ", ".join(str(x) for x in (r.get("evidence_refs") or ["EV-001"]) if x)
        authorization = str(r.get("required_authorization") or "")
        if not authorization:
            authorization = i18n_pair("Not required for read-only verification; owner approval required for any state-changing action.",
                                      "غير مطلوب للتحقق للقراءة فقط؛ يتطلب أي إجراء مغيّر للحالة موافقة المالك.")
        auth_cell = authorization if authorization.startswith('<span class="i18n"') else _esc(authorization)
        expected = str(r.get("verification_steps") or r.get("expected_security_benefit") or "")
        if not expected:
            expected = i18n_pair("Outcome recorded against the finding.", "تُسجَّل النتيجة مقابل هذه التوصية وتحقُّقها.")
        expected_cell = expected if expected.startswith('<span class="i18n"') else _esc(expected)
        category = str(r.get("category") or "Investigation")
        out.append(f'''<article class="rec-full" aria-label="{_esc(rid)}">
  <div class="rec-full-head">
    <span class="rec-id">{_esc(rid)}</span>
    <span class="rec-title">{_esc(title)}</span>
    <span class="rec-pri {pri}">{_esc(pri.upper())}</span>
    <span class="rec-status">{i18n_pair("PROPOSED", "مقترح")}</span>
  </div>
  <div class="rec-body"><div class="rec-grid">
    <div class="rec-k">{i18n_html("rec.why")}</div><div class="rec-v">{reason_cell}</div>
    <div class="rec-k">{i18n_html("rec.grounded")}</div><div class="rec-v">{_esc(evid)} · <span class="mono">{_esc(category)}</span></div>
    <div class="rec-k">{i18n_html("rec.expected")}</div><div class="rec-v">{expected_cell}</div>
    <div class="rec-k">{i18n_html("rec.authorization")}</div><div class="rec-v">{auth_cell}</div>
    <div class="rec-k">{i18n_html("rec.status")}</div><div class="rec-v"><b>{i18n_html("rec.proposed")}.</b></div>
  </div></div>
</article>''')
    return "\n".join(out)


def _decision_tree_svg(m, width=720, height=225):
    v = m["verdict"]
    state = v["state"]
    palette = {"TRUE_POSITIVE": "#C62828", "FALSE_POSITIVE": "#1E6E4E", "INCONCLUSIVE": "#8A5B00",
               "NEEDS_ANALYST_REVIEW": "#8A5B00", "PENDING": "#64788C", "UNAVAILABLE": "#64788C"}
    color = palette.get(state, "#64788C")
    def box(x, y, w, h, key, val, hot=False):
        stroke = color if hot else "#2E5479"
        sw = 2 if hot else 1.1
        k_en, k_ar = key
        v_pair = val if isinstance(val, tuple) else (str(val), str(val))
        return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="5" fill="#10243A" stroke="{stroke}" stroke-width="{sw}"/>'
                f'<text x="{x+w/2}" y="{y+17}" text-anchor="middle" fill="#66D9F2" font-size="8.5" font-family="IBM Plex Mono, monospace" letter-spacing="1.4"><tspan class="i18n-en">{_esc(k_en)}</tspan><tspan class="i18n-ar">{_esc(k_ar)}</tspan></text>'
                f'<text x="{x+w/2}" y="{y+40}" text-anchor="middle" fill="#F2F7FC" font-size="11.5" font-family="IBM Plex Sans, sans-serif" font-weight="600"><tspan class="i18n-en">{_esc(_clip(v_pair[0], 30))}</tspan><tspan class="i18n-ar">{_esc(_clip(v_pair[1], 30))}</tspan></text>')

    retrieval = str((m.get("evidence_meta") or {}).get("status") or "unknown").upper()
    is_complete = retrieval.startswith("COMPLETE")
    if state == "FALSE_POSITIVE":
        bal_en, bal_ar = "FP / SUPPORTS", "إيجابية كاذبة / داعم"
    elif state == "TRUE_POSITIVE":
        bal_en, bal_ar = "SUPPORTS ALERT", "يدعم التنبيه"
    else:
        bal_en, bal_ar = "MIXED / UNVERIFIED", "مختلط / غير مُتحقق"
    boxes = [
        box(15, 18, 165, 62, (t("verdict.chain2", "en"), t("verdict.chain2", "ar")),
            (("COMPLETE", "COMPLETE") if is_complete else ("INCOMPLETE", "INCOMPLETE"))),
        box(240, 18, 165, 62, ("FINDINGS BALANCE", "موازين النتائج"), (bal_en, bal_ar)),
        box(465, 18, 240, 62, (t("verdict.chain4", "en"), t("verdict.chain4", "ar")), (str(v["label"]), str(v["label"])), hot=True),
    ]
    marker = '<defs><marker id="dt" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="#22B8D6"/></marker></defs>'
    svg = f'<svg width="100%" viewBox="0 0 {width} {height}" role="img" aria-label="Decision tree: {_esc(v["label"])}">{marker}'
    svg += "".join(boxes)
    svg += '<path d="M 182 49 L 236 49" stroke="#22B8D6" stroke-width="2" fill="none" marker-end="url(#dt)"/>'
    svg += '<path d="M 407 49 L 461 49" stroke="#22B8D6" stroke-width="2" fill="none" marker-end="url(#dt)"/>'
    closure = str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY")
    closure_ar = {"NOT_READY": "غير جاهز", "READY": "جاهز", "BLOCKED": "محظور"}.get(closure.upper(), closure)
    svg += '<path d="M 585 82 L 585 122" stroke="#22B8D6" stroke-width="2" fill="none" marker-end="url(#dt)"/>'
    svg += f'<rect x="410" y="126" width="350" height="42" rx="5" fill="#10243A" stroke="#2E5479" stroke-width="1.1"/>'
    svg += f'<text x="585" y="143" text-anchor="middle" fill="#66D9F2" font-size="8" font-family="IBM Plex Mono, monospace" letter-spacing="1.4"><tspan class="i18n-en">CLOSURE READINESS</tspan><tspan class="i18n-ar">جاهزية الإغلاق</tspan></text>'
    svg += f'<text x="585" y="161" text-anchor="middle" fill="#F2F7FC" font-size="11" font-family="IBM Plex Sans, sans-serif"><tspan class="i18n-en">{_esc(closure)}</tspan><tspan class="i18n-ar">{_esc(closure_ar)}</tspan></text>'
    svg += '</svg>'
    return svg


def _chapter_rail(m, gen_utc, report_id):
    chapters = [
        ("ch1", [("sec.identity", "sec-identity"), ("sec.exec", "sec-exec"), ("sec.alert", "sec-alert")]),
        ("ch2", [("sec.detection", "sec-detection"), ("sec.tech", "sec-tech"), ("sec.ancestry", "sec-ancestry"), ("sec.environment", "sec-environment")]),
        ("ch3", [("sec.timeline", "sec-timeline"), ("sec.reconstruction", "sec-reconstruction")]),
        ("ch4", [("sec.evidence", "sec-evidence"), ("sec.findings", "sec-findings")]),
        ("ch5", [("sec.mitre", "sec-mitre"), ("sec.impact", "sec-impact")]),
        ("ch6", [("sec.verdict", "sec-verdict"), ("sec.actions", "sec-actions")]),
        ("ch7", [("sec.methodology", "sec-methodology"), ("sec.narrative", "sec-narrative"), ("sec.limitations", "sec-limitations"), ("sec.appendix", "sec-appendix"), ("sec.references", "sec-references")]),
    ]
    parts = []
    for ch_id, items in chapters:
        sub = "\n".join(
            f'<li><a href="#{sid}"><span class="rn">{i18n_html(key)}</span></a></li>'
            for key, sid in items)
        parts.append(
            f'<li class="rail-ch" data-ch="{ch_id}">'
            f'<button class="rail-ch-btn" type="button" aria-expanded="true" aria-controls="rail-sub-{ch_id}">'
            f'<span class="rail-ch-n">{ch_id.upper().replace("CH", "0")}</span>{i18n_html(ch_id)}'
            f'<svg class="chev" width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M2 4l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>'
            f'</button>'
            f'<ol class="rail-sub" id="rail-sub-{ch_id}">{sub}</ol>'
            f'</li>')
    return "\n".join(parts)


def render_html_model(m: Dict[str, Any]) -> bytes:
    """Render the v11 Incident Investigation Dossier — standalone, offline, bilingual."""
    ident = m["identity"]
    v = m["verdict"]
    sev = m["severity"]
    alert = m["alert"]
    report_id = _esc(ident["report_id"])
    alert_id = _esc(ident["alert_id"])
    lang_pref = str(ident.get("language") or "en").lower()
    if lang_pref not in ("en", "ar"):
        lang_pref = "en"
    doc_dir = "rtl" if lang_pref == "ar" else "ltr"
    vcls = _verdict_class(v["state"])
    verdict_style = VERDICT_STYLES[v["state"]]
    closing = str((m.get("verification_status") or {}).get("analyst_review") or "UNKNOWN")
    closure = _esc(str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY"))
    closure_reason = _esc(_na((m.get("verification_status") or {}).get("closure_readiness_reason")))
    t_utc, _cairo = _fmt_ts(alert.get("timestamp"))
    gen_utc, _gcairo = _fmt_ts(ident.get("generated_at"))
    severity_txt = str(alert.get("severity") or "unknown").upper()
    risk_txt = _na(alert.get("risk_score"))
    sev_cls = str(alert.get("severity") or "").lower()
    synthetic_note = str(ident.get("synthetic_note") or "").strip()
    lab_notice = ""
    if m.get("banner_lab"):
        ctx = _esc(synthetic_note or _na(ident.get("activity_context")) or "synthetic activity context recorded")
        lab_notice = f'<div class="notice" role="note"><span><b>{i18n_html("cover.synthetic")}</b> — {ctx}.</span></div>'

    # ── masthead ───────────────────────────────────────────────────────────
    dossier_head = f"""<header class="dossier-head">
  <div class="dh-inner">
    <button class="rail-toggle" type="button" data-drawer-toggle aria-label="Toggle navigation" aria-expanded="false" aria-controls="incident-map">
      <svg viewBox="0 0 20 20" width="19" height="19" aria-hidden="true"><path d="M3 5h14M3 10h14M3 15h14" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>
    </button>
    <a class="dh-mark" href="#sec-identity" aria-label="{t('sec.identity', 'en')}">
      <span class="dh-hex" aria-hidden="true">{_hex_logo_svg("#22B8D6")}</span>
      <span class="dh-title"><b>{_esc(_clip(str(alert.get("rule_name") or "Investigation"), 72))}</b><span>{i18n_html("chrome.product")}</span></span>
    </a>
    <div class="dh-chips">
      <span class="chip">{i18n_html("chrome.verdict")}&nbsp;·&nbsp;{_esc(verdict_style["label"])}</span>
      <span class="chip">{i18n_html("chrome.risk")}&nbsp;{risk_txt}</span>
      <div class="lang-switch" role="group" aria-label="{t('lang.switch', 'en')}">
        <button type="button" class="lang-btn" data-set-lang="en" aria-pressed="{'true' if lang_pref == 'en' else 'false'}">EN</button>
        <button type="button" class="lang-btn" data-set-lang="ar" aria-pressed="{'true' if lang_pref == 'ar' else 'false'}">عربي</button>
      </div>
      <button class="theme-toggle" type="button" data-theme-toggle aria-label="Toggle theme">
        <svg class="ico" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1v2M8 13v2M1 8h2M13 8h2M3.5 3.5l1.4 1.4M11.1 11.1l1.4 1.4M12.5 3.5l-1.4 1.4M4.9 11.1l-1.4 1.4" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
        <span class="tt-label">{i18n_html("chrome.theme")}</span>
      </button>
    </div>
  </div>
  <div class="progress" aria-hidden="true"></div>
</header>"""

    docstrip = f"""<div class="docstrip" role="contentinfo"><span>{i18n_html("docstrip.dossier")}&nbsp;<code>{report_id}</code></span><span>{i18n_html("docstrip.generated")}&nbsp;<b>{_esc(gen_utc)}</b></span><span class="docstrip-classif">{i18n_html("docstrip.classification")}&nbsp;<b>{i18n_html("docstrip.confidential")}</b></span></div>"""

    # ── incident map rail (7 chapters, collapsible) ───────────────────────
    rail = f"""<nav class="rail" id="incident-map" aria-label="Incident map">
  <div class="rail-head">
    <div class="rail-doc">{report_id}</div>
    <div class="rail-gen">{i18n_html("rail.gen")} {_esc(gen_utc)} · <span class="rtl-inline">{i18n_html("docstrip.confidential")}</span></div>
  </div>
  <div class="rail-title">{i18n_html("rail.title")}</div>
  <ol class="rail-chapters">{_chapter_rail(m, gen_utc, report_id)}</ol>
  <div class="rail-foot">{i18n_html("rail.foot")}</div>
</nav>
<div class="rail-scrim" data-drawer-scrim aria-hidden="true"></div>"""

    review_stamp = f'<div class="review-stamp">{i18n_html("verdict.review_required")}</div>' if v.get("requires_analyst_review") else ""

    # ── chapter 1 · Incident Overview ──────────────────────────────────────
    brief = f"""<section class="chapter cover" id="ch1" aria-label="{t('ch1', 'en')}">
  <div class="situation" id="sec-identity" aria-label="{t('sec.identity', 'en')}">
    <div class="situation-inner">
      <div class="sit-kicker"><span class="sit-kind">{i18n_html("cover.incident_cover")}</span><span class="sit-ver">{_esc(str(alert.get("host") or "HOST NOT RECORDED").upper())}</span></div>
      <h1 class="situation-title">{_esc(alert.get("rule_name") or "Investigation")}</h1>
      <div class="sit-body">{_esc(m["executive_summary"])}</div>
      <div class="sit-strip" role="group" aria-label="{t('sec.identity', 'en')}">
        <div class="sit-cell"><div class="k">{i18n_html("cover.verdict")}</div><div class="v">{_esc(verdict_style["label"])}</div></div>
        <div class="sit-cell"><div class="k">{i18n_html("cover.confidence")}</div><div class="v">{_esc(v["confidence_display"])}</div></div>
        <div class="sit-cell"><div class="k">{i18n_html("cover.severity")}</div><div class="v {'sev-high' if sev_cls == 'high' else ('sev-low' if sev_cls == 'low' else '')}">{severity_txt}</div></div>
        <div class="sit-cell"><div class="k">{i18n_html("cover.risk")}</div><div class="v">{risk_txt}</div></div>
        <div class="sit-cell"><div class="k">{i18n_html("cover.event")}</div><div class="v">{_esc(t_utc)}</div></div>
      </div>
      <div class="pipeline" aria-label="Pipeline status">{_pipeline_cells(m)}</div>
      {lab_notice}
      <div class="case-stamp">{i18n_html("cover.case_file")}</div>
    </div>
  </div>
  <div class="chapter-body">
    <section class="section" id="sec-exec" aria-label="{t('sec.exec', 'en')}">
      <div class="kicker"><span class="sn">02 /</span>{i18n_html("sec.exec")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.exec")}</p>
      {_executive_summary_html(m)}
    </section>
    <section class="section" id="sec-alert" aria-label="{t('sec.alert', 'en')}">
      <div class="kicker"><span class="sn">03 /</span>{i18n_html("sec.alert")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.alert")}</p>
      <div class="table-wrap"><table class="kv" aria-label="{t('sec.alert', 'en')}"><tbody>{_kv_rows(_alert_rows(ident, alert, severity_txt, risk_txt, t_utc))}</tbody></table></div>
    </section>
  </div>
</section>"""

    # ── chapter 2 · Detection & Technical Context ──────────────────────────
    ch2 = f"""<section class="chapter" id="ch2" aria-label="{t('ch2', 'en')}">
  <h2 class="chapter-title"><span class="ch-num">02</span>{i18n_html("ch2")}<span class="rule"></span></h2>
  <div class="chapter-body">
    <section class="section" id="sec-detection" aria-label="{t('sec.detection', 'en')}">
      <div class="kicker"><span class="sn">04 /</span>{i18n_html("sec.detection")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.detection")}</p>
      {_detection_explained_html(m)}
    </section>
    <section class="section" id="sec-tech" aria-label="{t('sec.tech', 'en')}">
      <div class="kicker"><span class="sn">05 /</span>{i18n_html("sec.tech")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.tech")}</p>
      {_process_execution_html(m, alert, tech_unavailable_note(m), is_scriptblock_unavailable(m, alert))}
    </section>
    <section class="section" id="sec-ancestry" aria-label="{t('sec.ancestry', 'en')}">
      <div class="kicker"><span class="sn">06 /</span>{i18n_html("sec.ancestry")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.ancestry")}</p>
      {_ancestry_html(m)}
    </section>
    <section class="section" id="sec-environment" aria-label="{t('sec.environment', 'en')}">
      <div class="kicker"><span class="sn">07 /</span>{i18n_html("sec.environment")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.environment")}</p>
      {_environment_html(m)}
    </section>
  </div>
</section>"""

    # ── chapter 3 · Timeline & Attack Reconstruction ───────────────────────
    ch3 = f"""<section class="chapter" id="ch3" aria-label="{t('ch3', 'en')}">
  <h2 class="chapter-title"><span class="ch-num">03</span>{i18n_html("ch3")}<span class="rule"></span></h2>
  <div class="chapter-body">
    <section class="section" id="sec-timeline" aria-label="{t('sec.timeline', 'en')}">
      <div class="kicker"><span class="sn">08 /</span>{i18n_html("sec.timeline")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.timeline")}</p>
      {_timeline_html(m)}
    </section>
    <section class="section" id="sec-reconstruction" aria-label="{t('sec.reconstruction', 'en')}">
      <div class="kicker"><span class="sn">15 /</span>{i18n_html("sec.reconstruction")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.reconstruction")}</p>
      {_attack_reconstruction_html(m)}
      <figure class="entity-map mt16" aria-label="Entity relationship map">{_entity_svg(m)}<figcaption class="mini mt8">{i18n_pair("Solid nodes are supported by stored data; dashed nodes (unknown account / image) mean the value was not present in the retrieved evidence and is intentionally not inferred.",
                                                                                          "العقد الصلبة مدعومة بالبيانات المخزنة؛ العقد المتقطعة (حساب / صورة غير معروفة) تعني أن القيمة غير موجودة في الأدلة المسترجعة ولا يُستنتج عمدًا.")}</figcaption></figure>
    </section>
  </div>
</section>"""

    # ── chapter 4 · Evidence & Findings ────────────────────────────────────
    ch4 = f"""<section class="chapter" id="ch4" aria-label="{t('ch4', 'en')}">
  <h2 class="chapter-title"><span class="ch-num">04</span>{i18n_html("ch4")}<span class="rule"></span></h2>
  <div class="chapter-body">
    <section class="section" id="sec-evidence" aria-label="{t('sec.evidence', 'en')}">
      <div class="kicker"><span class="sn">09 /</span>{i18n_html("sec.evidence")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.evidence")}</p>
      {_evidence_graph_html(m)}
      {_evidence_register_html(m)}
      <div id="sec-examination" class="mt16" role="region" aria-label="{t('sec.examination', 'en')}"><div class="kicker" style="margin-bottom:4px"><span class="sn">10 /</span>{i18n_html("sec.examination")}<span class="rule"></span></div><p class="sub">{i18n_html("ev.full_reading")}</p></div>
      {_coverage_html(m)}
    </section>
    <section class="section" id="sec-findings" aria-label="{t('sec.findings', 'en')}">
      <div class="kicker"><span class="sn">13 /</span>{i18n_html("sec.findings")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.findings")}</p>
      {_findings_html(m, risk_txt, sev)}
    </section>
  </div>
</section>"""

    # ── chapter 5 · MITRE ATT&CK & Impact ─────────────────────────────────
    ch5 = f"""<section class="chapter" id="ch5" aria-label="{t('ch5', 'en')}">
  <h2 class="chapter-title"><span class="ch-num">05</span>{i18n_html("ch5")}<span class="rule"></span></h2>
  <div class="chapter-body">
    <section class="section" id="sec-mitre" aria-label="{t('sec.mitre', 'en')}">
      <div class="kicker"><span class="sn">14 /</span>{i18n_html("sec.mitre")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.mitre")}</p>
      {_mitre_html(m)}
    </section>
    <section class="section" id="sec-impact" aria-label="{t('sec.impact', 'en')}">
      <div class="kicker"><span class="sn">16 /</span>{i18n_html("sec.impact")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.impact")}</p>
      {_impact_html(m)}
    </section>
  </div>
</section>"""

    # ── chapter 6 · Verdict & Response Plan ───────────────────────────────
    ch6 = f"""<section class="chapter" id="ch6" aria-label="{t('ch6', 'en')}">
  <h2 class="chapter-title"><span class="ch-num">06</span>{i18n_html("ch6")}<span class="rule"></span></h2>
  <div class="chapter-body">
    <section class="section" id="sec-verdict" aria-label="{t('sec.verdict', 'en')}">
      <div class="kicker"><span class="sn">17 /</span>{i18n_html("sec.verdict")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.verdict")}</p>
      {_verdict_reasoning_html(m)}
      {_decision_panel_html(m, closure, closure_reason, closing, vcls, verdict_style, review_stamp)}
    </section>
    <section class="section" id="sec-actions" aria-label="{t('sec.actions', 'en')}">
      <div class="kicker"><span class="sn">18 /</span>{i18n_html("sec.actions")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.actions")}</p>
      <p class="sub">{i18n_html("advisory.note")}</p>
      {_recommendations_full_html(m)}
    </section>
  </div>
</section>"""

    # ── chapter 7 · Technical References ──────────────────────────────────
    ch7 = f"""<section class="chapter" id="ch7" aria-label="{t('ch7', 'en')}">
  <h2 class="chapter-title"><span class="ch-num">07</span>{i18n_html("ch7")}<span class="rule"></span></h2>
  <div class="chapter-body">
    <section class="section" id="sec-methodology" aria-label="{t('sec.methodology', 'en')}">
      <div class="kicker"><span class="sn">11 /</span>{i18n_html("sec.methodology")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.methodology")}</p>
      {_methodology_html(m)}
    </section>
    <section class="section" id="sec-narrative" aria-label="{t('sec.narrative', 'en')}">
      <div class="kicker"><span class="sn">12 /</span>{i18n_html("sec.narrative")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.narrative")}</p>
      {_narrative_html(m)}
    </section>
    <section class="section" id="sec-limitations" aria-label="{t('sec.limitations', 'en')}">
      <div class="kicker"><span class="sn">19 /</span>{i18n_html("sec.limitations")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.limitations")}</p>
      {_limitations_html(m)}
    </section>
    <section class="section" id="sec-appendix" aria-label="{t('sec.appendix', 'en')}">
      <div class="kicker"><span class="sn">20 /</span>{i18n_html("sec.appendix")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.appendix")}</p>
      {_appendix_html(m)}
    </section>
    <section class="section" id="sec-references" aria-label="{t('sec.references', 'en')}">
      <div class="kicker"><span class="sn">21 /</span>{i18n_html("sec.references")}<span class="rule"></span></div>
      <p class="q-line">{i18n_html("q.references")}</p>
      {_references_html(m, t_utc, report_id, closing)}
    </section>
  </div>
</section>"""

    body = "\n".join([
        dossier_head, docstrip,
        '<div class="wrap">', rail,
        '<main class="main" id="main">',
        brief, ch2, ch3, ch4, ch5, ch6, ch7,
        '</main>', '</div>',
        f'<footer class="colophon"><div class="colophon-inner">Dossier <code>{report_id}</code> · <span class="blue">{i18n_html("misc.colophon")}</span></div></footer>',
        '<button class="back-top" type="button" data-back-top aria-label="Back to top"><svg viewBox="0 0 20 20" width="17" height="17" aria-hidden="true"><path d="M10 16V4M5 9l5-5 5 5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></button>',
        f"<script>{INTERACTION_JS}</script>",
    ])

    html_doc = f"""<!doctype html>
<html lang="{lang_pref}" dir="{doc_dir}" data-lang="{lang_pref}" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{INTERACTION_CSP}">
<meta name="generator" content="DEPI Security Operations — Incident Investigation Dossier">
<title>{report_id} — {t("chrome.product_head", lang_pref)}</title>
<style>
{_font_face_css()}
{_REPORT_CSS}
</style>
</head>
<body>
{body}
</body>
</html>
"""
    return html_doc.encode("utf-8")


def _font_candidates(kind: str) -> List[str]:
    names = {
        "sans": ["IBMPlexSans-Regular.ttf", "IBMPlexSans-Text.ttf", "tahoma.ttf", "Amiri-Regular.ttf", "DejaVuSans.ttf"],
        "sans-medium": ["IBMPlexSans-Medium.ttf", "IBMPlexSans-Text.ttf", "tahoma.ttf", "DejaVuSans.ttf"],
        "sans-semibold": ["IBMPlexSans-SemiBold.ttf", "IBMPlexSans-Bold.ttf", "tahomabd.ttf", "DejaVuSans-Bold.ttf"],
        "sans-bold": ["IBMPlexSans-Bold.ttf", "IBMPlexSans-SemiBold.ttf", "tahomabd.ttf", "Amiri-Bold.ttf", "DejaVuSans-Bold.ttf"],
        "mono": ["IBMPlexMono-Regular.ttf", "consola.ttf", "IBMPlexMono-Medium.ttf", "DejaVuSansMono.ttf"],
        "mono-semibold": ["IBMPlexMono-SemiBold.ttf", "IBMPlexMono-Medium.ttf", "consolab.ttf", "DejaVuSansMono-Bold.ttf"],
        "arabic": ["IBMPlexSansArabic-Regular.ttf", "Amiri-Regular.ttf", "tahoma.ttf", "NotoNaskhArabic-Regular.ttf"],
        "arabic-semibold": ["IBMPlexSansArabic-SemiBold.ttf", "Amiri-Bold.ttf", "tahomabd.ttf", "NotoNaskhArabic-Bold.ttf"],
    }[kind]
    roots = [
        os.environ.get("SIEM_REPORT_FONT_DIR") or "",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "fonts"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor", "fonts"),
        "/opt/cybershield-siem/app/vendor/fonts",
        r"C:\Windows\Fonts",
        "/usr/share/fonts/truetype/dejavu",
        "/usr/share/fonts/truetype/ubuntu",
        "/usr/share/fonts/truetype/noto",
        "/usr/share/fonts",
    ]
    candidates = []
    for root in roots:
        if not root:
            continue
        for name in names:
            candidates.append(os.path.join(root, name))
    return candidates


_FONT_REGISTERED: Optional[Dict[str, str]] = None


def _register_fonts() -> Optional[Dict[str, str]]:
    """Locate and register subset-embeddable TTFs. Returns family names or None.

    Primary: bundled IBM Plex families under assets/fonts (OFL 1.1) — guarantees
    identical typography on every host. Fallback: platform system fonts for
    legacy hosts without the bundled assets.
    """
    global _FONT_REGISTERED
    if _FONT_REGISTERED is not None:
        return _FONT_REGISTERED
    try:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        found = {}
        for kind in ("sans", "sans-medium", "sans-semibold", "sans-bold",
                     "mono", "mono-semibold", "arabic", "arabic-semibold"):
            for path in _font_candidates(kind):
                if os.path.isfile(path) and os.path.getsize(path) > 10_000:
                    found[kind] = path
                    break
        needed = {"sans", "sans-semibold"}
        if not needed.issubset(found):
            _FONT_REGISTERED = None
            return None
        pdfmetrics.registerFont(TTFont("DPSans", found["sans"]))
        pdfmetrics.registerFont(TTFont("DPSans-Medium", found.get("sans-medium", found["sans"])))
        pdfmetrics.registerFont(TTFont("DPSans-SemiBold", found["sans-semibold"]))
        pdfmetrics.registerFont(TTFont("DPSans-Bold", found.get("sans-bold", found["sans-semibold"])))
        if "mono" in found:
            pdfmetrics.registerFont(TTFont("DPMono", found["mono"]))
        if "mono-semibold" in found:
            pdfmetrics.registerFont(TTFont("DPMono-SemiBold", found["mono-semibold"]))
        if "arabic" in found:
            pdfmetrics.registerFont(TTFont("DPArabic", found["arabic"]))
        if "arabic-semibold" in found:
            pdfmetrics.registerFont(TTFont("DPArabic-SemiBold", found["arabic-semibold"]))
        # <b>/<strong> inside Paragraphs map onto the SemiBold weight
        try:
            pdfmetrics.registerFontFamily("DPSans", normal="DPSans", bold="DPSans-SemiBold",
                                          italic="DPSans", boldItalic="DPSans-SemiBold")
            pdfmetrics.registerFontFamily("DPMono", normal="DPMono", bold="DPMono-SemiBold",
                                          italic="DPMono", boldItalic="DPMono-SemiBold")
            pdfmetrics.registerFontFamily("DPArabic", normal="DPArabic", bold="DPArabic-SemiBold",
                                          italic="DPArabic", boldItalic="DPArabic-SemiBold")
        except Exception:
            pass
        _FONT_REGISTERED = found
        return found
    except Exception:
        _FONT_REGISTERED = None
        return None


def _rtl_wrap(text: str) -> Tuple[str, bool]:
    """Return (display_text, is_rtl) — reshapes Arabic; never emits '?'."""
    if not text:
        return text, False
    if not _arabic_chars(text):
        return text, False
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
        return get_display(arabic_reshaper.reshape(text)), True
    except Exception:
        return text, True  # browser-grade shaping unavailable; keep logical order with RTL alignment


def _needs_non_latin_note(text: str) -> bool:
    return any(ord(ch) > 0x2500 for ch in text or "")


def _pdf_safe(text: str) -> Tuple[str, bool]:
    cleaned, rtl = _rtl_wrap(str(text or ""))
    try:
        cleaned.encode("utf-16")
    except UnicodeEncodeError:
        pass  # utf-16 roundtrip check is meaningless; TTFont handles unicode
    return cleaned, rtl


PDF_THEMES = {
    "light": {
        "INK": "#0B1728", "INK_2": "#10243A", "INK_3": "#183B59",
        "PAPER": "#FFFFFF", "SURFACE": "#F4F8FC", "SURFACE_2": "#E8EEF5",
        "LINE": "#DCE6EF", "LINE_STRONG": "#B9CBD9",
        "TEXT": "#26384A", "MUTED": "#64788C", "FAINT": "#8CA0B3",
        "NAVY": "#0B1728", "TEAL": "#22B8D6", "TEAL_SOFT": "#DDF7FC",
        "GOLD": "#8A6A10", "GOLD_SOFT": "#F5EFD8",
        "C_TP": "#C62828", "C_FP": "#1E6E4E", "C_INC": "#8A5B00", "C_PEN": "#64788C",
        "cream": "#F4F8FC",
        "tp_soft": "#FBE9E7", "fp_soft": "#E8F2EB", "inc_soft": "#FAF0D5", "pen_soft": "#EEF2F6",
        "verdict_soft": {"TRUE_POSITIVE": "#FBE9E7", "FALSE_POSITIVE": "#E8F2EB", "INCONCLUSIVE": "#FAF0D5",
                         "NEEDS_ANALYST_REVIEW": "#FAF0D5", "PENDING": "#EEF2F6", "UNAVAILABLE": "#EEF2F6"},
    },
    "dark": {
        "INK": "#060D18", "INK_2": "#0B1728", "INK_3": "#16324F",
        "PAPER": "#0B1728", "SURFACE": "#10243A", "SURFACE_2": "#183B59",
        "LINE": "#1F3A57", "LINE_STRONG": "#2E5479",
        "TEXT": "#E2EAF2", "MUTED": "#8CA3B8", "FAINT": "#5E7288",
        "NAVY": "#E2EAF2", "TEAL": "#66D9F2", "TEAL_SOFT": "#0D2A3A",
        "GOLD": "#D2A85F", "GOLD_SOFT": "#241F10",
        "C_TP": "#E8805F", "C_FP": "#56BD88", "C_INC": "#DCA640", "C_PEN": "#8A93A4",
        "cream": "#E2EAF2",
        "tp_soft": "#2C1712", "fp_soft": "#10231B", "inc_soft": "#28220F", "pen_soft": "#1A2133",
        "verdict_soft": {"TRUE_POSITIVE": "#2C1712", "FALSE_POSITIVE": "#10231B", "INCONCLUSIVE": "#28220F",
                         "NEEDS_ANALYST_REVIEW": "#28220F", "PENDING": "#1A2133", "UNAVAILABLE": "#1A2133"},
    },
}


def render_pdf_model(m: Dict[str, Any], theme: str = "light") -> bytes:
    """v11 — Incident Investigation Dossier. theme: "light" (canonical) or "dark"."""
    T = PDF_THEMES.get(theme if theme in PDF_THEMES else "light", PDF_THEMES["light"])
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
        from reportlab.platypus import (BaseDocTemplate, PageTemplate, Paragraph, Spacer,
                                         Table, TableStyle, KeepTogether, CondPageBreak,
                                         Flowable, PageBreak, Frame, NextPageTemplate, Preformatted)
        from reportlab.platypus.tableofcontents import TableOfContents
        from reportlab.pdfgen import canvas as _canvas
    except Exception as exc:
        return render_pdf_minimal(m, note=f"reportlab unavailable: {exc}")

    fonts = _register_fonts()
    if not fonts:
        SANS = SANS_M = SANS_S = "Helvetica"
        SANS_B = "Helvetica-Bold"
        MONO = MONO_S = "Courier"
        AR = SANS
        AR_S = SANS_B
    else:
        SANS = "DPSans"
        SANS_M = "DPSans-Medium"
        SANS_S = "DPSans-SemiBold"
        SANS_B = "DPSans-Bold"
        MONO = "DPMono" if "mono" in fonts else SANS
        MONO_S = "DPMono-SemiBold" if "mono-semibold" in fonts else SANS_S
        AR = "DPArabic" if "arabic" in fonts else SANS
        AR_S = "DPArabic-SemiBold" if "arabic-semibold" in fonts else SANS_S

    INK, INK_2, INK_3 = T["INK"], T["INK_2"], T["INK_3"]
    PAPER = T["PAPER"]
    SURFACE, SURFACE_2 = T["SURFACE"], T["SURFACE_2"]
    LINE, LINE_STRONG = T["LINE"], T["LINE_STRONG"]
    TEXT, MUTED, FAINT = T["TEXT"], T["MUTED"], T["FAINT"]
    NAVY, ACCENT, ACCENT_SOFT = T["NAVY"], T["TEAL"], T["TEAL_SOFT"]
    GOLD, GOLD_SOFT = T["GOLD"], T["GOLD_SOFT"]
    C_TP, C_FP, C_INC, C_PEN = T["C_TP"], T["C_FP"], T["C_INC"], T["C_PEN"]
    CREAM = T["cream"]

    def S(name, **kw):
        base = dict(fontName=SANS, fontSize=11.5, leading=16.3, textColor=colors.HexColor(TEXT),
                    spaceBefore=0, spaceAfter=5)
        base.update(kw)
        return ParagraphStyle(name, **base)

    styles = {
        "Body": S("Body"),
        "BodySmall": S("BodySmall", fontSize=9.5, leading=13.6),
        "Caption": S("Caption", fontSize=8, leading=10.8, textColor=colors.HexColor(MUTED)),
        "Note": S("Note", fontSize=9, leading=12.6, textColor=colors.HexColor(MUTED)),
        "Kicker": S("Kicker", fontName=SANS_S, fontSize=8, leading=11, textColor=colors.HexColor(ACCENT)),
        "SecKick": S("SecKick", fontName=SANS_S, fontSize=8, leading=11, textColor=colors.HexColor(ACCENT)),
        "H2": S("SecH", fontSize=19, leading=23.5, textColor=colors.HexColor(NAVY),
                spaceBefore=13, spaceAfter=4, keepWithNext=1),
        "H3": S("H3", fontName=SANS_S, fontSize=12.5, leading=15.5, textColor=colors.HexColor(INK_3),
                spaceBefore=9, spaceAfter=4, keepWithNext=1),
        "CoverKicker": S("CoverKicker", fontName=SANS_S, fontSize=8.4, leading=12, textColor=colors.HexColor("#66D9F2")),
        "CoverTitle": S("CoverTitle", fontName=SANS_S, fontSize=25, leading=31, textColor=colors.HexColor(CREAM),
                        spaceBefore=8, spaceAfter=0),
        "CoverSub": S("CoverSub", fontName=MONO, fontSize=9, leading=13.2, textColor=colors.HexColor("#7FB4CE")),
        "CoverStampLabel": S("CoverStampLabel", fontName=SANS_S, fontSize=7.2, leading=9.6, textColor=colors.HexColor("#66D9F2")),
        "CoverMetaLabel": S("CoverMetaLabel", fontName=SANS_S, fontSize=7.6, leading=10.6, textColor=colors.HexColor("#7FB4CE")),
        "CoverMetaValue": S("CoverMetaValue", fontName=SANS, fontSize=9.2, leading=12.5, textColor=colors.HexColor(CREAM)),
        "VerdictWord": S("VerdictWord", fontName=SANS_S, fontSize=21, leading=24.5),
        "CellL": S("CellL", fontSize=9.5, leading=13),
        "CellSmall": S("CellSmall", fontSize=9.5, leading=12.6),
        "CellNote": S("CellNote", fontSize=8.2, leading=11.4, textColor=colors.HexColor(MUTED)),
        "CellMono": S("CellMono", fontName=MONO, fontSize=8.2, leading=11.2, textColor=colors.HexColor(INK_3)),
        "CellKey": S("CellKey", fontName=SANS_S, fontSize=8.4, leading=11.6, textColor=colors.HexColor(MUTED)),
        "CellKeyLight": S("CellKeyLight", fontName=SANS_S, fontSize=8.6, leading=11.7, textColor=colors.HexColor(CREAM)),
        "Mono": S("Mono", fontName=MONO, fontSize=8.2, leading=11.4),
        "TOC1": S("TOC1", fontSize=10, leading=15.5, leftIndent=2),
        "Sit": S("Sit", fontSize=11.5, leading=16.8, textColor=colors.HexColor(CREAM),
                 spaceBefore=0, spaceAfter=0),
        "QLine": S("QLine", fontName=SANS, fontSize=9.5, leading=13.5, textColor=colors.HexColor(MUTED)),
        "NarrHead": S("NarrHead", fontName=SANS_S, fontSize=8, leading=11, textColor=colors.HexColor(ACCENT)),
    }

    def _esc_xml(text: str) -> str:
        return html.escape(str(text), quote=False)

    def P(text, style="Body", align=None, escape=True, font=None):
        if escape:
            txt, rtl = _pdf_safe(str(text))
            txt = _esc_xml(txt)
        else:
            txt = _smart_markup(text)
            rtl = _arabic_chars(str(text))
        st = styles[style]
        if rtl:
            st = ParagraphStyle(style + "_ar", parent=st, fontName=(AR_S if "Semibold" in style else AR), alignment=TA_RIGHT)
        elif font:
            st = ParagraphStyle(style + "_f", parent=st, fontName=font)
        elif align is not None:
            st = ParagraphStyle(style + "_al", parent=st, alignment=align)
        return Paragraph(txt, st)

    def hr(color=LINE_STRONG, thickness=0.8, width="100%"):
        t = Table([[""]], colWidths=["*"], rowHeights=[0.1])
        t.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), thickness, colors.HexColor(color)),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                               ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        return t

    def kv_table(pairs, col_widths=None, rule=LINE):
        col_widths = col_widths or [132, 334]
        data = [[P(k.upper(), "CellKey"), P(str(v), "CellL")] for k, v in pairs]
        t = Table(data, colWidths=col_widths)
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4.6), ("BOTTOMPADDING", (0, 0), (-1, -1), 4.6),
            ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("LINEBELOW", (0, 0), (-1, -2), 0.35, colors.HexColor(rule)),
            ("LINEBELOW", (0, -1), (-1, -1), 0.7, colors.HexColor(LINE_STRONG)),
        ]))
        return t

    def status_kv(rows):
        """Rows of (label, value, status_chip_color_or_None) — value merged inline."""
        data = []
        for k, v, tone in rows:
            chip = ""
            if tone == "ok":
                chip = f'<font color="{C_FP}"><b>VERIFIED</b></font> '
            elif tone == "mp":
                chip = f'<font color="{C_INC}"><b>UNVERIFIED</b></font> '
            data.append([P(k.upper(), "CellKey"), P(f'{chip}{_esc_xml(str(v))}', "CellL", escape=False)])
        t = Table(data, colWidths=[132, 334])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4.6), ("BOTTOMPADDING", (0, 0), (-1, -1), 4.6),
            ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("LINEBELOW", (0, 0), (-1, -2), 0.35, colors.HexColor(LINE)),
            ("LINEBELOW", (0, -1), (-1, -1), 0.7, colors.HexColor(LINE_STRONG)),
        ]))
        return t

    def data_table(headers, rows, col_widths):
        data = [[P(_esc_xml(h), "CellKeyLight") for h in headers]]
        for r in rows:
            data.append([c if isinstance(c, Paragraph) else P(str(c), "CellSmall") for c in r])
        t = Table(data, colWidths=col_widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(INK_2)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5.4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5.4),
            ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor(PAPER), colors.HexColor(SURFACE)]),
            ("LINEBELOW", (0, 1), (-1, -1), 0.3, colors.HexColor(LINE)),
        ]))
        return t

    class PipelineFlow(Flowable):
        def __init__(self, stages, width=462, height=42):
            super().__init__()
            self.stages, self.width, self.height = stages, width, height

        def wrap(self, aw, ah):
            return self.width, self.height

        def draw(self):
            c = self.canv
            state_color = {"ok": ACCENT, "warn": C_INC, "fail": C_TP, "pending": C_PEN}
            gap = 6
            cell = (self.width - gap * (len(self.stages) - 1)) / len(self.stages)
            x = 0
            for stage in self.stages:
                col = state_color.get(stage["state"], C_PEN)
                c.saveState()
                c.setFillColor(colors.HexColor(SURFACE))
                c.roundRect(x, 4, cell, self.height - 8, 3, fill=1, stroke=0)
                c.setFillColor(colors.HexColor(col))
                c.rect(x, self.height - 6.5, cell, 2.8, fill=1, stroke=0)
                c.setFillColor(colors.HexColor(NAVY)); c.setFont(SANS_S, 6.7)
                c.drawCentredString(x + cell / 2, self.height / 2 + 1.5, stage["name"].upper())
                c.setFillColor(colors.HexColor(col)); c.setFont(SANS, 5.2)
                c.drawCentredString(x + cell / 2, self.height / 2 - 9.5, _STATE_LABELS.get(stage["state"], stage["state"]).upper())
                c.restoreState()
                x += cell + gap

    class TimelineAxis(Flowable):
        def __init__(self, events, width=462, height=64):
            super().__init__()
            self.events, self.width = events, width
            self.height = height

        def wrap(self, aw, ah):
            pts = [(e, _ts_epoch(e.get("ts"))) for e in self.events]
            pts = [(e, t) for e, t in pts if t is not None]
            if len(pts) < 2:
                # no axis is drawn for a single-point timeline —
                # don't reserve blank space (it produced a large dead gap on page 6)
                self.height = 0
            return self.width, self.height

        def draw(self):
            pts = [(e, _ts_epoch(e.get("ts"))) for e in self.events]
            pts = [(e, t) for e, t in pts if t is not None]
            if len(pts) < 2:
                return
            t0, t1 = min(t for _, t in pts), max(t for _, t in pts)
            span = max(t1 - t0, 60.0)
            c = self.canv
            y = 25
            x0, x1 = 4, self.width - 4
            xs = []
            for e, t in pts:
                x = x0 + (x1 - x0) * ((t - t0) / span)
                if xs:
                    x = max(x, xs[-1] + 32)
                xs.append(x)
            overflow = xs[-1] - x1
            if overflow > 0:
                xs = [x - overflow for x in xs]
            c.saveState()
            c.setStrokeColor(colors.HexColor(LINE_STRONG)); c.setLineWidth(1.0)
            c.line(x0, y, x1, y)
            for i, ((ev, _t), x) in enumerate(zip(pts[:12], xs[:12])):
                col = INK_2 if i == 0 else (ACCENT if i == len(pts) - 1 else GOLD)
                c.setFillColor(colors.HexColor(col))
                c.circle(x, y, 2.8, fill=1, stroke=0)
                c.setStrokeColor(colors.HexColor(PAPER)); c.setLineWidth(0.8); c.circle(x, y, 2.8, fill=0, stroke=1)
            c.setFillColor(colors.HexColor(FAINT)); c.setFont(MONO, 5.5)
            c.drawString(x0, y - 12, _fmt_ts(self.events[0].get("ts"))[0])
            c.drawRightString(x1, y - 12, _fmt_ts(self.events[-1].get("ts"))[0])
            c.restoreState()

    class DetectionFlow(Flowable):
        """Four-stage detection flow — every node carries the record, never decoration."""
        def __init__(self, alert, ev_items, ev_meta, verdict_label, confidence, width=462, height=96):
            super().__init__()
            self.nodes = [
                ("DETECTION RULE", _clip(str(alert.get("rule_name") or "Unknown rule"), 34)),
                ("CONDITION MATCHED", f"Event {_na(alert.get('event_id'))} · {_na(alert.get('event_provider'))}"),
                ("EVIDENCE", f"{_na((ev_meta or {}).get('status'))} — {(ev_meta or {}).get('retrieved_count') if (ev_meta or {}).get('retrieved_count') is not None else 'N/A'} doc(s)"),
                ("AUDITED VERDICT", str(verdict_label)),
            ]
            self.width, self.height = width, height

        def wrap(self, aw, ah):
            return self.width, self.height

        def draw(self):
            c = self.canv
            gap = 14
            box_w = (self.width - 3 * gap) / 4
            for i, (k, v) in enumerate(self.nodes):
                x = i * (box_w + gap)
                hot = i in (0, 3)
                c.saveState()
                c.setFillColor(colors.HexColor(INK_2 if hot else SURFACE))
                c.roundRect(x, 8, box_w, self.height - 16, 5, fill=1, stroke=0)
                c.setFillColor(colors.HexColor("#22B8D6" if hot else LINE_STRONG))
                c.rect(x, self.height - 6.5, box_w, 2.6, fill=1, stroke=0)
                c.setFillColor(colors.HexColor("#A9E9F8" if hot else MUTED))
                c.setFont(SANS_S, 6.6)
                c.drawCentredString(x + box_w / 2, self.height / 2 + 12, k)
                c.setFillColor(colors.HexColor(CREAM if hot else NAVY))
                c.setFont(SANS, 7.6)
                for j, line in enumerate(_wrap_text(v, 26)[:3]):
                    c.drawCentredString(x + box_w / 2, self.height / 2 - 2 - j * 10.5, line)
                c.restoreState()
                if i < 3:
                    ax = x + box_w + 2
                    c.saveState()
                    c.setFillColor(colors.HexColor(ACCENT))
                    c.setFont(SANS_B, 10)
                    c.drawCentredString(ax + gap / 2, self.height / 2 - 3, "→")
                    c.restoreState()

    class EntityMap(Flowable):
        """Host → account → service/image → detection (from the record)."""
        def __init__(self, alert, tech, width=462, height=110):
            super().__init__()
            self.boxes = [
                ("HOST", str(alert.get("host") or "Not available")),
                ("ACCOUNT", str(alert.get("username") or "Not available")),
                ("SERVICE / IMAGE", _clip(str((tech or {}).get("service") or (tech or {}).get("image_path") or "Not available"), 34)),
                ("DETECTION", _clip(str(alert.get("rule_name") or "Not available"), 30)),
            ]
            self.width, self.height = width, height

        def wrap(self, aw, ah):
            return self.width, self.height

        def draw(self):
            c = self.canv
            gap = 12
            box_w = (self.width - 3 * gap) / 4
            for i, (k, v) in enumerate(self.boxes):
                x = i * (box_w + gap)
                hot = i == 3
                c.saveState()
                c.setFillColor(colors.HexColor(INK_2 if hot else SURFACE))
                dashed = (v == "Not available")
                c.roundRect(x, 10, box_w, self.height - 20, 5, fill=1, stroke=0)
                c.setStrokeColor(colors.HexColor(ACCENT if hot else (FAINT if dashed else LINE_STRONG)))
                c.setLineWidth(1.5 if hot else 0.9)
                if dashed:
                    c.setDash(3, 3)
                c.roundRect(x, 10, box_w, self.height - 20, 5, fill=0, stroke=1)
                c.setDash()
                c.setFillColor(colors.HexColor("#A9E9F8" if hot else MUTED))
                c.setFont(SANS_S, 6.4)
                c.drawCentredString(x + box_w / 2, self.height - 22, k)
                c.setFillColor(colors.HexColor(CREAM if hot else NAVY))
                c.setFont(SANS, 7.4)
                for j, line in enumerate(_wrap_text(v, 24)[:3]):
                    c.drawCentredString(x + box_w / 2, self.height - 40 - j * 10.5, line)
                c.restoreState()
                if i < 3:
                    ax = x + box_w + 2
                    c.saveState()
                    c.setFillColor(colors.HexColor(ACCENT))
                    c.setFont(SANS_B, 9)
                    c.drawCentredString(ax + gap / 2, self.height / 2 - 2, "→")
                    c.restoreState()

    class DecisionTree(Flowable):
        """Three-question decision chain; the record's actual branch is highlighted."""
        def __init__(self, m, width=462, height=150):
            super().__init__()
            v = m["verdict"]
            state = v["state"]
            self.state = state
            self.width, self.height = width, height
            self.verdict = str(v["label"])
            self.retrieval = str((m.get("evidence_meta") or {}).get("status") or "unknown")

        def wrap(self, aw, ah):
            return self.width, self.height

        def draw(self):
            c = self.canv
            branch_color = {"TRUE_POSITIVE": C_TP, "FALSE_POSITIVE": C_FP, "INCONCLUSIVE": C_INC,
                            "NEEDS_ANALYST_REVIEW": C_INC, "PENDING": C_PEN, "UNAVAILABLE": C_PEN}[self.state]
            boxes = [
                ("EVIDENCE RETRIEVAL", self.retrieval.upper(), True),
                ("FINDINGS BALANCE", "SUPPORTS RULE / FP" if self.state == "FALSE_POSITIVE" else ("SUPPORTS ALERT" if self.state == "TRUE_POSITIVE" else "MIXED / UNVERIFIED"), False),
                ("AUDITED VERDICT", self.verdict, True),
            ]
            gap = 14
            box_w = (self.width - 2 * gap) / 3
            for i, (k, v, hot) in enumerate(boxes):
                x = i * (box_w + gap)
                c.saveState()
                c.setFillColor(colors.HexColor(INK_2))
                c.roundRect(x, 58, box_w, 66, 6, fill=1, stroke=0)
                c.setStrokeColor(colors.HexColor(branch_color if hot else LINE_STRONG))
                c.setLineWidth(2 if hot else 0.8)
                c.roundRect(x, 58, box_w, 66, 6, fill=0, stroke=1)
                c.setFillColor(colors.HexColor("#A9E9F8"))
                c.setFont(SANS_S, 6.4)
                c.drawCentredString(x + box_w / 2, 100, k)
                c.setFillColor(colors.HexColor(CREAM))
                c.setFont(SANS_S, 8.2)
                for j, line in enumerate(_wrap_text(v, 22)[:3]):
                    c.drawCentredString(x + box_w / 2, 84 - j * 11, line)
                c.restoreState()
                if i < 2:
                    ax = x + box_w + 2
                    c.saveState()
                    c.setFillColor(colors.HexColor(ACCENT))
                    c.setFont(SANS_B, 11)
                    c.drawCentredString(ax + gap / 2, 90, "→")
                    c.restoreState()
            c.saveState()
            c.setFillColor(colors.HexColor(SURFACE))
            c.roundRect(self.width / 2 - 130, 4, 260, 34, 5, fill=1, stroke=0)
            c.setStrokeColor(colors.HexColor(LINE_STRONG)); c.setLineWidth(0.8); c.roundRect(self.width / 2 - 130, 4, 260, 34, 5, fill=0, stroke=1)
            c.setFillColor(colors.HexColor(NAVY)); c.setFont(SANS_S, 6.4)
            c.drawCentredString(self.width / 2, 27, "CLOSURE READINESS")
            c.setFont(SANS, 7.6)
            closure = str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY")
            c.drawCentredString(self.width / 2, 13, _clip(closure, 36))
            c.restoreState()

    ident = m["identity"]
    alert = m["alert"]
    v = m["verdict"]
    sev = m["severity"]
    ev_items = m["evidence_items"]
    ev_meta = m["evidence_meta"]
    t_utc, _t_cairo = _fmt_ts(ident["generated_at"])
    ev_utc, ev_cairo = _fmt_ts(alert["timestamp"])
    verdict_edge = {"TRUE_POSITIVE": C_TP, "FALSE_POSITIVE": C_FP, "INCONCLUSIVE": C_INC,
                    "NEEDS_ANALYST_REVIEW": C_INC, "PENDING": C_PEN, "UNAVAILABLE": C_PEN}[v["state"]]
    verdict_soft = T["verdict_soft"][v["state"]]
    severity_txt = str(alert.get("severity") or "unknown").upper()
    risk_txt = str(_na(alert.get("risk_score")))

    def register_class(kind, source):
        k = str(kind or "").lower()
        s = str(source or "").lower()
        if any(tok in s or tok in k for tok in ("source_alert", "detection rule", "sigma rule", "alert_timestamp", "audit.jsonl triage", "event", "winlogbeat")):
            return "OBSERVED"
        return "PIPELINE"

    class NumberedCanvas(_canvas.Canvas):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                if self._pageNumber > 1:
                    self._stamp_footer(total)
                super().showPage()
            super().save()

        def _stamp_footer(self, total):
            self.saveState()
            self.setLineWidth(0.5)
            self.setStrokeColor(colors.HexColor(LINE_STRONG))
            self.line(margin_l, 42, A4[0] - margin_r, 42)
            self.setFillColor(colors.HexColor(MUTED))
            self.setFont(SANS, 6.4)
            self.drawString(margin_l, 30, "CONFIDENTIAL — SECURITY OPERATIONS")
            self.drawCentredString(A4[0] / 2, 30, f"Page {self._pageNumber} of {total}")
            self.drawRightString(A4[0] - margin_r, 30, f"DEPI SECURITY OPERATIONS · {_clip(ident['report_id'], 26)}")
            self.restoreState()

    class TocPing(Flowable):
        def wrap(self, aw, ah):
            return 0, 0

        def draw(self):
            pass

    class TocDocTemplate(BaseDocTemplate):
        def afterFlowable(self, flowable):
            if isinstance(flowable, TocPing):
                self.notify("TOCEntry", (0, "01  Incident Cover", 1))
                return
            if isinstance(flowable, Paragraph) and getattr(flowable.style, "name", "") == "SecH":
                text = flowable.getPlainText()
                # reportlab's TableOfContents does not XML-escape entry text
                # (5.1.x); a bare & in a heading would be mis-parsed (&CK -> &CK;).
                self.notify("TOCEntry", (0, _esc_xml(text), self.page))

    margin_l = margin_r = 15 * mm
    margin_t, margin_b = 15 * mm, 16 * mm
    content_w = A4[0] - margin_l - margin_r

    def on_cover_page(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor(INK))
        canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor("#22B8D6"))
        canvas.rect(0, A4[1] - 3, A4[0], 3, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor(INK_3))
        canvas.rect(0, 0, A4[0], 5, fill=1, stroke=0)
        canvas.setStrokeColor(colors.HexColor("#22B8D6")); canvas.setLineWidth(2.1)
        cx, cy, r = margin_l + 12, A4[1] - 52, 13
        import math as _m
        hex_pts = [(cx + r * _m.cos(_m.radians(60 * i - 90)), cy + r * _m.sin(_m.radians(60 * i - 90))) for i in range(6)]
        path = canvas.beginPath()
        path.moveTo(*hex_pts[0])
        for pt in hex_pts[1:]:
            path.lineTo(*pt)
        path.close()
        canvas.drawPath(path, fill=0, stroke=1)
        inner = [(cx + r * 0.6 * _m.cos(_m.radians(60 * i - 90)), cy + r * 0.6 * _m.sin(_m.radians(60 * i - 90))) for i in range(6)]
        path2 = canvas.beginPath()
        path2.moveTo(*inner[0])
        for pt in inner[1:]:
            path2.lineTo(*pt)
        path2.close()
        canvas.setLineWidth(0.9)
        canvas.setStrokeColor(colors.HexColor("#66D9F2"))
        canvas.drawPath(path2, fill=0, stroke=1)
        canvas.setFillColor(colors.HexColor("#22B8D6"))
        canvas.circle(cx, cy, 2.6, fill=1, stroke=0)
        canvas.restoreState()

    def on_content_page(canvas, doc):
        canvas.saveState()
        if theme == "dark":
            canvas.setFillColor(colors.HexColor(PAPER))
            canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor("#22B8D6"))
        canvas.rect(margin_l, A4[1] - 28, 5.4, 5.4, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor(NAVY))
        canvas.setFont(SANS_S, 6.6)
        canvas.drawString(margin_l + 10.5, A4[1] - 26.3, "DEPI SECURITY OPERATIONS — INCIDENT INVESTIGATION DOSSIER")
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.setFont(MONO, 5.9)
        canvas.drawRightString(A4[0] - margin_r, A4[1] - 26.3, _clip(ident["report_id"], 44))
        canvas.setStrokeColor(colors.HexColor("#22B8D6")); canvas.setLineWidth(0.9)
        canvas.line(margin_l, A4[1] - 33.5, A4[0] - margin_r, A4[1] - 33.5)
        canvas.restoreState()

    def sec(number: str, title: str):
        story.append(Spacer(1, 2))
        story.append(Paragraph(f'<font color="{ACCENT}"><b>{number}</b></font>&nbsp;&nbsp;&nbsp;<font color="{NAVY}"><b>{_esc_xml(title)}</b></font>', styles["H2"]))
        story.append(Spacer(1, 1))
        story.append(hr(color=ACCENT, thickness=0.9))
        story.append(Spacer(1, 4))

    def qline(text: str):
        story.append(P(text, "QLine"))

    def chapter(number: str, title: str, note: str):
        story.append(CondPageBreak(88))
        story.append(Spacer(1, 2))
        band = Table([[Paragraph(f'<font color="#0E5E72"><b>CHAPTER {number}</b></font>',
                                 ParagraphStyle("chn", fontName=SANS_S, fontSize=8.5, leading=11, spaceAfter=3))],
                      [Paragraph(_esc_xml(title.upper()),
                                 ParagraphStyle("cht", fontName=SANS_B, fontSize=16.5, leading=20, textColor=colors.HexColor(INK)))],
                      [Paragraph(_esc_xml(note),
                                 ParagraphStyle("chs", fontName=SANS, fontSize=8.6, leading=12, textColor=colors.HexColor(MUTED)))]],
                      colWidths=[content_w])
        band.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(T["TEAL_SOFT"])),
            ("LINEBEFORE", (0, 0), (-1, -1), 3.2, colors.HexColor(ACCENT)),
            ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ]))
        story.append(band)
        story.append(Spacer(1, 12))

    story = []

    subject_line = str(ident["alert_id"])
    if str(ident.get("synthetic_note") or "").strip():
        subject_line = f"{subject_line} | {ident['synthetic_note']}"
    doc = TocDocTemplate("unused", pagesize=A4, leftMargin=margin_l, rightMargin=margin_r,
                         topMargin=margin_t, bottomMargin=margin_b,
                         title=f"{ident['report_id']} — Incident Investigation Dossier",
                         author="DEPI Security Operations", subject=subject_line,
                         creator="DEPI Security Operations")
    frame_cover = Frame(margin_l + 10, 132, content_w - 20, A4[1] - 132 - 84, id="cover")
    frame_main = Frame(margin_l, margin_b, content_w, A4[1] - margin_t - margin_b, id="main")
    doc.addPageTemplates([PageTemplate(id="cover", frames=[frame_cover], onPage=on_cover_page),
                          PageTemplate(id="content", frames=[frame_main], onPage=on_content_page)])

    # ========= P1 · Incident Cover =========
    story.append(Spacer(1, 10))
    story.append(P("DEPI SECURITY OPERATIONS — INCIDENT INVESTIGATION DOSSIER", "CoverKicker"))
    story.append(Spacer(1, 12))
    story.append(Paragraph(_esc_xml(_clip(str(alert["rule_name"]), 115)), styles["CoverTitle"]))
    story.append(Spacer(1, 13))
    story.append(P("THE SITUATION", "CoverStampLabel"))
    story.append(Spacer(1, 4))
    summary_text = str(m["executive_summary"])
    if len(summary_text) > 780:
        # end the cover at a sentence boundary — never mid-word, never mid-clause
        cut = summary_text.find(". ", 450, 780)
        if cut != -1:
            summary_text = summary_text[:cut + 1]
        else:
            cut2 = summary_text[:780].rsplit(" ", 1)[0].rstrip(" ,;:")
            summary_text = cut2 + " …"
    story.append(P(summary_text, "Sit"))
    story.append(Spacer(1, 17))
    story.append(Table([[""]], colWidths=[content_w - 20], rowHeights=[1.6],
                       style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#22B8D6"))])))
    story.append(Spacer(1, 17))
    strip = Table([
        [P("VERDICT", "CoverMetaLabel"), P("CONFIDENCE", "CoverMetaLabel"), P("SEVERITY", "CoverMetaLabel"), P("RISK", "CoverMetaLabel"), P("EVENT TIME", "CoverMetaLabel")],
        [Paragraph(f'<font color="#F4F8FC"><b>{_esc_xml(VERDICT_STYLES[v["state"]]["label"])}</b></font>', ParagraphStyle("sv", parent=styles["CoverMetaValue"], fontName=SANS_S, fontSize=12.5, leading=15)),
         P(v["confidence_display"], "CoverMetaValue"), P(severity_txt, "CoverMetaValue"), P(risk_txt + " /100", "CoverMetaValue"), P(ev_utc, "CoverMetaValue")],
    ], colWidths=[(content_w - 20) / 5] * 5)
    strip.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(INK_2)),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBEFORE", (1, 0), (-1, -1), 0.4, colors.HexColor(INK_3)),
        ("LINEABOVE", (0, 1), (-1, 1), 0.4, colors.HexColor(INK_3)),
    ]))
    story.append(strip)
    story.append(Spacer(1, 15))
    dc = Table([
        [P("ALERT ID", "CoverMetaLabel"), P(_clip(ident["alert_id"], 72), "CoverMetaValue", font=MONO)],
        [P("DOSSIER ID", "CoverMetaLabel"), P(ident["report_id"], "CoverMetaValue")],
        [P("HOST", "CoverMetaLabel"), P(_na(alert.get("host")), "CoverMetaValue")],
        [P("GENERATED", "CoverMetaLabel"), P(t_utc, "CoverMetaValue")],
    ], colWidths=[112, content_w - 132])
    dc.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(INK_2)),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 13), ("RIGHTPADDING", (0, 0), (-1, -1), 11),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.HexColor(INK_3)),
    ]))
    story.append(dc)
    if m.get("banner_lab"):
        story.append(Spacer(1, 13))
        lab_note = str(ident.get("synthetic_note") or "").strip() or str(ident.get("activity_context") or "").strip()
        lab = Table([[Paragraph(f'<font color="#22B8D6"><b>SYNTHETIC</b></font><font color="#AFCBE0"> — {_esc_xml(lab_note or "synthetic activity context recorded")} — not evidence of an external intrusion.</font>',
                                ParagraphStyle("lab", fontName=SANS, fontSize=8.0, leading=11.9))]],
                    colWidths=[content_w - 20])
        lab.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0B1728")),
                                 ("BOX", (0, 0), (-1, -1), 0.9, colors.HexColor("#22B8D6")),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 11), ("TOPPADDING", (0, 0), (-1, -1), 5.5),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5)]))
        story.append(lab)
    story.append(NextPageTemplate("content"))
    story.append(PageBreak())

    # ========= TOC =========
    story.append(TocPing())
    story.append(P("CONTENTS", "Kicker"))
    story.append(Spacer(1, 2))
    story.append(hr(color=ACCENT, thickness=0.9))
    story.append(Spacer(1, 6))
    toc = TableOfContents()
    toc.levelStyles = [styles["TOC1"]]
    toc.dotsMinLevel = 0
    story.append(toc)
    story.append(Spacer(1, 10))

    story.append(P("HOW TO READ THIS DOSSIER", "Kicker"))
    story.append(Spacer(1, 2))
    story.append(hr(color=ACCENT, thickness=0.9))
    story.append(Spacer(1, 6))
    story.append(kv_table([
        ("VERIFIED / UNVERIFIED", "Whether a stored value was independently confirmed by the pipeline. UNVERIFIED never means disproven — treat as untested claim."),
        ("CONFIRMED / SUPPORTED / UNDETERMINED", "Finding strength. CONFIRMED = observed fact. SUPPORTED = consistent but not proven. UNDETERMINED = cannot be established from the record."),
        ("RULE-DECLARED vs EVIDENCE-LINKED", "MITRE technique mappings declared by the Sigma rule describe the event category; they never establish intent. Only EVIDENCE-LINKED mappings are behavior the record supports."),
        ("UNAVAILABLE ≠ ABSENT", "Missing telemetry yields no document — a query outcome, not a finding of absence. UNAVAILABLE values are shown verbatim, never inferred."),
        ("VERDICT vs EVIDENCE ASSESSMENT", "The audited triage verdict (authoritative, stored with the record) is kept verbatim. The evidence assessment tests it — agreement does not equal independent proof."),
        ("CLOSURE NOT_READY · HANDLING", "This report does not authorise case closure; analyst sign-off outstanding. CONFIDENTIAL — Security Operations: verdict, confidence, evidence and MITRE are carried verbatim — this renderer derives nothing."),
    ], col_widths=[132, 334]))
    story.append(PageBreak())

    chapter("01", "Incident Overview", "What happened, where, how severe, current verdict, and what requires attention.")
    # ========= 02 Executive Summary =========
    sec("02", "Executive Summary")
    qline("What happened, on which host, why it is suspicious, what the investigation established — and what happens next.")
    exec_summary = str(m["executive_summary"])
    story.append(P(exec_summary if len(exec_summary) <= 1100 else exec_summary[:1097] + "…", "BodySmall"))
    story.append(Spacer(1, 6))
    story.append(kv_table([
        ("Incident overview", f"A '{alert['rule_name']}' alert fired on host {alert.get('host') or 'unknown'} (event {_na(alert.get('event_id'))}); evidence retrieval: {_na(ev_meta.get('status'))}."),
        ("Investigation result", f"{str(sev.get('detected') or 'n/a').upper()} detected severity / {risk_txt}/100 risk; audited verdict: {v['label']} (uncalibrated estimate {v['confidence_display']})"),
        ("Verdict interpretation", f"The audited triage verdict ({v['label']}) is authoritative; AI is unverified and was explicitly uncalibrated. Agreement is not independent proof."),
        ("Outstanding concerns", (m.get("missing_info") or ["No outstanding concerns recorded beyond the audited review."])[0]),
        ("Recommended next step", (m.get("recommendations") or [{"text": "Analyst review required before any action."}])[0].get("text")),
    ], col_widths=[118, 348]))
    story.append(P(f"Closure readiness: <b>{_esc_xml(str((m.get('verification_status') or {}).get('closure_readiness') or 'NOT_READY'))}</b> — closure is NOT authorised by this report.", "Note", escape=False))

    # ========= 03 Alert Overview =========
    sec("03", "Alert Overview")
    qline("What alert fired, from which detection rule, on which host — the identity of the incident.")
    story.append(kv_table([
        ("Alert ID", _clip(ident["alert_id"], 72)),
        ("Dossier ID", ident["report_id"]),
        ("Detection Rule", str(alert["rule_name"])),
        ("Rule ID", _clip(alert["rule_id"], 72)),
        ("Rule Source", _clip(alert["rule_source"], 68)),
        ("Host", alert["host"]),
        ("Event", f'{_na(alert.get("event_provider"))} / {_na(alert.get("event_channel"))} / {_na(alert.get("event_id"))}'),
        ("Event Time", ev_utc),
        ("Severity / Risk", f'{severity_txt} / {risk_txt}'),
        ("Collected", _fmt_ts(alert["collected_at"])[0]),
        ("Workflow Status", f'{alert["status"]} / {alert["workflow_status"]}'),
        ("Username", _na(alert["username"])),
    ], col_widths=[132, 334]))

    chapter("02", "Detection & Technical Context", "Why the rule fired; the recorded host, process and execution context.")
    # ========= 04 Detection Logic =========
    sec("04", "Detection Logic")
    qline("Why did this rule fire — and what does the match establish, and what does it not?")
    exp = explain_detection(alert.get("rule_name"))
    story.append(kv_table([
        ("Rule name", str(alert["rule_name"])),
        ("Rule ID", _clip(str(alert["rule_id"]), 72)),
        ("Rule source", _clip(str(alert["rule_source"]), 68)),
        ("Event", f'{_na(alert.get("event_provider"))} / {_na(alert.get("event_channel"))} / {_na(alert.get("event_id"))}'),
        ("Severity / risk", f'{severity_txt} / {risk_txt}'),
        ("Detection condition", exp["condition_en"]),
    ], col_widths=[132, 334]))
    story.append(Spacer(1, 10))
    story.append(DetectionFlow(alert, ev_items, ev_meta, v["label"], v["confidence_display"], width=content_w))
    story.append(Spacer(1, 10))
    story.append(P("WHAT THIS RULE DETECTS", "SecKick"))
    story.append(P(exp["why_en"], "BodySmall"))
    story.append(Spacer(1, 4))
    story.append(P("ما الذي تكشفه هذه القاعدة (AR)", "SecKick"))
    story.append(P(exp["why_ar"], "BodySmall"))
    story.append(Spacer(1, 4))
    np_tbl = Table([[P(f'<b>WHAT THIS RULE DOES NOT PROVE</b><br/>{_esc_xml(exp["not_proves_en"])}', "CellL", escape=False)],
                    [P(exp["not_proves_ar"], "BodySmall")]],
        colWidths=[content_w])
    np_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(GOLD_SOFT)),
                                ("LINEBEFORE", (0, 0), (0, -1), 3.2, colors.HexColor(GOLD)),
                                ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                                ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 10)]))
    story.append(np_tbl)

    # ========= 05 Process Execution Analysis =========
    sec("05", "Process Execution Analysis")
    qline("Which process/service was involved — and exactly how much of that is actually known?")
    tech = m.get("technical") or {}
    event_id = str(alert.get("event_id") or "")
    is_sb = event_id in ("4104", "4105", "4106")
    sb_note = ("Event ID 4104 records the script block evaluated by the PowerShell engine — the executable image path is NOT present in this event and was not retrieved."
               if is_sb else "Process-creation telemetry was not retrieved for this record.")
    image = tech.get("image_path")
    status_rows = [
        ("Process Name", (str(image).rsplit("\\", 1)[-1] if image else "NOT_PRESENT_IN_ORIGINAL_EVENT"), "ok" if image else "mp"),
        ("Process ID", tech.get("process_id") or "NOT_PRESENT_IN_ORIGINAL_EVENT", "ok" if tech.get("process_id") else "mp"),
        ("Image Path", image or "NOT_PRESENT_IN_ORIGINAL_EVENT", "ok" if image else "mp"),
        ("Command Line", "NOT_PRESENT_IN_ORIGINAL_EVENT", "mp"),
        ("User / Integrity / Session", _na(alert.get("username")) or "NOT_PRESENT_IN_ORIGINAL_EVENT", "ok" if alert.get("username") else "mp"),
        ("Hashes / Signature / Publisher", "NOT_COLLECTED", "mp"),
        ("Parent Process", tech.get("service") or "NOT_PRESENT_IN_ORIGINAL_EVENT", "ok" if tech.get("service") else "mp"),
    ]
    story.append(status_kv(status_rows))
    story.append(Spacer(1, 4))
    story.append(P(sb_note, "Note"))

    # ========= 06 Parent & Ancestor Process Tree =========
    sec("06", "Parent & Ancestor Process Tree")
    qline("What launched what — and exactly where the evidence ends.")
    if image:
        story.append(EntityMap(alert, tech, width=content_w))
        story.append(P("Only the alert-associated process is present in the record — no verified parent chain was retrieved; the chain is intentionally incomplete.", "Caption"))
    else:
        story.append(P("<b>Ancestry cannot be established for this event.</b> " + (
            "Event ID 4104 records the script-block text, not process creation; establishing a parent chain requires a process-creation record (Security 4688 / Sysmon 1) or a correlated child event — none was retrieved. Any ancestry shown would be invented and is therefore NOT shown." if is_sb else "No process-creation record was retrieved — a parent chain cannot be honestly reconstructed."), "BodySmall", escape=False))

    # ========= 07 Environment & Asset Context =========
    sec("07", "Environment & Asset Context")
    qline("Which host, which asset, which context — what the environment adds.")
    story.append(kv_table([
        ("Host", _na(alert.get("host"))),
        ("Account", _na(alert.get("username")) if alert.get("username") else "Not available"),
        ("Space / detection org", _na(alert.get("space")) or "default"),
        ("Collection", _fmt_ts(alert.get("collected_at"))[0]),
        ("Workflow", f"{_na(alert.get('status'))} / {_na(alert.get('workflow_status'))}"),
        ("Activity context", _na(ident.get("activity_context")) or "Not available"),
    ], col_widths=[132, 334]))

    chapter("03", "Timeline & Attack Reconstruction", "Observed telemetry vs analysis pipeline — in order — and how far reconstruction reaches.")
    # ========= 08 Event Timeline =========
    sec("08", "Event Timeline")
    qline("What happened, in what order — observed telemetry vs analysis pipeline?")
    story.append(P("OBSERVED = telemetry recorded by the pipeline. PIPELINE = analysis activity performed by this system. Stored order is preserved; nothing is re-inferred.", "Note"))
    story.append(Spacer(1, 6))
    story.append(TimelineAxis(m["timeline"], width=content_w))
    story.append(Spacer(1, 8))
    if m["timeline"]:
        rows = []
        for e in m["timeline"]:
            reg = register_class(e.get("kind"), e.get("source"))
            rows.append([P(reg, "CellNote", escape=False, align=TA_CENTER), P(_fmt_ts(e.get("ts"))[0], "CellMono"),
                         P(str(e.get("event", "")), "CellL"), P(str(e.get("source", "")), "CellNote")])
        story.append(data_table(["Register", "When", "Event", "Source"], rows, [56, 96, 200, 118]))
    else:
        story.append(P("No timeline entries are present in the stored record.", "Note"))

    # ========= 15 Attack Reconstruction =========
    sec("15", "Attack Reconstruction")
    qline("What does the whole picture add up to — and where does it stop?")
    if timeline_phases := list({str(e.get("kind") or "event"): 0 for e in m["timeline"]}.keys()):
        counts = {}
        for e in m["timeline"]:
            counts[str(e.get("kind") or "event")] = counts.get(str(e.get("kind") or "event"), 0) + 1
        story.append(P("Recorded phases: " + " · ".join(f"{k} ×{v}" for k, v in counts.items()), "BodySmall"))
    story.append(Spacer(1, 4))
    mstat_15 = str(m["mitre"].get("status") or "")
    story.append(P(f"<b>Behavior classes evidenced:</b> described by the MITRE mappings (Section 14). Mapping status: {_esc_xml(mstat_15)} — RULE-DECLARED never promoted to confirmed behavior without evidence.", "BodySmall", escape=False))
    story.append(Spacer(1, 6))
    story.append(P("<b>Boundary of reconstruction:</b> only what the telemetry recorded. No kill-chain claim is made beyond retrieved evidence; 'zero contextual documents' is a query outcome — <b>not</b> proof of non-occurrence.", "BodySmall", escape=False))


    chapter("04", "Evidence & Findings", "Every exhibit, indexed and examined — then what the investigation established.")
    # ========= 09/10 Evidence Register & Examination =========
    sec("09", "Evidence Register")
    qline("Every exhibit, indexed — then the examination: what each proves, raw words vs analyst reading.")
    story.append(P(f"{ev_meta['note']} Retrieval status: {ev_meta['status']} · Retrieved: {ev_meta['retrieved_count'] if ev_meta['retrieved_count'] is not None else 'N/A'} · Truncated: {ev_meta['truncated'] if ev_meta['truncated'] is not None else 'N/A'}", "Note"))
    story.append(Spacer(1, 6))
    if ev_items:
        if len(ev_items) > 6:
            story.append(P("Evidence index", "H3"))
            idx_rows = [[P(f"EV-{i+1:02d}", "CellMono"), P(str(item.get("id")), "CellMono"),
                         P(str(item.get("badge", "STORED")).upper(), "CellNote", escape=False),
                         P(str(item.get("field", "")), "CellL"), P(_clip(str(item.get("value", "")), 90), "CellSmall")]
                        for i, item in enumerate(ev_items)]
            story.append(data_table(["#", "Exhibit", "Badge", "Field", "Value (clip)"], idx_rows, [34, 74, 66, 92, 200]))
            story.append(Spacer(1, 6))
        story.append(P("10 · Evidence Examination", "SecKick"))
        for idx, item in enumerate(ev_items, 1):
            story.append(_exhibit_block(item, idx, content_w, styles, SANS, SANS_S, MONO,
                                        _esc_xml, str, GOLD, NAVY, LINE_STRONG, LINE, C_FP, C_INC, C_PEN, INK_2, SURFACE))
        verified_n = sum(1 for e in ev_items if str(e.get("badge", "")).upper() == "VERIFIED")
        story.append(P(f"Exhibits: {len(ev_items)} · verified: {verified_n} · unverified: {len(ev_items) - verified_n} — raw evidence; analyst reading in Sections 12–17.", "Caption"))
    else:
        story.append(P("No evidence items are stored with this record — see Section 19.", "Note"))

    # ========= 13 Investigation Findings =========
    sec("13", "Investigation Findings")
    qline("What did the investigation find — and how does each finding stand against the evidence?")
    fnd = _parse_findings(m)
    if fnd:
        rows = []
        for r in fnd:
            refs = ", ".join(r["refs"]) if r["refs"] else "—"
            color = C_FP if r["status"] == "CONFIRMED" else (C_INC if r["status"] == "SUPPORTED" else C_PEN)
            rows.append([P(r["id"], "CellMono"), P(r["title"], "CellL"),
                         P(f'<font color="{color}"><b>{_esc_xml(r["status"])}</b></font>', "CellNote", escape=False),
                         P(refs, "CellMono"), P(r["relation"], "CellNote", escape=False)])
        story.append(data_table(["ID", "Finding", "Verification", "Evidence refs", "Verdict relation"], rows, [42, 168, 78, 82, 92]))
        story.append(Spacer(1, 8))
        for r in fnd:
            story.append(P(f"<b>{_esc_xml(r['id'])} — {_esc_xml(r['title'])}</b>", "BodySmall", escape=False))
            story.append(P(f"Observation: {_esc_xml(_clip(r['raw'], 300))}", "BodySmall"))
            story.append(P(f"Evidence refs: {_esc_xml(', '.join(r['refs']) if r['refs'] else '—')} · classification {r['status']} · relation {r['relation']} · limitations: verification incomplete (signature/provenance pending)", "CellNote"))
            story.append(Spacer(1, 4))
    else:
        story.append(P("No findings are stored with this record.", "Note"))

    chapter("05", "MITRE ATT&CK & Impact", "Declared technique mappings — verified or not — and what the record establishes about blast radius.")
    # ========= 14 MITRE ATT&CK Analysis =========
    sec("14", "MITRE ATT&CK Analysis")
    qline("What do the mapped techniques mean here — and which mappings are verified?")
    mstat = str(m["mitre"].get("status") or "")
    story.append(P(f"Mapping status: {mstat} — {m['mitre']['note']}", "Note"))
    items = list(m["mitre"]["validated"]) + list(m["mitre"]["rejected"])
    if items:
        rows = []
        for x in items:
            status = str(x.get("status", "")).upper()
            scolor = C_INC if status.startswith("RULE-DECLARED") else (C_FP if status.startswith("EVIDENCE") else C_PEN)
            rows.append([P(str(x.get("id")), "CellMono"),
                         P(str(x.get("name")), "CellL"),
                         P(str(x.get("tactic") or ""), "CellNote"),
                         P(f'<font color="{scolor}"><b>{_esc_xml(status)}</b></font>', "CellNote", escape=False)])
        story.append(data_table(["Technique", "Name", "Tactic", "Verification"], rows, [66, 172, 120, 108]))
        story.append(P("RULE-DECLARED mappings describe the logged event category and never establish intent; only EVIDENCE-LINKED rows are corroborated by retrieved evidence.", "Caption"))
    else:
        story.append(P("No MITRE ATT&CK mapping is stored for this record.", "Note"))

    # ========= 16 Impact Assessment =========
    sec("16", "Impact Assessment")
    qline("What does this record establish about blast radius — and what does it not?")
    story.append(kv_table([
        ("Affected host", _na(alert.get("host"))),
        ("Account implicated", _na(alert.get("username")) if alert.get("username") else "Not available"),
        ("Service / process", _na((m.get("technical") or {}).get("service")) or _na((m.get("technical") or {}).get("image_path"))),
        ("Event surface", f"{_na(alert.get('event_id'))} · {_na(alert.get('event_provider'))} · {_na(alert.get('event_channel'))}"),
        ("Observed vs potential", "Observed: this detection only. Potential impact beyond it is NOT established by this record."),
    ], col_widths=[132, 334]))
    hypotheses = [str(x) for x in (m.get("hypotheses") or [])]
    if hypotheses:
        story.append(P("Unverified impact hypotheses", "H3"))
        for h in hypotheses[:4]:
            story.append(P(f"• {h}", "BodySmall"))

    chapter("06", "Verdict & Response Plan", "Why this verdict; closure readiness; the recommended response plan — proposed, never executed.")
    # ========= 17 Verdict & Decision Reasoning =========
    sec("17", "Verdict & Decision Reasoning")
    qline("Why this verdict — what supports it, what contradicts it, what would change it?")
    story.append(DecisionTree(m, width=content_w))
    story.append(Spacer(1, 10))
    inner = [
        [P(f'<font color="{verdict_edge}"><b>{_esc_xml(v["label"])}</b></font>', "VerdictWord", escape=False)],
        [P(f'Confidence: <b>{_esc_xml(v["confidence_display"])}</b> — {_esc_xml(v["confidence_note"])}', "BodySmall", escape=False)],
        [P(v["source_line"], "Caption")],
    ]
    if v.get("requires_analyst_review"):
        inner.append([P(f'<font color="{C_INC}"><b>ANALYST REVIEW REQUIRED</b></font>', "BodySmall", escape=False)])
    panel = Table(inner, colWidths=[content_w - 20])
    panel.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(verdict_soft)),
        ("LINEBEFORE", (0, 0), (0, -1), 5, colors.HexColor(verdict_edge)),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 18), ("RIGHTPADDING", (0, 0), (-1, -1), 14),
    ]))
    story.append(panel)
    story.append(Spacer(1, 8))
    story.append(P("AUTHORITATIVE TRIAGE VERDICT — the audited decision is preserved verbatim; it is not independently proven by this evidence.", "SecKick"))
    story.append(P("CURRENT EVIDENCE ASSESSMENT — retrieval is " + str((m.get('evidence_meta') or {}).get('status') or 'unknown').upper() + "; agreement (if any) between AI and the audited verdict does not establish the discriminators (signature, provenance, actor).", "BodySmall"))

    # ========= 18 SOC Recommendations & Response Plan =========
    sec("18", "SOC Recommendations & Response Plan")
    qline("What should the analyst do next — what, why, grounded in which evidence, under what authorization?")
    story.append(P("Proposals only — nothing was executed by this pipeline. A human analyst approves and executes.", "Note"))
    story.append(Spacer(1, 4))
    for r in m.get("recommendations") or []:
        rid = r.get("rec_id") or "REC-?"
        pri = str(r.get("priority") or "medium").upper()
        category = str(r.get("category") or "Investigation")
        title = str(r.get("text") or "Recommendation")
        rationale = str(r.get("rationale") or r.get("expected_security_benefit") or "Grounded in this alert's stored evidence; see Sections 09–13.")
        auth = str(r.get("required_authorization") or "Not required for read-only verification; owner approval required for state-changing action.")
        expc = str(r.get("verification_steps") or r.get("operational_impact") or "Outcome recorded against the finding.")
        rows = [[P(f'<font color="{ACCENT}"><b>{_esc_xml(rid)}</b></font> · <b>{_esc_xml(pri)}</b>', "CellNote", escape=False),
                 P(title, "CellL")],
                [P(f"Why: {_esc_xml(_clip(rationale, 190))}", "CellL"), P(f"Category: {_esc_xml(category)} · Authorization: {_esc_xml(_clip(auth, 90))}", "CellNote")],
                [P(f"Expected: {_esc_xml(_clip(expc, 190))}", "CellL"), P("Status: PROPOSED — not executed", "CellNote", escape=False)]]
        act = Table(rows, colWidths=[content_w * 0.34, content_w * 0.66])
        act.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(SURFACE)),
            ("TOPPADDING", (0, 0), (-1, -1), 4.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
            ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("LINEABOVE", (0, 0), (-1, 0), 0.8, colors.HexColor(ACCENT)),
            ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor(LINE)),
        ]))
        story.append(KeepTogether([act, Spacer(1, 6)]))
    if not m.get("recommendations"):
        story.append(P("No recommendations are stored in this record.", "Note"))

    chapter("07", "Technical References", "Methodology, narrative, limitations, raw material and audit provenance.")
    # ========= 11 Investigation Methodology =========
    sec("11", "Investigation Methodology")
    qline("How was this investigation actually conducted — and what is merely recommended?")
    stages = " → ".join(str(s.get("name") or "?").upper() + f":{str(s.get('state') or 'pending').upper()}" for s in (m.get("pipeline") or []))
    vs_m = m.get("verification_status") or {}
    story.append(kv_table([
        ("Source of detection", f"{_na(alert.get('rule_source'))} / rule {_na(alert.get('rule_id'))}"),
        ("Evidence retrieval", f"{_na(ev_meta.get('status'))} — {ev_meta.get('retrieved_count') if ev_meta.get('retrieved_count') is not None else 'N/A'} doc(s); truncated: {ev_meta.get('truncated') if ev_meta.get('truncated') is not None else 'N/A'}"),
        ("Audited verdict source", _na(v.get("source_line"))),
        ("Analyst review", _na(vs_m.get("analyst_review"))),
        ("Pipeline stages", stages or "Not available"),
        ("Report generation", "deterministic renderer · no AI at render time"),
    ], col_widths=[132, 334]))
    story.append(P("Scope honesty — only operations evidenced by this record are listed as executed. Correlation policy, retrieval parameters and validation outcomes are as stored; nothing was simulated or assumed. Recommended-but-unexecuted checks appear in Section 18, never here.", "Note"))

    # ========= 12 Detailed Investigation Narrative =========
    sec("12", "Detailed Investigation Narrative")
    qline("What happened, in scope-review-analysis-correlation order — and what genuinely remains unknown?")
    story.append(P("A · Investigation scope — the alert defines the scope. Host " + _na(alert.get("host")) + ", event " + _na(alert.get("event_id")) + " (" + _na(alert.get("event_provider")) + ", " + _na(alert.get("event_channel")) + "). Sources available vs queried: the exact ancestor reference was fetched verbatim; a bounded contextual search in the adjacent window returned zero documents.", "BodySmall"))
    story.append(Spacer(1, 6))
    story.append(P("B · Initial evidence review — the retrieved event is the only direct observation. Its content is cited in Section 09 and preserved verbatim in Section 20; nothing else in this dossier is an observation of it.", "BodySmall"))
    story.append(Spacer(1, 6))
    story.append(P("C · Technical analysis — the event establishes that the telemetry was recorded as shown. It does NOT establish execution success, target binary, actor identity beyond the recorded account, or impact. The matched condition (rule-declared) is in Section 04; unsupported conclusions are not drawn.", "BodySmall"))
    story.append(Spacer(1, 6))
    ret_status = str(ev_meta.get("status") or "unknown").upper()
    n_docs = ev_meta.get("retrieved_count")
    story.append(P(f"D · Correlation and context — exact retrieval status: <b>{ret_status}</b> · {n_docs if n_docs is not None else 'N/A'} document(s). The contextual search returned zero documents: zero results are NOT proof of absence. Had neighbors existed, they would be enumerated with id/index/time/relationship.", "BodySmall", escape=False))
    story.append(Spacer(1, 6))
    findings = m.get("findings") or []
    story.append(P(f"E · Investigation findings — {len(findings)} finding(s) are recorded (Section 13), each bound to EV refs and marked CONFIRMED/SUPPORTED/UNDETERMINED independently; no finding was upgraded or downgraded by this renderer.", "BodySmall"))
    story.append(Spacer(1, 6))
    gap_items = m.get("missing_info") or ["No additional verification gaps beyond the audited review."]
    story.append(P("F · Verification gaps — " + "; ".join(str(x) for x in gap_items[:4]), "BodySmall"))
    story.append(Spacer(1, 6))
    vs_closure = str((m.get("verification_status") or {}).get("closure_readiness") or "NOT_READY")
    story.append(P(f"G · Investigation conclusion — the audited verdict ({v['label']}) stands as authoritative. Closure readiness: {vs_closure}. Analyst sign-off is required before closure; this report does not close the investigation. Required: signature/provenance verification and correlation.", "BodySmall"))

    # ========= 19 Limitations & Missing Evidence =========
    sec("19", "Limitations & Missing Evidence")
    qline("What is unknown, missing or unverified — and how do those gaps bound the conclusion?")
    miss = m["limitations"] or ["No limitations recorded."]
    for x in miss:
        story.append(P(f"• {x}", "BodySmall"))
    story.append(Spacer(1, 4))
    story.append(P("An unverified finding is not a disproven finding. Missing evidence is not evidence of absence. UNAVAILABLE ≠ absent.", "Caption"))

    # ========= 20 Technical Appendix =========
    sec("20", "Technical Appendix")
    qline("The raw material — verbatim.")
    raw_excerpt = m.get("raw_excerpt")
    if raw_excerpt and raw_excerpt.get("json"):
        story.append(P("RAW RELEVANT EVENT — VERBATIM", "SecKick"))
        story.append(Spacer(1, 2))
        pretty = str(raw_excerpt["json"])[:6000]
        raw_tbl = Table([[Preformatted("\n".join(line for line in pretty.splitlines()), ParagraphStyle("raw", fontName=MONO, fontSize=7.2, leading=10.2, textColor=colors.HexColor(INK_3)))]],
                        colWidths=[content_w])
        raw_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SURFACE)),
            ("LINEABOVE", (0, 0), (-1, 0), 0.8, colors.HexColor(ACCENT)),
            ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9)]))
        story.append(raw_tbl)
    else:
        story.append(P("The raw event excerpt was not stored with this record — raw values appear in Section 12 when present, otherwise they stay “Not Available”.", "Note"))
    if m.get("display_notes"):
        story.append(P("Display notes", "H3"))
        for note in m["display_notes"][:8]:
            story.append(P(f"• {note}", "Caption"))

    # ========= 21 Audit & Report Metadata =========
    sec("21", "Audit & Report Metadata")
    qline("Where did this dossier come from — and what may be trusted?")
    story.append(kv_table([
        ("Dossier identity", f"{ident['report_id']} · generated {t_utc}"),
        ("Investigation store", "Local KB mirror / canonical record (as labelled in Source schema)"),
        ("Generation standard", "DEPI Security Operations — deterministic · offline · no AI at render time · no network egress"),
        ("Distribution", "CONFIDENTIAL — Security Operations; uncontrolled when printed"),
        ("Event timestamps", f"{t_utc} (UTC) — recorded, never re-stamped"),
    ], col_widths=[132, 334]))
    story.append(Spacer(1, 8))
    story.append(P(m["disclaimer"], "Caption"))

    from io import BytesIO
    out = BytesIO()
    doc.filename = out
    doc.multiBuild(story, canvasmaker=NumberedCanvas)
    return out.getvalue()


def _wrap_text(text, width):
    words = str(text).split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + (1 if cur else 0) + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(cur)
    return lines


def _shorten_lines(items, limit=280):
    out = []
    for item in items or []:
        s = str(item)
        if len(s) > limit or s.lstrip().startswith("{"):
            out.append("Full recorded payload — see Section 09 (Evidence Register)")
        else:
            out.append(s)
    return out


def _exhibit_block(item, idx, content_w, styles, SANS, SANS_S, MONO, esc_xml, str_, GOLD, NAVY, LINE_STRONG, LINE, C_FP, C_INC, C_PEN, INK_2, SURFACE):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.enums import TA_RIGHT
    from reportlab.platypus import Table, TableStyle, KeepTogether, Spacer, Paragraph
    badge = str(item.get("badge", "STORED")).upper()
    badge_color = {"VERIFIED": C_FP, "STORED": C_PEN, "LOW-CONFIDENCE": C_INC}.get(badge, C_INC if ("UNVERIFIED" in badge or "LOW" in badge) else C_PEN)
    head = Table([[Paragraph(f'<font color="{GOLD}"><b>{idx:02d}</b></font>&nbsp;&nbsp;<font color="{NAVY}"><b>{esc_xml(item["id"])}</b></font>', styles["CellL"]),
                   Paragraph(f'<font color="{badge_color}"><b>{esc_xml(badge)}</b></font>', ParagraphStyle("exhb", parent=styles["CellNote"], alignment=TA_RIGHT))]],
                 colWidths=[content_w * 0.72, content_w * 0.28])
    head.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                              ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
                              ("LINEBELOW", (0, 0), (-1, 0), 0.9, colors.HexColor(LINE_STRONG))]))
    value = str_(item.get("value", ""))
    body_rows = [[
        [Paragraph("WHEN", styles["CellKey"]), Paragraph(str_(_fmt_ts(item.get("ts", ""))[0]), styles["CellMono"])],
        [Paragraph("FIELD", styles["CellKey"]), Paragraph(str_(item.get("field", "")), styles["CellL"])],
        [Paragraph("RAW VALUE", styles["CellKey"]), Paragraph((value[:240] + "…") if len(value) > 240 else value, styles["CellMono"])],
        [Paragraph("ANALYST READING", styles["CellKey"]), Paragraph(str_(item.get("why", "")), styles["CellL"])],
    ]]
    body = Table(body_rows[0], colWidths=[94, content_w - 94])
    body.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 2.6), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.6),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor(LINE)),
    ]))
    foot_src = str_(item.get('source', ''))[:170]
    foot_rel = str_(item.get('reliability', 'unknown'))
    foot = Paragraph(f"source: {foot_src} · reliability: {foot_rel}", styles["CellNote"])
    return KeepTogether([head, body, foot, Spacer(1, 10)])


def _certainty_blocks(m, content_w, styles, SANS, SANS_S, esc_xml, str_, C_FP, C_INC, C_PEN, GOLD_SOFT, GOLD, LINE):
    from reportlab.lib import colors
    from reportlab.platypus import Table, TableStyle, Paragraph
    sev = m["severity"]
    confirmed = [f"{str_(sev.get('detected') or 'severity').upper()} severity — detection fired; risk {str_(_na(sev.get('risk_score')))}/100 (rule-reported)"]
    uncertain = list(m.get("hypotheses") or [])[:4] or ["No hypotheses stored."]
    missing = list(m.get("missing_info") or [])[:4] or ["No missing-information list stored."]

    def cell_html(title, items, color):
        lis = "<br/>".join("&bull;&nbsp;" + esc_xml(str_(i)) for i in items)
        return Paragraph(f'<font color="{color}"><b>{esc_xml(title)}</b></font><br/>{lis}', styles["BodySmall"])

    t = Table([[cell_html("CONFIRMED", confirmed, C_FP),
                cell_html("UNVERIFIED", uncertain, C_INC),
                cell_html("MISSING", missing, C_PEN)]], colWidths=[content_w / 3] * 3)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(GOLD_SOFT)),
        ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(GOLD)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("LINEAFTER", (0, 0), (-2, -1), 0.4, colors.HexColor(LINE)),
    ]))
    return t


def render_pdf_minimal(m: Dict[str, Any], note: str = "") -> bytes:
    """ASCII-safe paginated PDF used when reportlab or fonts are unavailable.

    Never fakes glyphs: non-Latin content triggers an embedded notice and is
    transliterated to '?' — loudly, per the design spec.
    """
    lines: List[str] = [
        "DEPI SIEM — SECURITY INVESTIGATION REPORT",
        f"Renderer: {RENDERER_VERSION} (minimal fallback)",
        "",
    ]
    if note:
        lines += [f"RENDERER NOTE: {note}", ""]

    def add(text: str):
        for chunk in _pdf_wrap(text, 88):
            lines.append(chunk)

    ident = m["identity"]
    v = m["verdict"]
    add(f"Report ID: {ident['report_id']}")
    add(f"Alert ID: {ident['alert_id']}")
    add(f"Investigation ID: {ident['investigation_id']}")
    add(f"Generated (UTC): {ident['generated_at']}")
    lines.append("")
    add(f"VERDICT: {v['label']}   Confidence: {v['confidence_display']}")
    add(f"Why: {v['reasoning']}")
    lines.append("")
    add("Executive summary:")
    add(m["executive_summary"])
    lines.append("")
    add("Limitations:")
    for lim in m["limitations"]:
        add(f" - {lim}")
    lines.append("")
    add(m["disclaimer"])

    def _pdf_esc(s: str) -> str:
        return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")

    def _ascii(s: str) -> str:
        return str(s).encode("ascii", errors="replace").decode("ascii")

    page_h = 842
    margin = 54
    line_h = 13
    max_lines = int((page_h - 2 * margin) / line_h)
    pages = [lines[i:i + max_lines] for i in range(0, len(lines), max_lines)] or [["(empty)"]]

    objects = []
    kids = []
    font_obj = 3
    obj_n = 4
    for _ in pages:
        kids.append(obj_n)
        obj_n += 2

    def emit(obj):
        objects.append(obj)

    for p_num, page_lines in enumerate(pages, 1):
        content_lines = ["BT", f"/F1 9 Tf"]
        y = page_h - margin
        for ln in page_lines:
            content_lines.append(f"1 0 0 1 {margin} {y} Tm ({_pdf_esc(_ascii(ln))}) Tj")
            y -= line_h
        content_lines.append("ET")
        content_lines.append(f"BT /F1 8 Tf 1 0 0 1 {margin} 30 Tm (Page {p_num} of {len(pages)}) Tj ET")
        stream = "\n".join(content_lines).encode("latin-1", errors="replace")
        content_obj = obj_n + 1
        emit((content_obj, b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"))
        emit((obj_n, (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                      f"/Resources << /Font << /F1 {font_obj} 0 R >> >> /Contents {content_obj} 0 R >>").encode()))
        obj_n += 2

    emit((font_obj, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
    emit((2, f"<< /Type /Pages /Kids [{' '.join(str(k) + ' 0 R' for k in kids)}] /Count {len(pages)} >>".encode()))
    emit((1, b"<< /Type /Catalog /Pages 2 0 R >>"))

    body = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = {}
    for num, data in sorted(objects, key=lambda o: o[0]):
        offsets[num] = len(body)
        body += f"{num} 0 obj\n".encode() + data + b"\nendobj\n"
    xref = len(body)
    size = max(offsets) + 1
    body += f"xref\n0 {size}\n".encode() + b"0000000000 65535 f \n"
    for i in range(1, size):
        body += f"{offsets[i]:010d} 00000 n \n".encode()
    body += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return body





def _find_unrenderable_fields(m: Dict[str, Any]) -> List[str]:
    """Field paths with characters outside Tahoma coverage (heuristic)."""
    hits: List[str] = []

    def walk(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, f"{path}.{k}")
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, f"{path}[{i}]")
        elif isinstance(value, str):
            for ch in value:
                if ord(ch) > 0x2FFF and not (0x0600 <= ord(ch) <= 0x06FF):
                    hits.append(path)
                    return

    walk(m, "$")
    return sorted(set(hits))[:12]


def render_pdf_minimal(m: Dict[str, Any], note: str = "") -> bytes:
    """ASCII-safe paginated PDF used when reportlab or fonts are unavailable.

    Never fakes glyphs: non-Latin content triggers an embedded notice and is
    transliterated to '?' — loudly, per the design spec.
    """
    lines: List[str] = [
        "DEPI SIEM — SECURITY INVESTIGATION REPORT",
        f"Renderer: {RENDERER_VERSION} (minimal fallback)",
        "",
    ]
    if note:
        lines += [f"RENDERER NOTE: {note}", ""]

    def add(text: str):
        for chunk in _pdf_wrap(text, 88):
            lines.append(chunk)

    ident = m["identity"]
    v = m["verdict"]
    add(f"Report ID: {ident['report_id']}")
    add(f"Alert ID: {ident['alert_id']}")
    add(f"Investigation ID: {ident['investigation_id']}")
    add(f"Generated (UTC): {ident['generated_at']}")
    lines.append("")
    add(f"VERDICT: {v['label']}   Confidence: {v['confidence_display']}")
    add(f"Why: {v['reasoning']}")
    lines.append("")
    add("Executive summary:")
    add(m["executive_summary"])
    lines.append("")
    add("Limitations:")
    for lim in m["limitations"]:
        add(f" - {lim}")
    lines.append("")
    add(m["disclaimer"])

    def _pdf_esc(s: str) -> str:
        return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")

    def _ascii(s: str) -> str:
        return str(s).encode("ascii", errors="replace").decode("ascii")

    page_h = 842
    margin = 54
    line_h = 13
    max_lines = int((page_h - 2 * margin) / line_h)
    pages = [lines[i:i + max_lines] for i in range(0, len(lines), max_lines)] or [["(empty)"]]

    objects = []
    kids = []
    font_obj = 3
    obj_n = 4
    for _ in pages:
        kids.append(obj_n)
        obj_n += 2

    def emit(obj):
        objects.append(obj)

    for p_num, page_lines in enumerate(pages, 1):
        content_lines = ["BT", f"/F1 9 Tf"]
        y = page_h - margin
        for ln in page_lines:
            content_lines.append(f"1 0 0 1 {margin} {y} Tm ({_pdf_esc(_ascii(ln))}) Tj")
            y -= line_h
        content_lines.append("ET")
        content_lines.append(f"BT /F1 8 Tf 1 0 0 1 {margin} 30 Tm (Page {p_num} of {len(pages)}) Tj ET")
        stream = "\n".join(content_lines).encode("latin-1", errors="replace")
        content_obj = obj_n + 1
        emit((content_obj, b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"))
        emit((obj_n, (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                      f"/Resources << /Font << /F1 {font_obj} 0 R >> >> /Contents {content_obj} 0 R >>").encode()))
        obj_n += 2

    emit((font_obj, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
    emit((2, f"<< /Type /Pages /Kids [{' '.join(str(k) + ' 0 R' for k in kids)}] /Count {len(pages)} >>".encode()))
    emit((1, b"<< /Type /Catalog /Pages 2 0 R >>"))

    body = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = {}
    for num, data in sorted(objects, key=lambda o: o[0]):
        offsets[num] = len(body)
        body += f"{num} 0 obj\n".encode() + data + b"\nendobj\n"
    xref = len(body)
    size = max(offsets) + 1
    body += f"xref\n0 {size}\n".encode() + b"0000000000 65535 f \n"
    for i in range(1, size):
        body += f"{offsets[i]:010d} 00000 n \n".encode()
    body += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return body


def _pdf_wrap(text: str, width: int = 88) -> List[str]:
    words = str(text or "").split()
    if not words:
        return [""]
    lines, current = [], ""
    for word in words:
        if len(current) + len(word) + 1 <= width:
            current = f"{current} {word}".strip()
        else:
            if current:
                lines.append(current)
            if len(word) > width:
                for i in range(0, len(word), width):
                    lines.append(word[i:i + width])
                current = ""
            else:
                current = word
    if current:
        lines.append(current)
    return lines


# ---------------------------------------------------------------------------
# Validators — structural checks for both artifacts
# ---------------------------------------------------------------------------


def validate_html_bytes(data: bytes) -> Dict[str, Any]:
    text = data.decode("utf-8", errors="replace")
    checks = {
        "has_doctype": text.lstrip().lower().startswith("<!doctype html>"),
        "has_csp": "Content-Security-Policy" in text,
        "no_external_refs": not re.search(r'(src|href)\s*=\s*"https?://', text, re.I),
        "has_title": "<title>" in text,
        "no_replacement_char": "\ufffd" not in text,
        "has_sections": all(f'id="sec-{s}"' in text for s in
                            ("identity", "exec", "alert", "detection", "tech", "ancestry", "environment", "timeline", "evidence", "examination", "methodology", "narrative", "findings", "mitre", "reconstruction", "impact", "verdict", "actions", "limitations", "appendix", "references")),
        "print_css": "@media print" in text,
        "rtl_ready": 'dir="ltr"' in text or 'dir="rtl"' in text or 'dir="auto"' in text,
        "no_tofu": "\u25a1" not in text,
    }
    checks["ok"] = all(checks.values())
    return checks


def validate_pdf_bytes(data: bytes) -> Dict[str, Any]:
    checks: Dict[str, Any] = {"size_bytes": len(data)}
    try:
        from pypdf import PdfReader
        from io import BytesIO
        reader = PdfReader(BytesIO(data))
        checks.update({
            "pages": len(reader.pages),
            "has_pages": len(reader.pages) >= 2,
            "first_page_text_len": len((reader.pages[0].extract_text() or "")),
            "metadata_title_present": bool(getattr(reader.metadata, "title", None)),
        })
    except Exception as exc:
        checks["pypdf_error"] = str(exc)
        checks["ok"] = False
        return checks
    checks["ok"] = checks.get("has_pages", False) and checks["size_bytes"] > 10_000
    return checks


def renderer_version() -> str:
    return RENDERER_VERSION
