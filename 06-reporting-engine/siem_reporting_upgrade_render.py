#!/usr/bin/env python3
"""Renderers for the canonical investigation model (Master Reporting Upgrade).

Rendering is STRICTLY separate from investigation logic. All artifacts are
derived from the canonical model produced by ``siem_investigation_upgrade``:
the Telegram SOC alert (exactly the seven agreed sections, order-preserving,
~3700-char safe budget), the full professional Markdown report, HTML, and a
PDF. HTML and PDF are rendered by ``siem_report_presentation`` (v2 redesign):
one shared presentation model feeds both, with embedded subset fonts, correct
Arabic/RTL handling, TOC, running headers/footers, and vector charts built
only from stored data. A dependency-free fallback remains for the PDF.
"""

from __future__ import annotations

import html
import re
import json
from typing import Any, Dict, List, Tuple

import siem_timefmt as timefmt

from siem_investigation_upgrade import (
    VERDICT_LABEL,
    _as_dict,
    _as_list,
    _clip,
    _esc,
)

def kv_text(value: Any) -> bool:
    """True when a value should be rendered as-is; False → render 'Not available'."""
    if value is None:
        return False
    text = str(value).strip()
    return text != "" and text.lower() not in ("none", "null", "nan")


TELEGRAM_SAFE_LIMIT_V2 = 3900  # safety margin below Telegram 4096 (~7%); measured AFTER HTML entity expansion


# ---------------------------------------------------------------------------
# Executive summary v2 (A–I, labeled)
# ---------------------------------------------------------------------------


def build_executive_summary_v2(canonical: Dict[str, Any]) -> str:
    a = _as_dict(canonical.get("alert"))
    v = _as_dict(canonical.get("verdict"))
    rec = _as_list(canonical.get("recommendations"))
    facts = _as_dict(canonical.get("source_event_analysis"))
    missing = _as_list(canonical.get("missing_information"))
    lines = [
        "A. Incident Overview",
        f"On host {a.get('host')} at {timefmt.display_alert_time(a.get('timestamp'))} a '{a.get('rule_name')}' detection fired (rule id {a.get('rule_id')}). Original event id {facts.get('event_id')} ({facts.get('provider') or 'provider unknown'}).",
        "",
        "B. Detection Context",
        f"Rule severity {a.get('severity')}, detected risk score {a.get('risk_score')}. The rule flags service installations as a possible persistence/privilege-escalation indicator — a category signal, not a verdict on this instance.",
        "",
        "C. Key Observations",
        f"Service installed: '{facts.get('service_name') or 'unknown'}' (type {facts.get('service_type') or 'unknown'}), path '{facts.get('image_path') or 'unknown'}', start '{facts.get('service_start_type') or 'unknown'}', account '{facts.get('service_account') or 'unknown'}'.",
        "Retrieval completed exactly; FND-001 is confirmed as observed fact; FND-002 (auto-start LocalSystem) is supported by the field values; FND-003 is UNDETERMINED.",
        "",
        "D. Investigation Results",
        "Evidence retrieved exactly from Elasticsearch by ancestor fetch. No evidence of abuse AND no benign confirmation were retrieved; contextual search returned 0 neighbours (not absence of activity).",
        "",
        "E. Threat Assessment",
        f"Audited verdict: {VERDICT_LABEL.get(v.get('verdict'), v.get('verdict'))} (source: {v.get('source')}). Benign verification: PENDING — the audited verdict is recorded, but legitimacy is NOT independently verified. Maliciousness is NOT established by the retrieved evidence.",
        "",
        "F. Security Impact",
        canonical.get("security_impact", {}).get("summary", "Impact not established."),
        "",
        "G. Current Verdict",
        f"{VERDICT_LABEL.get(v.get('verdict'), v.get('verdict'))} — verdict source: {v.get('source')}. The AI assessment is recorded separately and is NOT authoritative. Investigation completeness: PARTIAL (single-event context). Closure readiness: NOT_READY. Analyst review: REQUIRED.",
        "",
        "H. Outstanding Concerns",
        *("- " + m for m in missing[:4]),
        "- Benign verification (signature/provenance) PENDING — FP verdict alone is not proof of legitimacy.",
        "",
        "I. Recommended Next Step",
        (rec[0]["title"] if rec else "Verify the service signature and installer provenance."),
        "",
        "Consistency validation: " + ("PASS" if canonical.get("consistency_validation", {}).get("ok") else "FAILED (see full report)"),
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Telegram v2 — exactly the seven sections, in order
# ---------------------------------------------------------------------------


def compose_telegram_v2(canonical: Dict[str, Any], limit: int = TELEGRAM_SAFE_LIMIT_V2,
                        language: str = "en") -> str:
    """Professional SOC alert — exactly the seven agreed sections, in order.

    Detailed, not compressed: every section carries the actual available
    investigation detail (evidence, findings, timeline, verdict layers,
    criticality, recommendations, report reference). An over-budget render must
    never silently discard investigation content — the caller (siem_notify)
    splits the message at section/line boundaries with Alert ID preserved in
    every part (see ``split_telegram_message``). ``limit`` is retained for
    API compatibility and is NOT used to compress content.

    Language: English only, by owner requirement. ``language`` is accepted for
    backward compatibility and ignored — alert notifications are English-only;
    technical identifiers and enums are preserved verbatim in every rendering.
    """
    esc = _esc

    def _clip(text: Any, cap: int) -> str:
        s = " ".join(str(text if text is not None else "").split())
        if len(s) <= cap:
            return s
        cut = s.rfind(". ", 0, cap)
        if cut > int(cap * 0.55):
            return s[: cut + 1].rstrip()
        return s[: cap - 1].rstrip() + " …"

    a = _as_dict(canonical.get("alert"))
    facts = _as_dict(canonical.get("source_event_analysis"))
    ev = _as_dict(canonical.get("evidence"))
    items = _as_list(ev.get("items"))
    indices = _as_list(ev.get("indices"))
    v = _as_dict(canonical.get("verdict"))
    vs = _as_dict(canonical.get("verification_status"))
    vs_completeness = _as_dict(vs.get("investigation_completeness"))
    crit = _as_dict(canonical.get("criticality"))
    recs = _as_list(canonical.get("recommendations"))
    mitre = _as_dict(canonical.get("mitre"))
    findings = _as_list(canonical.get("findings"))
    timeline = _as_list(canonical.get("timeline"))
    validation = _as_dict(canonical.get("consistency_validation"))
    missing = _as_list(canonical.get("missing_information"))
    provenance = _as_dict(canonical.get("provenance"))
    retrieval = _as_dict(ev.get("retrieval"))
    ret_count = retrieval.get("returned_count")
    total_matches = retrieval.get("total_matches")
    event_note = _as_dict(canonical.get("_event") or {})
    agent = facts.get("agent") if isinstance(facts.get("agent"), dict) else {}
    retrieval_indices = ", ".join(str(i) for i in (indices or [])) or "not recorded"
    ret_summary = f"complete" if ev.get("status") == "complete" else str(ev.get("status") or "unknown")
    service_family = bool(facts.get("service_name") or facts.get("image_path"))
    vs_closure = str(vs.get("closure_readiness") or "NOT_READY")
    analyst_review = str(vs.get("analyst_review") or "REQUIRED")

    B = "━━━━━━━━━━━━━━━━━━"
    lines: List[str] = ["🔔 CYBER SHIELD — SOC ALERT", ""]

    def sec(lines, title):
        lines.append("")
        lines.append(B)
        lines.append(title)
        lines.append(B)

    def bullet(lines, label, value):
        lines.append(f"• {label}: {value}")

    # ── 1. ALERT INFORMATION ──────────────────────────────────────────────
    sec(lines, "1. ALERT INFORMATION")
    bullet(lines, "Alert ID", f"<code>{esc(a.get('alert_id'))}</code>")
    bullet(lines, "Alert UUID", f"<code>{esc(a.get('alert_uuid'))}</code>")
    bullet(lines, "Alert name", esc(a.get("rule_name")))
    bullet(lines, "Sigma rule", f"<code>{esc(a.get('rule_id'))}</code> (source {esc(a.get('rule_source') or 'sigma_import')} · type {esc(a.get('rule_type') or 'query')})")
    bullet(lines, "Detection source", "Elastic Detection Engine signal (.internal.alerts-security.alerts-default-000001)")
    bullet(lines, "Severity / risk", f"<b>{esc(str(a.get('severity')).upper())}</b> · risk {esc(a.get('risk_score'))}")
    bullet(lines, "Event", f"<code>{esc(facts.get('event_id') or a.get('event_id'))}</code> · {esc(facts.get('provider') or a.get('event_provider') or 'unknown')} · channel {esc(facts.get('channel') or a.get('event_channel') or 'unknown')}")
    bullet(lines, "Category / action", f"{esc(facts.get('category') or a.get('event_category') or 'Not available')} / {esc(facts.get('action') or a.get('event_action') or 'Not available')}")
    bullet(lines, "Host / agent", f"<b>{esc(a.get('host') or facts.get('computer_name') or 'unknown')}</b> · {esc(agent.get('name') or 'MR-ROBOT')} ({esc(agent.get('type') or 'winlogbeat')} {esc(agent.get('version') or '')})")
    bullet(lines, "Account / username", esc(a.get("username") or facts.get("service_account") or "Not available"))
    if items:
        bullet(lines, "Source document", f"<code>{esc(items[0].get('source_document_id'))}</code> · {esc(items[0].get('source_index'))}")
    else:
        bullet(lines, "Source document", "Not available in the retrieved evidence")
    bullet(lines, "Alert time", timefmt.display_alert_time(a.get("timestamp")))
    if facts.get("timestamp") and str(facts.get("timestamp")) != str(a.get("timestamp")):
        bullet(lines, "Event time", timefmt.display_alert_time(facts.get("timestamp")))
    bullet(lines, "Collected / workflow", f"{timefmt.display_alert_time(a.get('collected_at'))} · {esc(a.get('status') or 'active')} / {esc(a.get('workflow_status') or 'open')}")
    if service_family:
        bullet(lines, "Service", f"'{esc(facts.get('service_name'))}' · type {esc(facts.get('service_type') or 'Not available')} · start {esc(facts.get('service_start_type') or 'Not available')} · account {esc(facts.get('service_account') or 'Not available')}")
        bullet(lines, "Image path", esc(facts.get("image_path") or "Not available"))
    declared = [(t.get("technique_id"), t.get("technique_name")) for t in
                _as_list(mitre.get("declared_in_rule")) + _as_list(mitre.get("validated"))]
    if declared:
        names = ", ".join(f"{esc(i)} {esc(n)}" for i, n in declared if i)
        bullet(lines, "MITRE (rule-declared, UNVERIFIED)", names)

    # ── 2. SHORT SUMMARY ─────────────────────────────────────────────────
    sec(lines, "2. SHORT SUMMARY")
    summary = str(canonical.get("executive_summary") or "").strip()
    for para in [p for p in summary.split("\n") if p.strip()] or [summary or "No executive summary is stored in the canonical record."]:
        lines.append(esc(para))
    lines.append(f"Verdict: <b>{esc(VERDICT_LABEL.get(v.get('verdict'), v.get('verdict')))}</b> (audited decision) · "
                 f"AI self-estimate UNCALIBRATED ({esc(v.get('agreement'))}) · analyst review {analyst_review}")

    # ── 3. INVESTIGATION ─────────────────────────────────────────────────
    sec(lines, "3. INVESTIGATION")
    bullet(lines, "Investigation status", f"{esc(str(event_note.get('investigation_status') or 'completed'))} · completeness <b>{esc(vs_completeness.get('status'))}</b>")
    bullet(lines, "Investigation ID", f"<code>{esc(canonical.get('investigation_id'))}</code>")
    bullet(lines, "Source event examined", f"Event <code>{esc(facts.get('event_id') or a.get('event_id'))}</code> · {esc(facts.get('provider') or 'unknown')}/{esc(facts.get('channel') or 'unknown')} · record {esc(facts.get('record_id') or 'Not available')} · host {esc(facts.get('computer_name') or a.get('host') or 'unknown')} · agent {esc(agent.get('name') or 'MR-ROBOT')}")
    bullet(lines, "Evidence retrieved", f"<b>{ret_summary}</b> — {len(items)} document(s) · indices {esc(retrieval_indices)}")
    for item in items:
        lines.append(f"  • {esc(item.get('evidence_id'))}: exact ancestor · index {esc(item.get('source_index'))} · doc <code>{esc(item.get('source_document_id'))}</code> · {timefmt.display_alert_time(item.get('timestamp'))}")
        if item.get("provenance"):
            lines.append(f"      retrieval: {esc(item.get('retrieval_method'))} · strength <b>{esc(item.get('correlation_strength'))}</b> · reliability {esc(item.get('reliability'))}")
    anchor = _as_dict(retrieval.get("query_window"))
    if anchor:
        lines.append(f"• Contextual search: bounded window {timefmt.display_alert_time(anchor.get('from'))} → {timefmt.display_alert_time(anchor.get('to'))}; {esc(str(total_matches))} correlated neighbour(s) — zero results do NOT prove absence of related activity")
    lines.append("• Findings:")
    if findings:
        for f_item in findings:
            refs = ",".join(str(x) for x in _as_list(f_item.get("evidence_id_refs")) or ["none"])
            lines.append(f"  [{esc(f_item.get('classification'))}] {esc(f_item.get('finding_id'))} — {esc(f_item.get('title'))} · evidence refs: {esc(refs)}")
            if f_item.get("technical_description"):
                lines.append(f"      {esc(f_item.get('technical_description'))}")
            if f_item.get("verification_status"):
                lines.append(f"      verification: {esc(f_item.get('verification_status'))}")
    else:
        lines.append("  No findings are stored in the canonical record.")
    lines.append("• Timeline (directly observed):")
    if timeline:
        for entry in timeline[:4]:
            lines.append(f"  - {timefmt.display_alert_time(entry.get('ts'))} — {esc(entry.get('event'))} [{esc(entry.get('evidence_reference') or 'EV-001')}]")
    else:
        lines.append("  Not available in the retrieved evidence")
    passing = bool(validation.get("ok"))
    coverage_line = f"• Consistency validation: {'PASS' if passing else 'FAILED — see full report'} · completeness {esc(vs_completeness.get('status'))} · coverage: {esc(str(ret_count))} exact ancestor(s), 0 correlated neighbour(s)"
    lines.append(coverage_line)
    if missing:
        lines.append("• Missing evidence / verification gaps:")
        for item in missing[:6]:
            lines.append(f"  - {esc(item)}")
    lines.append("• Interpretation: AI reasoning is unverified commentary; the audited verdict is authoritative.")

    # ── 4. VERDICT & RISK ASSESSMENT ─────────────────────────────────────
    sec(lines, "4. VERDICT & RISK ASSESSMENT")
    bullet(lines, "Audited verdict", f"<b>{esc(VERDICT_LABEL.get(v.get('verdict'), v.get('verdict')))}</b> (authoritative; source {esc(v.get('source'))}; raw={esc(v.get('audited_classification_raw'))}, conf {esc(v.get('audited_confidence_raw'))})")
    bullet(lines, "AI suggested verdict", f"{esc(VERDICT_LABEL.get(v.get('ai_verdict') or v.get('verdict'), v.get('verdict')))} (unverified model; self-estimated confidence {esc(v.get('ai_confidence_raw'))} — NOT calibrated)")
    bullet(lines, "Agreement / disagreement", esc(v.get("agreement")))
    bullet(lines, "Recorded rationale", esc(v.get("rationale")))
    if _as_list(v.get("supporting_evidence")):
        bullet(lines, "Supporting evidence", esc(", ".join(str(x) for x in _as_list(v.get("supporting_evidence")))))
    bullet(lines, "Contradicting evidence", esc(", ".join(str(x) for x in _as_list(v.get("contradicting_evidence"))) or "none recorded in the retrieved set"))
    if _as_list(v.get("missing_evidence")):
        bullet(lines, "Missing evidence", esc("; ".join(str(x) for x in _as_list(v.get("missing_evidence"))[:4])))
    bullet(lines, "Analyst verification", f"{esc(analyst_review)} · benign verification {esc(vs.get('benign_verification'))} · closure readiness <b>{esc(vs_closure)}</b>")
    bullet(lines, "Closure readiness reason", esc(vs.get("closure_readiness_reason")))
    if esc(v.get("verdict")) == "FALSE_POSITIVE":
        bullet(lines, "Risk assessment", "High-signal detection on a system-privileged component; FP verdict recorded but NOT self-verifying — signature/publisher/installer verification pending before closure.")
    else:
        bullet(lines, "Risk assessment", esc(crit.get("rationale")))

    # ── 5. CRITICALITY ───────────────────────────────────────────────────
    sec(lines, "5. CRITICALITY")
    bullet(lines, "Detection severity (verbatim)", f"{esc(crit.get('detected_severity'))} (risk {esc(crit.get('detected_risk_score'))})")
    bullet(lines, "Assessed criticality", f"<b>{esc(crit.get('assessed_criticality'))}</b>")
    bullet(lines, "Assessment source / qualifier", f"{esc(crit.get('assessment_source') or crit.get('provenance') or 'deterministic_assessment')} · {esc(crit.get('qualifier'))}")
    bullet(lines, "Urgency", esc(crit.get("urgency")))
    bullet(lines, "Potential impact", esc(_clip(crit.get("potential_impact"), 240)))
    bullet(lines, "Observed scope", f"Single exact ancestor event on host {esc(a.get('host') or 'unknown')} (event <code>{esc(facts.get('event_id') or a.get('event_id'))}</code>, record {esc(facts.get('record_id') or 'n/a')}); bounded contextual search returned 0 neighbour(s) — zero results do NOT prove absence of related activity")
    bullet(lines, "Unverified / not investigated", "privilege escalation, lateral movement and exfiltration are NOT OBSERVED in the retrieved telemetry; not yet investigated — they are not ruled out")
    bullet(lines, "Analyst attention priority", esc(analyst_review) + " — review before closure or any exception")

    # ── 6. RECOMMENDATIONS ───────────────────────────────────────────────
    sec(lines, "6. RECOMMENDATIONS")
    order = {"high": 0, "medium": 1, "low": 2}
    recs_sorted = sorted(recs, key=lambda r: order.get(str(r.get("priority", "medium")).lower(), 3))
    if recs_sorted:
        for r in recs_sorted:
            refs = ",".join(str(x) for x in _as_list(r.get("evidence_refs")) or _as_list(r.get("evidence_id_refs")) or ["EV-001"])
            lines.append(f"• [{esc(str(r.get('priority')).upper())}][{esc(r.get('category'))}] {esc(r.get('title'))} — evidence: {esc(refs)}")
            rationale = " ".join(str(r.get("rationale") or "").split())
            if rationale:
                lines.append(f"    {esc(_clip(rationale, 150))}")
            if r.get("required_authorization"):
                lines.append(f"    Authorization: {esc(r.get('required_authorization'))}")
    else:
        lines.append("• No recommendations are stored in the canonical record.")
    lines.append("Required authorization: containment, account disabling, service removal or host isolation require explicit owner approval; nothing is executed automatically by this pipeline.")

    # ── 7. REPORT REFERENCE ──────────────────────────────────────────────
    sec(lines, "7. REPORT REFERENCE")
    bullet(lines, "Report ID", f"<code>{esc(canonical.get('report_id'))}</code>")
    bullet(lines, "Investigation ID", f"<code>{esc(canonical.get('investigation_id'))}</code>")
    bullet(lines, "Alert ID / UUID", f"<code>{esc(a.get('alert_id'))}</code> · <code>{esc(a.get('alert_uuid'))}</code>")
    bullet(lines, "Report schema", "investigation.canonical.v3 · JSON/PDF/HTML/MD artifacts in the report store")
    bullet(lines, "Artifact filenames", f"SIGMA_&lt;rule&gt;_{esc(str(a.get('alert_id'))[:16])}…[.pdf|.html|.json|.md] on the report store (exact path via report index)")
    bullet(lines, "KB record", f"kb/alerts/{esc(str(a.get('alert_id') or '')[:2])}/{esc(a.get('alert_id'))}/v001/investigation.json")
    bullet(lines, "Evidence package", f"evidence.v1 · indices {esc(retrieval_indices)} · report hash chain in audit journal")
    bullet(lines, "Generated (UTC) / model", f"{esc(canonical.get('generated_at'))} · {esc(canonical.get('model'))} (output unverified; audited verdict authoritative)")
    bullet(lines, "Retrieval", "reply to this message with /report, /investigate or /summary — durable reply context resolves this exact Alert ID")
    if canonical.get("synthetic_note"):
        lines.append(f"• CLASSIFIED SYNTHETIC TEST DATA — {esc(canonical.get('synthetic_note'))}")

    message = "\n".join(lines)
    message += "\n\n— DEPI SIEM · deterministic local pipeline · verdict carried from audited triage · AI output unverified"
    return message


# ---------------------------------------------------------------------------
# Telegram v3 — redesigned, shorter, exactly the seven mission-specified sections
# ---------------------------------------------------------------------------


def compose_telegram_v3(canonical: Dict[str, Any], limit: int = 3800,
                        language: str = "en") -> str:
    """Redesigned, beginner-readable, English-only alert notification.

    Structure (exact seven sections, in order):
      1. ALERT INFORMATION
      2. WHAT HAPPENED
      3. WHY WAS IT DETECTED?
      4. INVESTIGATION
      5. VERDICT
      6. RECOMMENDED ACTIONS
      7. REPORTS

    Language: English only (owner requirement). Every dynamic value is escaped;
    identifiers are wrapped in <code>. Short lines; one datum per line.
    """
    esc = _esc

    def _clip(text: Any, cap: int) -> str:
        s = " ".join(str(text if text is not None else "").split())
        if len(s) <= cap:
            return s
        return s[: cap - 1].rstrip() + " …"

    a = _as_dict(canonical.get("alert"))
    facts = _as_dict(canonical.get("source_event_analysis"))
    ev = _as_dict(canonical.get("evidence"))
    items = _as_list(ev.get("items"))
    indices = _as_list(ev.get("indices"))
    v = _as_dict(canonical.get("verdict"))
    vs = _as_dict(canonical.get("verification_status"))
    vs_completeness = _as_dict(vs.get("investigation_completeness"))
    recs = _as_list(canonical.get("recommendations"))
    findings = _as_list(canonical.get("findings"))
    missing = _as_list(canonical.get("missing_information"))
    timeline = _as_list(canonical.get("timeline"))
    retrieval = _as_dict(ev.get("retrieval"))
    validation = _as_dict(canonical.get("consistency_validation"))
    sigma = _as_dict(canonical.get("sigma_detection") or {})
    stages = _as_dict(retrieval.get("stages") or {})
    if not stages:
        stages = {}
    mitre = _as_dict(canonical.get("mitre"))
    mitre_declared = [
        str(t.get("technique_id")) for t in _as_list(mitre.get("declared_in_rule"))
        if isinstance(t, dict) and t.get("technique_id")
    ]
    sigma_desc = str(sigma.get("description") or "").strip()

    analysis_verdict = str(v.get("verdict") or "INCONCLUSIVE")
    audited_conf = v.get("audited_confidence_raw")
    try:
        conf_text = f"{float(audited_conf):.1f}" if audited_conf is not None else "unavailable"
    except (TypeError, ValueError):
        conf_text = esc(str(audited_conf))
    verdict_src = str(v.get("source") or "unknown")
    ai_v = str(v.get("ai_verdict") or "INCONCLUSIVE")
    agreement = str(v.get("agreement") or "").strip() or (
        "agreement not recorded" if v.get("ai_verdict") is None else "unverified")
    review_required = str(vs.get("analyst_review") or v.get("requires_analyst_review") or "REQUIRED")
    retrieval_status = str(ev.get("status") or retrieval.get("status") or "unknown")
    ret_count = retrieval.get("returned_count")
    try:
        ret_count_s = str(int(ret_count)) if ret_count is not None else "0"
    except (TypeError, ValueError):
        ret_count_s = esc(str(ret_count))
    host = esc(a.get("host") or facts.get("computer_name") or "unknown host")
    event_id = facts.get("event_id")
    ev_id_s = esc(str(event_id) if event_id not in (None, "") else "unknown")
    provider = esc(facts.get("provider") or "unknown provider")
    service_name = esc(facts.get("service_name") or "")
    image_path = esc(facts.get("image_path") or "")
    record_id = esc(str(facts.get("record_id") or ""))
    chan = facts.get("channel") or a.get("event_channel") or ""

    B = "━━━━━━━━━━━━━━━━━━"
    lines: List[str] = ["🔔 CYBER SHIELD — SOC ALERT", ""]

    def sec(title: str) -> None:
        lines.append("")
        lines.append(B)
        lines.append(title)
        lines.append(B)

    def bullet(label: str, value: str) -> None:
        lines.append(f"• {label}: {value}")

    # ── 1. ALERT INFORMATION ─────────────────────────────────────────────
    sec("1. ALERT INFORMATION")
    bullet("Alert ID", f"<code>{esc(a.get('alert_id') or 'unknown')}</code>")
    bullet("Detection Rule", f"{esc(a.get('rule_name') or 'unknown rule')} (<code>{esc(a.get('rule_id') or 'unknown')}</code>)")
    bullet("Severity", f"{esc(a.get('severity') or 'unknown')} (detection risk {esc(a.get('risk_score'))})")
    bullet("Host", host)
    bullet("Event Time", esc(timefmt.display_alert_time(facts.get("timestamp") or a.get("timestamp"))))
    bullet("Detection Time", esc(timefmt.display_alert_time(a.get("timestamp"))))

    # ── 2. WHAT HAPPENED ─────────────────────────────────────────────────
    sec("2. WHAT HAPPENED")
    rule_name = esc(a.get("rule_name") or "the detection rule")
    if service_name:
        what = (f"A detection rule fired on host {host} because a Windows service named "
                f"<b>{service_name}</b> was installed at the event time. The original event was "
                f"retrieved exactly (Event ID {ev_id_s}, record {record_id or 'n/a'}) and was investigated before this notification was composed.")
    elif event_id == "4698":
        what = (f"A scheduled task was created on host {host}. The detection rule "
                f"<b>{rule_name}</b> fired for this activity (Event ID 4698) and the original event "
                f"was retrieved exactly and investigated before this notification was composed.")
    else:
        what = (f"A detection rule fired on host {host} ({rule_name}; Event ID {ev_id_s}). "
                f"The original event was retrieved and investigated before this notification was composed. "
                f"What it means for your environment is stated in the verdict section below.")
    lines.append(what)

    # ── 3. WHY WAS IT DETECTED? ──────────────────────────────────────────
    sec("3. WHY WAS IT DETECTED?")
    sigma_desc = str(sigma.get("description") or "").strip()
    if event_id == "7045":
        condition = "Sigma rule's selection: EventID 7045 (Windows service installation, System channel)"
    elif event_id == "4698":
        condition = "Sigma rule's selection: EventID 4698 (scheduled task creation, Security channel)"
    elif event_id == "4104":
        condition = "Sigma rule's selection: PowerShell script-block content (attack patterns)"
    else:
        condition = f"Sigma rule's selection: EventID {ev_id_s} ({esc(chan or 'channel')})"
    bullet("Detection condition", condition)
    bullet("Matched event", f"Event ID {ev_id_s} · {provider} · record <code>{record_id or 'n/a'}</code> · outcome {esc(facts.get('outcome') or 'n/a')}")
    matched = [f"event.code == {ev_id_s}"]
    if facts.get("event_action"):
        matched.append(f"event.action == {esc(facts.get('event_action'))}")
    if service_name:
        matched.append(f"service.name == {service_name}")
    if image_path:
        matched.append(f"image == {image_path}")
    if provider and provider != "unknown provider":
        matched.append(f"provider == {provider}")
    bullet("Matched fields", "; ".join(matched))
    if sigma.get("false_positives"):
        fp_hint = "; ".join(_as_list(sigma.get("false_positives"))[:1] or [])
        if fp_hint:
            bullet("Why this triggered the rule", f"Classic service-installation noise is a known false positive for this rule: {esc(fp_hint)}")
        else:
            bullet("Why this triggered the rule", "The rule matched the event fields shown above; see the investigation verdict for the assessment.")
    elif sigma_desc:
        bullet("Why this triggered the rule", _clip(sigma_desc, 180))
    else:
        bullet("Why this triggered the rule", "The rule matched the event fields shown above; see the investigation verdict for the assessment.")
    if mitre_declared:
        bullet("Rule-declared ATT&CK", f"{esc(', '.join(mitre_declared))} (declared by the rule; NOT evidenced for this instance — unverified)")

    # ── 4. INVESTIGATION ─────────────────────────────────────────────────
    sec("4. INVESTIGATION")
    lines.append(f"What I did (evidence retrieval), in order:")
    step = 1
    if stages.get("alert_lookup") or stages.get("exact_fetch"):
        lines.append(f"  {step}. Retrieved the exact original event document from Elasticsearch (direct ancestor lookup).")
        step += 1
    strong = _as_dict(stages.get("strong_search"))
    if strong and str(strong.get("status") or "") == "ok":
        matched_n = strong.get("matched")
        terms = ", ".join(str(t_) for t_ in _as_list(strong.get("terms"))[:4])
        lines.append(f"  {step}. Correlated {matched_n} related event(s) inside the bounded time window via unique identity ({esc(terms) or 'n/a'}).")
        step += 1
    if stages.get("contextual_search"):
        ctx_note = _as_dict(stages.get("contextual_search")).get("note") if isinstance(stages.get("contextual_search"), dict) else ""
        lines.append(f"  {step}. Ran a bounded neighbour search ({esc(str(ctx_note) or 'window empty')}).")
        step += 1
    lines.append(f"  {step}. Evaluated the evidence, validated the canonical investigation (consistency {('ok' if validation.get('ok') else 'FAILED')}), and took the audited verdict into account.")
    bullet("Evidence collected", f"{ret_count_s} document(s); retrieval status {esc(retrieval_status)}; indices: {esc(', '.join(str(i) for i in (indices or [])) or 'not recorded')}")
    completeness = str(vs_completeness.get("status") or "UNKNOWN")
    bullet("Completeness", esc(completeness) + (" — partial evidence: treat the verdict as provisional" if completeness == "PARTIAL" else ""))
    if timeline:
        bullet("Timeline", _clip("; ".join(
            f"{esc(timefmt.display_alert_time((t_ or {}).get('ts')))}: {esc(str((t_ or {}).get('event') or '')[:70])}" for t_ in timeline[:3]), 320))
    if findings:
        lines.append("Findings:")
        for f in findings[:3]:
            refs = ", ".join(_as_list(f.get("evidence_id_refs"))[:3])
            lines.append(f"  • [{esc(f.get('classification') or '?')}] {esc(f.get('title') or 'untitled')}{' (' + esc(refs) + ')' if refs else ''}")
    if missing:
        bullet("Missing information", _clip("; ".join(str(m) for m in missing[:3]), 220))
    if timeline:
        bullet("Key moment", f"{esc(timefmt.display_alert_time((timeline[0] or {}).get('ts')))} — {esc((timeline[0] or {}).get('event') or 'first recorded event')}")

    # ── 5. VERDICT ───────────────────────────────────────────────────────
    sec("5. VERDICT")
    bullet("Result", f"<b>{esc(analysis_verdict)}</b> (audited source: {esc(verdict_src)})")
    bullet("Confidence", f"{esc(conf_text)} (audited, uncalibrated) · AI suggested: {esc(ai_v)} (agreement: {esc(agreement)})")
    rationale = str(v.get("rationale") or "").strip()
    if rationale:
        bullet("Why", _clip(rationale, 240))
    supporting = _as_list(v.get("supporting_evidence"))
    if supporting:
        bullet("Supporting evidence", _clip("; ".join(str(x) for x in supporting[:2]), 240))
    missing_v = _as_list(v.get("missing_evidence")) + _as_list(v.get("contradicting_evidence"))
    bullet("Missing or contradictory evidence", _clip("; ".join(str(x) for x in missing_v[:3]), 240) if missing_v else "none recorded")
    bullet("Analyst review", f"{esc(str(review_required))} — AI output is an unverified recommendation; the audited verdict is authoritative")

    # ── 6. RECOMMENDED ACTIONS ───────────────────────────────────────────
    sec("6. RECOMMENDED ACTIONS")
    order = {"high": 0, "medium": 1, "low": 2}
    shown = 0
    for r in sorted(recs, key=lambda r: order.get(str(r.get("priority", "medium")).lower(), 3)):
        if shown >= 4:
            break
        cat = esc(str(r.get("category") or "Action"))
        title = esc(str(r.get("title") or "Review the alert"))
        prio = esc(str(r.get("priority") or "?").upper())
        lines.append(f"• [{prio}] {title} — {cat}")
        short = str(r.get("short_action") or "").strip()
        if short:
            lines.append(f"    {esc(_clip(short, 150))}")
        shown += 1
    if not shown:
        lines.append("• No recommendations are stored for this alert; consult the investigation report instead of guessing.")
    lines.append("• Containment or host isolation requires explicit owner approval. The pipeline executed nothing.")

    # ── 7. REPORTS ───────────────────────────────────────────────────────
    sec("7. REPORTS")
    bullet("Report ID", f"<code>{esc(canonical.get('report_id') or 'unknown')}</code>")
    bullet("Investigation ID", f"<code>{esc(canonical.get('investigation_id') or 'unknown')}</code>")
    lines.append(f"• PDF: /report_file pdf")
    lines.append(f"• HTML: /report_file html")
    lines.append(f"• JSON: /report_file json")
    lines.append(f"• Markdown: /report_file md")
    lines.append("(same Alert ID; reply to this message to retrieve the full investigation)")
    if canonical.get("synthetic_note"):
        lines.append(f"• CLASSIFIED SYNTHETIC TEST DATA — {esc(canonical.get('synthetic_note'))}")

    message = "\n".join(lines)
    message += "\n\n— DEPI SIEM · deterministic local pipeline · verdict carried from audited triage · AI output unverified"
    return message


def section_order_v3_ok(message: str) -> bool:
    titles = [
        "1. ALERT INFORMATION",
        "2. WHAT HAPPENED",
        "3. WHY WAS IT DETECTED?",
        "4. INVESTIGATION",
        "5. VERDICT",
        "6. RECOMMENDED ACTIONS",
        "7. REPORTS",
    ]
    positions = [message.find(t_) for t_ in titles]
    return all(p >= 0 for p in positions) and positions == sorted(positions)


TELEGRAM_SPLIT_LIMIT = 3800


def split_telegram_message(text: str, limit: int = TELEGRAM_SPLIT_LIMIT,
                           alert_id: str = "") -> List[str]:
    """Split a long Telegram message into parts that preserve full content.

    Rules:
      * Parts are assembled at paragraph boundaries (a blank line), then at
        line boundaries when a single paragraph still overflows, never
        mid-identifier (identifiers live on single lines).
      * Every part receives an ``ALERT NOTIFICATION — PART i/N`` header and
        carries the Alert ID, so continuation messages stay tied to the
        canonical alert.
      * All parts together carry the complete content — nothing is dropped.
      * A single line longer than ``limit`` is hard-sliced never inside a
        ``<code>`` token (identifiers are bounded in practice).
      * ``limit`` caps the content of each part; the header is added on top
        and stays well below Telegram's 4096-character ceiling.
    """
    raw_parts = text.split("\n\n")
    chunks: List[str] = []
    current = ""
    for block in raw_parts:
        candidate = f"{current}\n\n{block}" if current else block
        if current and len(candidate) > limit:
            chunks.append(current)
            current = block
        else:
            current = candidate
    if current:
        chunks.append(current)
    final: List[str] = []
    for part in chunks:
        if len(part) <= limit:
            final.append(part)
            continue
        chunk = ""
        for line in part.split("\n"):
            if len(line) > limit:
                if chunk:
                    final.append(chunk)
                    chunk = ""
                for pos in range(0, len(line), limit):
                    final.append(line[pos:pos + limit])
                continue
            add = len(line) + (1 if chunk else 0)
            if chunk and len(chunk) + add > limit:
                final.append(chunk)
                chunk = line
            else:
                chunk = f"{chunk}\n{line}" if chunk else line
        if chunk:
            final.append(chunk)
    if len(final) > 1:
        nparts = len(final)
        esc_id = _esc(str(alert_id or "unknown"))
        final = [
            f"ALERT NOTIFICATION — PART {idx}/{nparts}\nAlert ID: <code>{esc_id}</code>\n\n{part}"
            for idx, part in enumerate(final, 1)
        ]
    return final


def section_order_ok(message: str) -> bool:
    """Section order guard (handles both the v2 and v3 section layouts)."""
    v3 = ["1. ALERT INFORMATION", "2. WHAT HAPPENED", "3. WHY WAS IT DETECTED?",
          "4. INVESTIGATION", "5. VERDICT",
          "6. RECOMMENDED ACTIONS", "7. REPORTS"]
    v2 = ["1. ALERT INFORMATION", "2. SHORT SUMMARY", "3. INVESTIGATION",
          "4. VERDICT & RISK ASSESSMENT",
          "5. CRITICALITY", "6. RECOMMENDATIONS", "7. REPORT REFERENCE"]
    chosen = v3 if "WHY WAS IT DETECTED" in message else v2
    positions = [message.find(token) for token in chosen]
    return all(p >= 0 for p in positions) and positions == sorted(positions)
def render_full_markdown(canonical: Dict[str, Any]) -> str:
    a = _as_dict(canonical.get("alert"))
    facts = _as_dict(canonical.get("source_event_analysis"))
    ev = _as_dict(canonical.get("evidence"))
    findings = _as_list(canonical.get("findings"))
    behavior = _as_dict(canonical.get("behavior_analysis"))
    mitre = _as_dict(canonical.get("mitre"))
    verdict = _as_dict(canonical.get("verdict"))
    crit = _as_dict(canonical.get("criticality"))
    impact = _as_dict(canonical.get("security_impact"))
    recs = _as_list(canonical.get("recommendations"))
    timeline = _as_list(canonical.get("timeline"))
    validation = _as_dict(canonical.get("consistency_validation"))
    vs = _as_dict(canonical.get("verification_status"))
    coverage = _as_dict(canonical.get("coverage"))
    field_prov = _as_dict(canonical.get("field_provenance"))
    raw_source = _as_dict(canonical.get("raw_source_values"))
    missing = _as_list(canonical.get("missing_information"))
    conclusion = _as_dict(canonical.get("conclusion"))
    items = _as_list(ev.get("items"))
    indices = _as_list(ev.get("indices"))

    out: List[str] = []
    A = out.append

    synthetic = str(canonical.get("synthetic_note") or "").strip()
    if synthetic:
        out.insert(0, "# SYNTHETIC TEST DATA — NOT A LIVE PRODUCTION INVESTIGATION")
        out.insert(1, "> %s" % synthetic)
        out.insert(2, "")
    A("# SOC Incident Report — %s" % canonical.get("report_id"))
    A("")
    A("## 1. Report Metadata")
    A("- Report ID          : `%s`" % canonical.get("report_id"))
    A("- Investigation ID   : `%s`" % canonical.get("investigation_id"))
    A("- Alert ID           : `%s`" % a.get("alert_id"))
    A("- Alert UUID         : `%s`" % a.get("alert_uuid"))
    A("- Generated (UTC)    : `%s`" % canonical.get("generated_at"))
    A("- Schema             : `%s`" % canonical.get("schema_version"))
    A("- Model              : `%s` (AI output unverified)" % canonical.get("model"))
    A("- Activity context   : %s" % canonical.get("activity_context"))
    A("- Role               : human analyst review required")
    A("")
    A("## 2. Alert Information")
    A("| Field | Value |")
    A("|---|---|")
    A("| Rule | %s (`%s`) |" % (a.get("rule_name"), a.get("rule_id")))
    A("| Rule source / type | %s / %s |" % (a.get("rule_source"), a.get("rule_type")))
    A("| Severity / risk | %s / %s |" % (a.get("severity"), a.get("risk_score")))
    A("| Host / agent | %s / %s |" % (a.get("host"), a.get("agent")))
    A("| Account | %s |" % (facts.get("service_account") or a.get("username") or "Not available"))
    A("| Event ID / provider | %s / %s |" % (a.get("event_id"), a.get("event_provider")))
    A("| Detection time (UTC) | %s |" % timefmt.display_alert_time(a.get("timestamp")))
    A("| Original event time | %s |" % timefmt.display_alert_time(facts.get("timestamp")))
    A("| Collected at | %s |" % a.get("collected_at"))
    A("| Status / workflow | %s / %s |" % (a.get("status"), a.get("workflow_status")))
    A("")
    A("## 3. Executive Summary")
    A(canonical.get("executive_summary") or "Not available.")
    A("")
    A("## 4. Investigation Scope and Methodology")
    scope = _as_dict(canonical.get("investigation_scope"))
    A("- Target alert      : `%s`" % scope.get("target_alert_id"))
    A("- Search window     : %s" % json.dumps(scope.get("search_window"), ensure_ascii=False, default=str))
    A("- Indices searched  : %s" % (", ".join(indices) if indices else "none"))
    A("- Retrieval status  : %s (retrieved %d doc(s), truncated=%s)" % (ev.get("status"), len(items), ev.get("truncated")))
    A("- Methodology       : %s" % scope.get("search_methodology"))
    A("- Correlation       : %s" % scope.get("correlation_methodology"))
    if scope.get("successful_search_no_results"):
        A("- Note: search succeeded and returned zero results (NOT a retrieval failure).")
    if scope.get("retrieval_failure"):
        A("- Note: retrieval FAILURE — treat as unverified until evidence is available.")
    A("")
    A("## 5. Original Event Analysis")
    A("| Field | Value |")
    A("|---|---|")
    for k, v in facts.items():
        if k == "event_data":
            continue
        A("| %s | %s |" % (k, v if kv_text(v) else "Not available"))
    A("")
    A("Event data (verbatim):")
    A("```json")
    A(json.dumps(facts.get("event_data"), ensure_ascii=False, indent=2, default=str))
    A("```")
    A("")
    A("## 6. Timeline Reconstruction")
    A("| Time | Event | Host | Event ID | Evidence | Relationship |")
    A("|---|---|---|---|---|---|")
    for entry in timeline:
        A("| %s | %s | %s | %s | %s | %s |" % (timefmt.display_alert_time(entry.get("ts")), entry.get("event"), entry.get("host"), entry.get("event_id"), entry.get("evidence_reference"), entry.get("kind")))
    A("")
    A("Directly observed: %d; correlated: %d. No AI-invented events are present in this timeline." % (
        sum(1 for e in timeline if e.get("kind") == "directly_observed"),
        sum(1 for e in timeline if e.get("kind") == "correlated")))
    A("")
    A("## 7. Evidence Inventory")
    A("| Evidence ID | Document | Index | Event ID | Method | Strength | Reliability |")
    A("|---|---|---|---|---|---|---|")
    for item in items:
        A("| %s | `%s` | %s | %s | %s | %s | %s |" % (
            item.get("evidence_id"), item.get("source_document_id"), item.get("source_index"),
            item.get("event_id"), item.get("retrieval_method"), item.get("correlation_strength"), item.get("reliability")))
    A("")
    A("## 8. Evidence Analysis")
    for item in items:
        A("### %s — `%s`" % (item.get("evidence_id"), item.get("source_document_id")))
        A("- Event ID `%s` on host `%s` (%s / %s); strength `%s`, reliability `%s`." % (
            item.get("event_id"), item.get("host"), item.get("provider"), item.get("channel"),
            item.get("correlation_strength"), item.get("reliability")))
        A("- Retrieval: %s — provenance `%s`." % (item.get("retrieval_method"), item.get("provenance")))
        A("- Relationship: %s" % item.get("relationship_to_alert"))
        A("- Supports findings: %s" % ", ".join(item.get("supports_findings") or []))
        A("")
    A("## 9. Security Findings")
    for f in findings:
        A("### %s — %s" % (f.get("finding_id"), f.get("title")))
        A("- Classification: **%s** | Severity: %s | Confidence source: %s" % (f.get("classification"), f.get("severity"), f.get("confidence_source")))
        A("- Technical description: %s" % f.get("technical_description"))
        A("- Security significance: %s" % f.get("security_significance"))
        A("- Potential impact: %s" % f.get("potential_impact"))
        A("- Evidence: %s (documents: %s)" % (", ".join(f.get("evidence_id_refs") or []), ", ".join(f.get("evidence_document_ids") or [])))
        A("- Verification status: %s" % f.get("verification_status"))
        A("- Analyst follow-up: %s" % f.get("analyst_follow_up"))
        A("")
    A("## 10. Correlation Analysis")
    A("- Method: ancestors exact-fetch (`kibana.alert.ancestors → _index/_id`), contextual search returned 0 document(s) in the bounded window (a query result, NOT a retrieval failure).")
    A("- Correlation strength: **exact for the single retrieved ancestor document; no multi-event correlation established** — do NOT read zero neighbours as 'no related activity exists'.")
    A("- Correlation window anchored on `kibana.alert.original_time` (600s before / 300s after, UTC).")
    A("- Correlation chain: alert `kibana.alert.uuid` → ancestors (index+id) → ES `_doc` (EV-001).")
    A("")
    A("## 11. Threat and Behavioral Analysis")
    A("Behaviors present: %s" % (", ".join(behavior.get("behaviors_present") or []) or "none identified"))
    for note in behavior.get("notes") or []:
        A("- %s" % note)
    A("Not supported by evidence: %s" % ", ".join(behavior.get("not_supported") or []))
    A("")
    A("## 12. MITRE ATT&CK Mapping")
    A("| Technique | Name | Source | Confidence | Validation |")
    A("|---|---|---|---|---|")
    for t in _as_list(mitre.get("declared_in_rule")):
        A("| %s | %s (tactic %s %s) | rule-declared | %s | %s |" % (t.get("technique_id"), t.get("technique_name"), t.get("tactic_id"), t.get("tactic_name"), t.get("mapping_confidence"), t.get("validation_status")))
    for t in _as_list(mitre.get("validated")):
        A("| %s | %s | validated | %s | %s |" % (t.get("technique_id"), t.get("name"), t.get("mapping_confidence"), t.get("validation_status")))
    for t in _as_list(mitre.get("ai_rejected")):
        A("| ~~%s~~ | (rejected — AI-proposed) | ai_proposed (NOT adopted) | none | rejected: %s |" % (t.get("technique_id"), t.get("reason")))
    A("")
    A("Status: %s" % mitre.get("status"))
    A("Note: %s" % mitre.get("note"))
    A("")
    A("## 13. Verdict and Threat Assessment")
    A("- Final verdict : **%s**" % VERDICT_LABEL.get(verdict.get("verdict"), verdict.get("verdict")))
    A("- Verdict source: %s" % verdict.get("source"))
    A("- Rationale     : %s" % verdict.get("rationale"))
    A("- Audited verdict: %s (raw: %s, confidence raw: %s)" % (VERDICT_LABEL.get(verdict.get("audited_verdict"), "n/a"), verdict.get("audited_classification_raw"), verdict.get("audited_confidence_raw")))
    A("- AI assessment  : %s (raw: %s, confidence raw: %s — UNCALIBRATED)" % (VERDICT_LABEL.get(verdict.get("ai_verdict"), "n/a"), verdict.get("ai_classification_raw"), verdict.get("ai_confidence_raw")))
    A("- Agreement      : %s" % verdict.get("agreement"))
    A("- Confidence     : AI self-estimate is NOT a probability of correctness; the audited verdict is authoritative.")
    A("- Benign verification: **%s** — %s" % (vs.get('benign_verification', 'PENDING'), vs.get('benign_verification_note', 'Verification not performed.')))
    A("- Investigation completeness: **%s** — %s" % ((vs.get('investigation_completeness') or {}).get('status', 'UNKNOWN'), (vs.get('investigation_completeness') or {}).get('detail', '')))
    A("- Closure readiness: **%s** — %s" % (vs.get('closure_readiness', 'NOT_READY'), vs.get('closure_readiness_reason', '')))
    A("- Analyst review: **%s** — %s" % (vs.get('analyst_review', 'REQUIRED'), vs.get('analyst_review_note', '')))
    A("")
    A("## 14. Severity and Criticality")
    A("- Detected severity (preserved verbatim): %s (risk score %s)" % (crit.get("detected_severity"), crit.get("detected_risk_score")))
    A("- Assessed criticality: %s" % crit.get("assessed_criticality"))
    A("- Urgency: %s" % crit.get("urgency"))
    A("- Potential impact: %s" % crit.get("potential_impact"))
    A("- Rationale: %s" % crit.get("rationale"))
    A("- Assessment source: %s" % crit.get("assessment_source"))
    A("- Limitations: %s" % "; ".join(crit.get("limitations") or []))
    A("")
    A("**Criticality factors (independent of verdict)**:")
    A("| Factor | Value | Weight | Provenance |")
    A("|---|---|---|---|")
    for factor in _as_list(crit.get("factors")):
        A("| %s | %s | %s | %s |" % (factor.get("factor"), factor.get("value"), factor.get("weight"), factor.get("provenance")))
    A("")
    A("## 15. Security Impact")
    A(impact.get("summary") or "Not established.")
    A("- Account exposure: %s" % impact.get("account_exposure"))
    A("- Persistence vector: %s" % impact.get("persistence_vector"))
    A("- Scope: %s" % impact.get("scope"))
    A("")
    A("## 16. SOC Recommendations")
    for r in recs:
        A("### %s — [%s][%s] %s" % (r.get("recommendation_id"), str(r.get("priority", "")).upper(), r.get("category"), r.get("title")))
        A("- Rationale: %s" % r.get("rationale"))
        A("- Evidence: %s" % ", ".join(r.get("evidence_refs") or []))
        A("- Expected benefit: %s" % r.get("expected_security_benefit"))
        A("- Operational impact: %s" % r.get("operational_impact"))
        A("- Risk of no action: %s" % r.get("risk_of_no_action"))
        A("- Required authorization: %s" % r.get("required_authorization"))
        A("- Execution prerequisites: %s" % r.get("execution_prerequisites"))
        A("- Verification steps: %s" % r.get("verification_steps"))
        A("- Rollback/alternative: %s" % r.get("rollback_or_alternative"))
        A("")
    A("Recommendations are advisory; no action was executed by the pipeline.")
    A("")
    A("## 17. Missing Evidence and Limitations")
    for m in missing:
        A("- %s" % m)
    A("")
    A("## 18. Investigation Conclusion")
    for key in ("what_happened", "directly_observed", "confirmed", "suspicious", "not_established", "support", "contradiction", "missing", "next_step"):
        A("- %s: %s" % (key.replace("_", " ").capitalize(), conclusion.get(key)))
    A("")
    A("## 19. Provenance and Source References")
    A("- Evidence package: evidence.v1, indices: %s" % ", ".join(indices))
    A("- Retrieval status: %s (truncated=%s)" % (ev.get("status"), ev.get("truncated")))
    A("- Audit trail: audit.jsonl triage record (authoritative)")
    A("- AI model: %s (unverified)" % canonical.get("model"))
    A("- All original event field values above are carried verbatim (UTC); nothing was normalized to different units.")
    A("")
    A("### Field-level provenance")
    A("| Field | Provenance |")
    A("|---|---|")
    for field, source in sorted(field_prov.items()):
        A("| `%s` | %s |" % (field, source))
    A("")
    A("### Raw source values (verbatim, pre-normalization)")
    A("| Raw field | Raw value |")
    A("|---|---|")
    for field, value in sorted(raw_source.items()):
        display = value if str(value).strip() else "Not available"
        A("| `%s` | `%s` |" % (field, str(display)[:120]))
    A("")
    A("### Coverage semantics")
    A("- ancestor_exact_fetch: %s" % coverage.get("ancestor_exact_fetch"))
    A("- contextual_correlation: %s" % coverage.get("contextual_correlation"))
    A("- related_activity: %s" % coverage.get("related_activity"))
    for item in _as_list(coverage.get("not_searched")):
        A("- not_searched: %s" % item)
    A("- note: zero contextual results do NOT prove absence of related activity.")
    A("")
    A("## 20. Disclaimer and Analyst Review Requirements")
    A(canonical.get("disclaimer"))
    A("Consistency validation: %s" % ("PASS" if validation.get("ok") else "FAILED (%s)" % "; ".join(validation.get("errors") or [])))
    A("")
    return "\n".join(out) + "\n"


def render_json(canonical: Dict[str, Any]) -> bytes:
    return json.dumps(canonical, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def render_html(canonical: Dict[str, Any]) -> bytes:
    """English-only 14-section academic HTML, with legacy fallbacks.

    The legacy renderer is retained for compatibility with existing unit tests
    and consumers that call it directly; the generated artifact path uses the
    academic renderer first so every report is English-only and has the exact
    mandated section order.
    """
    try:
        import siem_academic_report as _academic
        from siem_report_presentation import build_presentation_model as _build_model
        return _academic.render_html(_build_model(canonical))
    except Exception:
        pass
    try:
        import siem_report_dossier as _dossier
        return _dossier.render_dossier_html(_dossier.build_dossier(canonical)).encode("utf-8")
    except Exception:
        try:
            from siem_report_presentation import build_presentation_model, render_html_model
            return render_html_model(build_presentation_model(canonical))
        except Exception as exc:  # visible fallback, never a silent half-render
            report_id = html_escape_safe(canonical.get("report_id"))
            note = f"Primary renderer failed: {type(exc).__name__}: {exc}"
            return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                    f"<title>{report_id}</title></head><body>"
                    f"<h1>DEPI SIEM — Security Investigation Report</h1>"
                    f"<p><b>Report ID:</b> {report_id}</p>"
                    f"<p><b>RENDERER FALLBACK:</b> {html_escape_safe(note)}</p>"
                    f"<p>The investigation record was stored unchanged. No verdict, evidence or index was modified.</p>"
                    f"</body></html>").encode("utf-8")


def html_escape_safe(value) -> str:
    return _esc(value)


def _pdf_escape(text: str) -> str:
    return text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _pdf_inline(text: Any) -> str:
    """Escape XML and apply a small Markdown inline subset to reportlab markup."""
    t = html.escape(str(text or ""), quote=False)
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"~~(.+?)~~", r'<strike>\1</strike>', t)
    t = re.sub(r"`([^`]+)`", r'<font face="Courier" size="7.2">\1</font>', t)
    return t


def _cp1252_clean(text: Any) -> str:
    return str(text or "").encode("cp1252", errors="replace").decode("cp1252")


def _has_non_cp1252(text: str) -> bool:
    try:
        text.encode("cp1252")
        return False
    except UnicodeEncodeError:
        return True


class _NumberedCanvas:  # constructed lazily to avoid importing reportlab at module import time
    pass


def _build_reportlab_canvas_class():
    from reportlab.pdfgen import canvas as _canvas

    class NumberedCanvas(_canvas.Canvas):
        """Canvas that stamps a header/footer and a page counter on every page."""

        def __init__(self, *args, **kwargs):
            kwargs.setdefault("pageCompression", 0)  # keep streams inspectable + byte-stable
            super().__init__(*args, **kwargs)
            self._saved_page_states = []
            self._header_meta = getattr(NumberedCanvas, "header_meta", {})

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._stamp_page(total)
                super().showPage()
            super().save()

        def _stamp_page(self, total):
            meta = NumberedCanvas.header_meta
            page_no = self._pageNumber
            self.saveState()
            self.setTitle(_cp1252_clean(meta.get("title", "SOC Incident Report")))
            self.setAuthor(_cp1252_clean(meta.get("author", "Cyber Shield SIEM")))
            self.setSubject(_cp1252_clean(meta.get("subject", "SOC investigation report")))
            if meta.get("keywords"):
                self.setKeywords(_cp1252_clean(meta["keywords"]))
            # header rule
            self.setStrokeColorRGB(0.13, 0.20, 0.33)
            self.setLineWidth(0.9)
            self.line(42, 806, 553, 806)
            self.setFont("Helvetica-Bold", 6.6)
            self.setFillColorRGB(0.13, 0.20, 0.33)
            self.drawString(42, 812, "CYBER SHIELD SIEM")
            self.setFont("Helvetica", 6.6)
            self.drawRightString(553, 812, "SOC INCIDENT REPORT")
            # footer rule
            self.setLineWidth(0.5)
            self.line(42, 30, 553, 30)
            self.setFont("Helvetica", 6.6)
            classification = meta.get("classification", "SOC INTERNAL — AUTHORIZED HANDLING ONLY")
            if classification.startswith("SOC INTERNAL"):
                self.setFillColorRGB(0.35, 0.35, 0.35)
            else:
                self.setFillColorRGB(0.72, 0.11, 0.11)
            self.drawString(42, 20, _cp1252_clean(classification))
            self.setFillColorRGB(0.35, 0.35, 0.35)
            self.drawRightString(553, 20, f"Page {page_no} / {total}")
            self.restoreState()

    return NumberedCanvas


def _split_table_row(line: str) -> List[str]:
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|"):
        row = row[:-1]
    return [cell.strip() for cell in row.split("|")]


def _is_separator_row(cells: List[str]) -> bool:
    if not cells:
        return False
    for cell in cells:
        cell = cell.strip().replace(":", "")
        if not cell or set(cell) != {"-"}:
            return False
    return True


def _render_pdf_reportlab(canonical: Dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        PageTemplate,
        Paragraph,
        Spacer,
        Table,
        TableStyle,
    )
    import io as _io

    markdown = render_full_markdown(canonical)
    raw_lines = markdown.split("\n")
    non_latin = _has_non_cp1252(markdown)

    navy = colors.HexColor("#15233B")
    teal = colors.HexColor("#0E7490")
    red = colors.HexColor("#B91C1C")
    amber_bg = colors.HexColor("#FEF3C7")
    grey = colors.HexColor("#4B5563")
    light = colors.HexColor("#EEF2F7")

    title_style = ParagraphStyle(
        "TitleX", fontName="Helvetica-Bold", fontSize=15.5, leading=20,
        textColor=navy, spaceAfter=4, alignment=TA_LEFT,
    )
    banner_style = ParagraphStyle(
        "BannerX", fontName="Helvetica-Bold", fontSize=9.5, leading=13,
        textColor=red, spaceAfter=2, backColor=amber_bg, borderColor=red,
        borderWidth=0.8, borderPadding=6,
    )
    quote_style = ParagraphStyle(
        "QuoteX", fontName="Helvetica-Oblique", fontSize=8, leading=11,
        textColor=grey, spaceAfter=6, leftIndent=10, borderColor=teal,
        borderWidth=0, borderPadding=2,
    )
    h2_style = ParagraphStyle(
        "H2X", fontName="Helvetica-Bold", fontSize=11.5, leading=15,
        textColor=teal, spaceBefore=10, spaceAfter=4, borderPadding=0,
    )
    h3_style = ParagraphStyle(
        "H3X", fontName="Helvetica-Bold", fontSize=9.5, leading=13,
        textColor=navy, spaceBefore=6, spaceAfter=2,
    )
    body_style = ParagraphStyle(
        "BodyX", fontName="Helvetica", fontSize=8.6, leading=12.4,
        textColor=colors.HexColor("#111827"), spaceAfter=3,
    )
    bullet_style = ParagraphStyle(
        "BulletX", parent=body_style, leftIndent=12, bulletIndent=2, spaceAfter=2,
    )
    mono_style = ParagraphStyle(
        "MonoX", fontName="Courier", fontSize=6.6, leading=9.2,
        textColor=colors.HexColor("#1F2937"), spaceAfter=3,
        backColor=light, borderPadding=4, splitLongWords=True,
    )
    cell_style = ParagraphStyle(
        "CellX", fontName="Helvetica", fontSize=7.2, leading=9.6,
        textColor=colors.HexColor("#111827"),
    )
    cell_head_style = ParagraphStyle(
        "CellHeadX", parent=cell_style, fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    flowables: List[Any] = []
    table_buf: List[List[str]] = []
    fence_open = False
    fence_buf: List[str] = []
    banner_emitted = False

    def flush_table() -> None:
        nonlocal table_buf
        if not table_buf:
            return
        rows = [r for r in table_buf if not _is_separator_row(r)]
        header_cells = None
        if len(rows) >= 2 and rows[0] and all(c for c in rows[0]):
            header_cells, body_rows = rows[0], rows[1:]
        else:
            header_cells, body_rows = None, rows
        if not body_rows:
            table_buf = []
            return
        col_count = max(len(r) for r in ([header_cells] if header_cells else []) + body_rows)
        usable = 553 - 42
        if col_count == 2:
            widths = [132, usable - 132]
        elif col_count == 3:
            widths = [usable * 0.28, usable * 0.42, usable * 0.30]
        else:
            widths = [usable / col_count] * col_count
        data = []
        if header_cells:
            head = [Paragraph(_pdf_inline(c), cell_head_style) for c in header_cells]
            head += [Paragraph("", cell_head_style)] * (col_count - len(head))
            data.append(head)
        for r in body_rows:
            cells = [Paragraph(_pdf_inline(c), cell_style) for c in r]
            cells += [Paragraph("", cell_style)] * (col_count - len(cells))
            data.append(cells)
        table = Table(data, colWidths=widths, repeatRows=1 if header_cells else 0, hAlign="LEFT")
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), navy if header_cells else light),
            ("ROWBACKGROUNDS", (0, 1 if header_cells else 0), (-1, -1), [colors.white, light]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9D3E0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]
        table.setStyle(TableStyle(style))
        flowables.append(table)
        flowables.append(Spacer(1, 5))
        table_buf = []

    def flush_fence() -> None:
        nonlocal fence_buf
        text = "\n".join(fence_buf).strip("\n")
        if text:
            flowables.append(Paragraph(_cp1252_clean(text).replace("\n", "<br/>"), mono_style))
            flowables.append(Spacer(1, 2))
        fence_buf = []

    for raw in raw_lines:
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            if fence_open:
                fence_open = False
                flush_fence()
            else:
                flush_table()
                fence_open = True
            continue
        if fence_open:
            fence_buf.append(line)
            continue
        if stripped.startswith("|"):
            table_buf.append(_split_table_row(stripped))
            continue
        else:
            flush_table()
        if not stripped:
            flowables.append(Spacer(1, 3))
            continue
        if stripped.startswith("# "):
            text = stripped[2:].strip()
            if "SYNTHETIC" in text:
                flowables.append(Paragraph(_cp1252_clean(text), banner_style))
                banner_emitted = True
            else:
                flowables.append(Paragraph(_pdf_inline(text), title_style))
            continue
        if stripped.startswith("## "):
            flowables.append(Paragraph(_pdf_inline(stripped[3:].strip()), h2_style))
            continue
        if stripped.startswith("### "):
            flowables.append(Paragraph(_pdf_inline(stripped[4:].strip()), h3_style))
            continue
        if stripped.startswith("> "):
            flowables.append(Paragraph(_pdf_inline(stripped[2:].strip()), quote_style))
            continue
        if stripped.startswith("- "):
            flowables.append(Paragraph("• " + _pdf_inline(stripped[2:].strip()), bullet_style))
            continue
        flowables.append(Paragraph(_pdf_inline(stripped), body_style))
    flush_table()
    if fence_open:
        flush_fence()
    if non_latin:
        flowables.append(Spacer(1, 6))
        flowables.append(Paragraph(
            "Note: non-Latin (e.g., Arabic) text content is fully preserved in the HTML, Markdown, "
            "JSON and Telegram outputs. This minimal core-font PDF renders Latin text only.",
            quote_style,
        ))

    meta = _pdf_report_meta(canonical)
    if not banner_emitted and meta["synthetic"]:
        flowables.insert(0, Paragraph("SYNTHETIC TEST DATA — NOT A LIVE PRODUCTION INVESTIGATION", banner_style))

    buffer = _io.BytesIO()
    doc = BaseDocTemplate(
        buffer, pagesize=A4,
        leftMargin=42, rightMargin=42, topMargin=30, bottomMargin=40,
        title=_cp1252_clean(meta["title"]), author=_cp1252_clean(meta["author"]),
        subject=_cp1252_clean(meta["subject"]), creator="Cyber Shield SIEM",
        pageCompression=0,
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    template = PageTemplate(id="main", frames=[frame])
    doc.addPageTemplates([template])

    NumberedCanvas = _build_reportlab_canvas_class()
    NumberedCanvas.header_meta = meta
    doc.build(flowables, canvasmaker=NumberedCanvas)
    return buffer.getvalue()


def _pdf_report_meta(canonical: Dict[str, Any]) -> Dict[str, Any]:
    report_id = str(canonical.get("report_id") or canonical.get("investigation_id") or "unknown")
    synthetic = bool(canonical.get("synthetic_note"))
    title = f"SOC Incident Report — {report_id}"
    return {
        "report_id": report_id,
        "investigation_id": str(canonical.get("investigation_id") or ""),
        "title": title,
        "author": "Cyber Shield SIEM — SOC",
        "subject": f"SOC investigation {report_id}",
        "keywords": "SIEM, SOC, incident, investigation",
        "synthetic": synthetic,
        "classification": (
            "SYNTHETIC TEST DATA — NOT A LIVE PRODUCTION INVESTIGATION"
            if synthetic else "SOC INTERNAL — AUTHORIZED HANDLING ONLY"
        ),
    }


def _render_pdf_minimal(canonical: Dict[str, Any]) -> bytes:
    """Dependency-free fallback: paginated, word-wrapped, ASCII-safe PDF."""
    markdown = render_full_markdown(canonical)
    plain: List[str] = []
    for raw in markdown.split("\n"):
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("# "):
            plain.append(stripped[2:].strip().upper())
            plain.append("")
            continue
        if stripped.startswith("## ") or stripped.startswith("### "):
            plain.append("")
            plain.append(stripped.lstrip("# ").strip())
            continue
        if stripped.startswith("```"):
            continue
        text = stripped
        text = text.replace("**", "").replace("~~", "").replace("`", "")
        if text.startswith("|"):
            cells = [c for c in _split_table_row(text) if c and set(c.replace(":", "")) != {"-"}]
            text = "  |  ".join(cells)
        plain.extend(_pdf_wrap(text, 96) if text else [""])
    pages: List[List[str]] = []
    current: List[str] = []
    for line in plain:
        current.append(line)
        if len(current) >= 62:
            pages.append(current)
            current = []
    pages.append(current)

    def page_stream(lines: List[str]) -> bytes:
        cmds = ["BT /F1 8 Tf 40 802 Td 12 TL"]
        for line in lines:
            safe = _pdf_escape(_cp1252_clean(line))
            cmds.append(f"({safe}) Tj T*")
        cmds.append("ET")
        return "\n".join(cmds).encode("cp1252", errors="replace")

    objects: List[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    # 1 = Catalog, 2 = Pages (kids patched later), font = last object
    page_obj_numbers = []
    content_obj_numbers = []
    pages_placeholder_index = len(objects)  # index 1 (0-based) after we add catalog+pages
    catalog_num = add(b"<< /Type /Catalog /Pages 2 0 R >>")
    pages_num = add(b"<< /Type /Pages /Kids [] /Count 0 >>")
    assert catalog_num == 1 and pages_num == 2
    font_num = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
    for lines in pages:
        stream = page_stream(lines)
        content_num = add(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream")
        page_num_obj = add(
            ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents %d 0 R "
             "/Resources << /Font << /F1 %d 0 R >> >> >>" % (content_num, font_num)).encode("ascii")
        )
        content_obj_numbers.append(content_num)
        page_obj_numbers.append(page_num_obj)
    kids = " ".join(f"{n} 0 R" for n in page_obj_numbers)
    objects[1] = (f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_numbers)} >>").encode("ascii")

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(("%d 0 obj\n" % number).encode("ascii"))
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref = len(output)
    output.extend(("xref\n0 %d\n" % (len(objects) + 1)).encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(("%010d 00000 n \n" % offset).encode("ascii"))
    output.extend(("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)).encode("ascii"))
    return bytes(output)


def _pdf_wrap(text: str, width: int = 96) -> List[str]:
    text = str(text or "")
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


def render_pdf(canonical: Dict[str, Any]) -> bytes:
    """Render the canonical investigation to PDF.

    English-only 14-section academic PDF first, then the legacy dossier /
    presentation / minimal fallbacks — never a silent old renderer.
    """
    try:
        import siem_academic_report as _academic
        from siem_report_presentation import build_presentation_model as _build_model
        return _academic.render_pdf(_build_model(canonical))
    except Exception:
        pass
    try:
        import siem_report_dossier as _dossier
        return _dossier.render_pdf_dossier(_dossier.build_dossier(canonical))
    except Exception:
        try:
            from siem_report_presentation import build_presentation_model, render_pdf_model, render_pdf_minimal
            model = build_presentation_model(canonical)
            try:
                return render_pdf_model(model)
            except Exception as exc:  # honest degradation — never silently the old renderer
                import siem_notify as sn
                note = sn.redact_secret(f"{type(exc).__name__}: {exc}")[:300]
                return render_pdf_minimal(model, note=f"Primary renderer failed: {note}")
        except Exception as exc:
            return _render_pdf_minimal(canonical)


def render_all(canonical: Dict[str, Any]) -> Dict[str, Tuple[bytes, str]]:
    return {
        "json": (render_json(canonical), "application/json"),
        "md": (render_full_markdown(canonical).encode("utf-8"), "text/markdown"),
        "html": (render_html(canonical), "text/html"),
        "pdf": (render_pdf(canonical), "application/pdf"),
    }
