#!/usr/bin/env python3
"""Integration glue: upgraded investigation/report pipeline -> existing app flow.

This module plugs ``siem_investigation_upgrade`` / ``siem_reporting_upgrade_render``
into the existing reporting and notification pipeline without replacing any
working component. Everything is additive and opt-in (``SIEM_CANONICAL_REPORT``).

Exit contract:
- ``canonical_report_generator(record, reports_dir)`` — drop-in for the
  ``report_generator`` argument used by ``siem-alert-audit.run_notifications``.
  Returns a report-meta dict whose keys satisfy the existing delivery gate
  (``analysis_status``/``report_status``/``investigation_status`` all
  ``"completed"``) enriched with the canonical provenance and the canonical
  object itself (carried into ``record["report"]["canonical"]`` -> the Telegram
  renderer).
- Deterministic persistence mirrors the legacy layout exactly:
  ``reports_dir/<day>/<report_id>.{json,md,html,pdf}`` +
  ``reports/report.index.jsonl`` (appended once per stable report_id),
  reusing ``siem_report._write_index`` so existing retrieval lookups see the row.
- ``build_canonical_from_record()`` — evidence collection + canonical build +
  fail-closed validation, used by tests and previews.

Fail-closed rules (never weakened):
- Evidence collection failure, a retrieval status other than ``complete``,
  canonical consistency validation failure, or Telegram over-budget => no
  Telegram row is persisted as delivered; the alert is recorded/held for
  analyst review instead (``needs_analyst_review``).
- A supplied ``synthetic_note`` (or ``SIEM_INTEGRATION_SYNTHETIC_NOTE`` in the
  environment) propagates into ``activity_context`` and the preview banners;
  production callers must pass nothing (never claim ``LIVE`` without trusted
  context).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "integration.canonical.v1"
SAFE_BUDGET_CHARS = 3900


# ---------------------------------------------------------------------------
# Deterministic report identity (same as siem_report)
# ---------------------------------------------------------------------------


def stable_report_id(alert_id: str) -> str:
    material = f"cybershield-report|v1|{alert_id}".encode("utf-8")
    return "rpt-" + hashlib.sha256(material).hexdigest()[:12]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utc_day_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _is_synthetic(note: Optional[str]) -> bool:
    return bool(str(note or "").strip())


def _evidence_package_from_source(record: Dict[str, Any], event_source: Any) -> Any:
    if isinstance(event_source, dict) and event_source.get("schema_name") == "evidence_package":
        return event_source, None
    source = str(event_source or "").strip().lower()
    if source in ("", "off", "0", "none", "false", "no"):
        return None, None
    try:
        import siem_event_pipeline as pipeline

        return pipeline.collect_evidence(record), None
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"[:300]


# ---------------------------------------------------------------------------
# Canonical persistence (mirrors legacy layout)
# ---------------------------------------------------------------------------


def persist_canonical(
    canonical: Dict[str, Any],
    reports_dir: Path,
    *,
    now: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist the canonical investigation; return the meta dict the gate needs."""
    import siem_reporting_upgrade_render as render
    import siem_investigation_upgrade as upgrade
    import siem_report

    alert = canonical.get("alert") or {}
    alert_id = str(alert.get("alert_id") or "")
    if not alert_id:
        raise ValueError("canonical model has no alert_id; refusing to persist")
    from siem_artifact_names import artifact_filename, extract_rule_and_alert_id
    rule_name, alert_id = extract_rule_and_alert_id(canonical)
    report_id = stable_report_id(alert_id)
    when = (canonical.get("generated_at") or now or "")[:10] or _utc_day_now()
    day_dir = Path(reports_dir) / when
    day_dir.mkdir(parents=True, exist_ok=True)

    validation = canonical.get("consistency_validation") or {}
    md_text = render.render_full_markdown(canonical)
    json_bytes = render.render_json(canonical)
    html_bytes = render.render_html(canonical)
    pdf_bytes = render.render_pdf(canonical)
    md_name = artifact_filename(rule_name, alert_id, "md")
    json_name = artifact_filename(rule_name, alert_id, "json")
    html_name = artifact_filename(rule_name, alert_id, "html")
    pdf_name = artifact_filename(rule_name, alert_id, "pdf")
    md_path = day_dir / md_name
    json_path = day_dir / json_name
    html_path = day_dir / html_name
    pdf_path = day_dir / pdf_name

    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_bytes(json_bytes)
    html_path.write_bytes(html_bytes)
    pdf_path.write_bytes(pdf_bytes)

    # Artifact integrity gate (MFR-033 remediation): validate the artifacts
    # BEFORE any completion claim is recorded. Any artifact that is
    # zero-byte, truncated, malformed, or mismatched aborts persistence and
    # delivery. Local fixture tests cover this path; production wiring still
    # requires separate owner approval before redeploying the poller.
    try:
        import siem_artifact_integrity as integ
        _int = integ.validate_report_artifact_set(
            {"json": json_path, "html": html_path, "md": md_path, "pdf": pdf_path},
            alert_id=alert_id,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on validator error
        raise ValueError(f"artifact integrity gate raised: {exc}") from exc
    if not _int.get("ok"):
        raise ValueError(
            "artifact integrity gate rejected report artifacts: "
            + "; ".join(_int.get("problems", ["unknown"]))
        )

    retrieval = (canonical.get("evidence") or {}).get("retrieval") or {}
    retrieved_count = retrieval.get("returned_count")
    retrieval_status = str((canonical.get("evidence") or {}).get("status") or retrieval.get("status") or "").lower()
    # Fail-closed delivery rule: the canonical pipeline only blesses a report
    # for delivery when the evidence retrieval finished AND consistency
    # validation passes. Anything degraded stays behind the analyst-review
    # gate (siem_notify.report_gate_status refuses delivery).
    gate_ok = bool(validation.get("ok")) and retrieval_status == "complete"

    # Index row compatible with legacy readers (siem_soc_report.resolve_report).
    index_row = {
        "schema_version": "1.1",
        "ts": canonical.get("generated_at") or "",
        "report_id": report_id,
        "report_type": "siem_incident_report_canonical",
        "alert_id": alert_id,
        "alert_uuid": alert.get("alert_uuid"),
        "severity": alert.get("severity"),
        "rule_name": alert.get("rule_name"),
        "rule_id": alert.get("rule_id"),
        "host": alert.get("host"),
        "language": canonical.get("language"),
        "analysis_status": "completed" if gate_ok else "needs_analyst_review",
        "report_status": "completed" if gate_ok else "needs_analyst_review",
        "investigation_status": "completed" if gate_ok else "needs_analyst_review",
        "source_events_returned": retrieved_count,
        "evidence_status": (canonical.get("evidence") or {}).get("status"),
        "has_evidence_package": bool((canonical.get("evidence") or {}).get("items")),
        "investigation_schema": upgrade.SCHEMA_VERSION,
        "investigation_class": (canonical.get("verdict") or {}).get("verdict"),
        "summary_provenance": "deterministic_findings",
        "json_path": f"{when}/{json_name}",
        "md_path": f"{when}/{md_name}",
        "html_path": f"{when}/{html_name}",
        "pdf_path": f"{when}/{pdf_name}",
        "naming_schema": "artifact.canonical.v1",
    }

    # Idempotent index: the alert-pipeline bounded re-generation loop may call
    # this generator more than once for the same alert; the stable
    # report_id makes the row deduplicatable. The index stays append-only
    # for every NEW report; identical report_ids never duplicate.
    index_path = Path(reports_dir) / "report.index.jsonl"
    already_indexed = False
    if index_path.is_file():
        for line in index_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                existing = json.loads(line)
            except json.JSONDecodeError:
                continue
            if existing.get("report_id") == report_id:
                already_indexed = True
                break
    if not already_indexed:
        siem_report._write_index(index_path, index_row)

    # Knowledge-base ingest (kb.v1). Disabled unless SIEM_KB_DIR is set —
    # writing inside the protected production state directory is never done
    # implicitly; production activation is a separate approved deployment
    # step. The hook NEVER raises: a KB failure must not break report
    # persistence. The investigation artifacts above remain the source of
    # truth; the KB is an additional, verifiable store.
    kb_persisted = False
    try:
        import siem_investigation_kb

        store = siem_investigation_kb.KBStore(os.environ.get(siem_investigation_kb.DEFAULT_ENV_VAR) or None)
        ingest = store.ingest_report(
            json_bytes,
            alert_id=alert_id,
            report_id=report_id,
            md=md_path.read_bytes() if md_path.is_file() else None,
            pdf=pdf_path.read_bytes() if pdf_path.is_file() else None,
            html=html_path.read_bytes() if html_path.is_file() else None,
            index_row=index_row,
            source=f"{when}/{json_name}",
        )
        kb_persisted = bool(getattr(ingest, "sha256", None)) or str(
            getattr(ingest, "action", "") or ""
        ) in ("ingested", "already_ingested")
    except Exception as exc:  # noqa: BLE001 - KB is optional; never break persistence
        logging.getLogger(__name__).warning("KB ingest skipped: %s", exc)

    return {
        "report_id": report_id,
        "alert_id": alert_id,
        "alert_uuid": alert.get("alert_uuid"),
        "generated_at": canonical.get("generated_at"),
        "analysis_status": index_row["analysis_status"],
        "report_status": index_row["report_status"],
        "investigation_status": index_row["investigation_status"],
        "evidence_status": index_row["evidence_status"],
        "requires_analyst_review": True,
        "kb_persisted": kb_persisted,
        "canonical": canonical,
        "paths": {
            "json": str(json_path),
            "md": str(md_path),
            "html": str(html_path),
            "pdf": str(pdf_path),
        },
    }


def build_canonical_from_record(
    record: Dict[str, Any],
    *,
    reports_dir: Optional[Path] = None,
    synthetic_note: Optional[str] = None,
    ai_model: Optional[str] = None,
    validated_report_id: Optional[str] = None,
    now: Optional[str] = None,
) -> Dict[str, Any]:
    """Evidence collection + canonical build + validation; never raises for
    degraded paths — the canonical model tells the caller what happened."""
    import siem_investigation_upgrade as upgrade

    synthetic_note = synthetic_note or os.environ.get("SIEM_INTEGRATION_SYNTHETIC_NOTE") or None
    evidence, evidence_error = _evidence_package_from_source(record, "auto")
    triage = (record.get("triage") or {}) if isinstance(record, dict) else {}
    analysis = (triage.get("analysis") or {}) if isinstance(triage, dict) else {}
    decision = {
        "classification": analysis.get("classification"),
        "classification_reason": analysis.get("reasoning"),
        "supporting_evidence": analysis.get("supporting_evidence") or [],
        "contradictory_evidence": [],
        "confidence": analysis.get("confidence"),
        "limitations": [],
        "requires_analyst_review": True,
    }
    normalized_ai = {
        "verdict": (analysis.get("classification") and str(analysis["classification"]).upper()).replace(" ", "_") or None,
        "verdict_confidence": analysis.get("confidence"),
        "mitre": analysis.get("mitre") or [],
    }
    rule_provenance = {
        "source": record.get("rule_source") or "sigma_import",
        "rule_type": record.get("rule_type") or "query",
    }
    canonical = upgrade.build_canonical(
        evidence=evidence or {},
        audit_record=record,
        decision=decision,
        normalized_ai=normalized_ai,
        rule_provenance=rule_provenance,
        report_id=validated_report_id or stable_report_id(str(record.get("alert_id") or "")),
        generated_at=now,
        ai_model=ai_model or triage.get("model") or "qwen2.5:3b",
        synthetic_note=synthetic_note,
    )
    retrieval_status = str(
        ((evidence or {}).get("source_event_retrieval") or {}).get("status") or "unavailable"
    ).lower()
    degradation_notes = []
    if evidence_error:
        canonical["evidence"]["status"] = "failed"
        canonical["evidence"]["retrieval_errors"] = [evidence_error]
        degradation_notes.append(f"Evidence retrieval failed: {evidence_error}")
    if retrieval_status != "complete":
        degradation_notes.append(
            f"Evidence retrieval not complete (status={retrieval_status}); "
            "the investigation must be verified by a human analyst before closure."
        )
    if degradation_notes:
        canonical["missing_information"] = (canonical.get("missing_information") or []) + degradation_notes
        canonical["consistency_validation"] = upgrade.validate_consistency(canonical)
    return canonical


def canonical_report_generator(
    record: Dict[str, Any],
    out_dir: Any,
    *,
    synthetic_note: Optional[str] = None,
    now: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Drop-in replacement for the legacy ``report_generator`` argument.

    ``record`` is the poller's triage record; ``out_dir`` is the reports dir
    (kept compatible with the legacy call signature ``generator(record, out)``).
    """
    try:
        import siem_investigation_upgrade as upgrade

        reports_dir = Path(out_dir) if out_dir else Path(".")
        if not reports_dir.is_absolute():
            reports_dir = reports_dir.resolve()
        canonical = build_canonical_from_record(
            record,
            reports_dir=reports_dir,
            synthetic_note=synthetic_note,
            now=now,
        )
    except Exception:  # noqa: BLE001 - mirrors legacy: report failure never breaks collection
        return None
    meta = persist_canonical(canonical, reports_dir, now=now)
    return {
        "report_id": meta["report_id"],
        "alert_id": meta["alert_id"],
        "alert_uuid": meta.get("alert_uuid"),
        "generated_at": meta.get("generated_at"),
        "analysis_status": meta["analysis_status"],
        "report_status": meta["report_status"],
        "investigation_status": meta["investigation_status"],
        "evidence_status": meta.get("evidence_status"),
        "source_events_returned": (
            (canonical.get("evidence") or {}).get("retrieval", {}) or {}
        ).get("returned_count"),
        "requires_analyst_review": True,
        "kb_persisted": bool(meta.get("kb_persisted")),
        "schema_version": "1.1",
        "investigation_schema": upgrade.SCHEMA_VERSION,
        "confirmed_findings": [
            {
                "finding_id": f["finding_id"],
                "title": f["title"],
                "classification": f["classification"],
                "evidence_refs": f["evidence_id_refs"],
            }
            for f in canonical.get("findings", [])
        ],
        "suspicious_indicators": [],
        "canonical": canonical,
    }
