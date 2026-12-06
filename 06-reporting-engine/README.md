# 6. Reporting Engine

## Included modules
- siem_report.py — persistent report model and JSON/PDF/HTML render helpers.
- siem_report_presentation.py — visual dossier model and graphics.
- siem_reporting_upgrade_render.py — canonical Markdown, JSON, HTML, PDF, and Telegram-summary renderers.
- siem_soc_report.py — structured investigation and report attachment assembly.
- desktop.ini — Windows folder metadata only.

## Inputs, outputs, and dependencies
The renderers consume validated investigation/report structures and source evidence references. The supported delivery set is exactly JSON, PDF, HTML, and Markdown. The code imports artifact, field-status, and dossier helpers absent from the supplied files. ReportLab, pypdf, Arabic reshaping, and bidi packages appear in imports; this folder has no dependency lockfile.

## Configure, test, and pipeline role
Review SIEM_REPORTS_DIR, SIEM_ARTIFACT_MAX_BYTES, and related settings in the source. Report output directories and production data were not created or changed. Python syntax passed; no renderer, attachment, or cross-format runtime test was performed. Structured investigation context becomes analyst-facing reports for authorized downstream delivery.
