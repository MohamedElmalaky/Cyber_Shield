# Component dependency map

This map is derived from imports in the supplied Python files. It describes source relationships, not a verified runtime.

| Component | Imports across supplied components |
|---|---|
| Infrastructure & SIEM | siem_soc_assistant (AI); siem_query_discovery (missing from supplied folder). |
| Alert Monitoring & Query Engine | siem_ai_runtime, siem_investigation_integration, siem_investigation_upgrade (AI); siem_event_pipeline (ambiguous because two supplied files share this module name); siem_notify and siem_pipeline_state (Telegram); siem_report (Reporting); siem_suppression is missing from supplied folder. |
| Evidence Collection & Correlation | siem_soc_assistant (AI); siem_query_discovery (missing from supplied folder). |
| AI Investigation Engine | siem_timefmt (Alert/query); siem_notify (Telegram); siem_soc_report (Reporting); siem_event_pipeline (ambiguous); siem_io_cancel, soc_knowledge_base, siem_artifact_integrity, and siem_artifact_names are absent from the supplied folder. |
| Reporting Engine | siem_event_pipeline (ambiguous); siem_investigation_upgrade and siem_soc_assistant (AI); siem_timefmt (Alert/query); siem_notify and siem_telegram_html (Telegram); external render dependencies include ReportLab, pypdf, arabic-reshaper, and bidi. Some helper modules such as siem_academic_report, siem_artifact_names, siem_field_status, and siem_report_dossier are absent from this input. |
| Telegram Bot & Integration | siem_intent_router and siem_nl_query (Alert/query); siem_investigation_kb and siem_soc_assistant (AI); siem_report and siem_soc_report (Reporting); siem_notify, siem_pipeline_state, and siem_telegram_html (Telegram). siem_artifact_manifest, siem_artifact_names, siem_audit_lookup, siem_inventory, and siem_telegram_net are absent from the supplied folder. |

## Runtime path implications

Python imports use flat module names. If component directories are added to sys.path, search order affects the duplicate siem_event_pipeline name. Moving files into packages or picking a canonical copy could change runtime behavior, so no such change is made here. The missing modules must be resolved from an approved full source before integration tests or startup.
