# 3. Alert Monitoring & Query Engine

## Purpose and files
- siem-alert-audit.py — poller/audit CLI, alert normalization, polling, evidence orchestration, and durable status.
- siem_nl_query.py — deterministic Arabic/English inventory filters, latest-N, and date/range parsing.
- siem_ops_status.py — read-only operational and rule-health reporting.
- siem_timefmt.py — Cairo-local display-time helpers.
- desktop.ini — Windows folder metadata only.

## Inputs, outputs, and dependencies
The poller reads Kibana/Elastic alerts and environment settings, then records outcomes, state, and report/notification progress. It connects to AI runtime, evidence, reporting, Telegram, and state helpers. Relevant settings include KIBANA_*, OLLAMA_*, SIEM_*, and ES_* names read by the modules. Never reset state files in production to make a test pass.

## Configure, test, and pipeline role
Credentials belong in protected environment variables or a secret store; TLS verification should stay enabled. No tests were supplied in this folder. Python syntax passed, but this subset is not import-complete and no service or live poll was run. The component retrieves/paginates alerts and routes eligible alerts through evidence, investigation, reports, and notification.
