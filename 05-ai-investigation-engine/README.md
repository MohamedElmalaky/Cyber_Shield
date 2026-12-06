# 5. AI Investigation Engine

## Included modules
- siem_ai_runtime.py — lifecycle and health helpers for an on-demand local Ollama process.
- siem_investigation_integration.py — adapts investigation records to canonical reporting/persistence.
- siem_investigation_kb.py — persistent searchable investigation knowledge base.
- siem_investigation_upgrade.py — structured evidence, timeline, findings, MITRE mapping, and verdict normalization.
- siem_soc_assistant.py — assistant orchestration, bounded prompt/context, Elastic/Ollama clients, and response handling.
- desktop.ini — Windows folder metadata only.

## Inputs, outputs, and dependencies
The engine accepts alert/evidence context and returns a structured assessment with uncertainty and analyst-review status. It reads OLLAMA_URL, OLLAMA_MODEL, and related runtime settings. The wider source imports siem_io_cancel, soc_knowledge_base, and artifact helpers absent from the supplied folder; this is not a standalone runtime.

## Configure, test, and pipeline role
Ollama is optional and resource-dependent. Protect endpoints and credentials; do not send production evidence to an unapproved remote model. Module syntax passed, but no model inference or automated tests ran for this source organization. The poller supplies evidence; the assistant may assess it; validated structured results flow to reporting. Model availability is not proof of a correct investigation.
