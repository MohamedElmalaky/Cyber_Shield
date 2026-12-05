# 1. Infrastructure & SIEM

## Purpose and included files
- siem_event_pipeline.py: resolves alert/source references and builds bounded, provenance-aware event evidence; imports the assistant layer.
- winlogbeat.reference.yml: reference configuration, kept distinct from the project example.
- desktop.ini: Windows folder display metadata, not runtime configuration.

The original elasticsearch.yml, kibana.yml, and winlogbeat.yml were not published because they contain a wildcard/private endpoint or static Kibana service/encryption values. Sanitized examples are in config_templates/.

## Inputs, outputs, and dependencies
Inputs are alert identifiers, Elastic/Kibana settings, event mappings, and time bounds. Output is a bounded evidence package with event and provenance records. The pipeline imports siem_soc_assistant; the complete source also expects siem_query_discovery, absent from the supplied files.

## Configure, test, and pipeline role
Use the sanitized examples as starting points only. They default to local endpoints or placeholders and are not verified against a running stack. Set credentials via protected environment/secret storage and review TLS, certificate, and network-bind settings. No component tests were included; only Python and YAML syntax were checked. This component follows alert lookup and precedes investigation/report construction.
