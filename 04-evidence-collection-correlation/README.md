# 4. Evidence Collection & Correlation

## Purpose and files
- siem_event_pipeline.py — retrieves exact/related source events and assembles a bounded evidence package with provenance.
- desktop.ini — Windows folder metadata only.

This file has the same basename and import name as 1. Infrastructure & SIEM/siem_event_pipeline.py, but its SHA-256 differs. Both supplied copies are preserved; this handover does not silently choose one.

## Inputs, outputs, and dependencies
Inputs are an alert record/ID, Elastic/Kibana query configuration, and a bounded time range. Output is evidence with source references, query provenance, and retrieval status. The module imports the assistant layer and expects siem_query_discovery, absent from the supplied files.

## Configure, test, and pipeline role
Uses ES_*, KIBANA_*, and SIEM_QUERY_MAPPING settings. No tests were supplied here. Python syntax passed; query behavior, evidence correlation, and same-name import resolution remain unverified. This component connects alert polling to investigation context.
