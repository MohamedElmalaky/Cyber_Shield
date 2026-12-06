# 2. Detection Engineering

## Purpose and included rules
This area contains the supplied Sigma detection content. A rule describes detection intent; it does not prove the rule was imported, enabled, or executed in Kibana.

- credential_access_lsass_or_sam_dump.yml — credential-access behavior.
- defense_evasion_clear_event_logs.yml — event-log clearing.
- defense_evasion_disable_defender_or_firewall.yml — disabling security controls.
- defense_evasion_disable_firewall.yml — firewall configuration changes.
- impact_ransomware_shadow_copy_deletion.yml — shadow-copy deletion behavior.
- persistence_suspicious_local_account_creation.yml — local-account creation.
- powershell_base64_execute.yml — encoded PowerShell execution.
- powershell_download_execute.yml — download-and-execute behavior.
- privileged_group_change.yml — privileged group modification.
- scheduled_task_creation.yml — scheduled task creation.
- service_installation.yml — service installation.

## Inputs, outputs, and dependencies
Each YAML rule carries metadata, log source, selections, and a condition. Elastic field mapping and event collection must match the rule log source before conversion/deployment. No converter or deployment script was supplied.

## Configure, test, and pipeline role
No rule enablement state is included. All 15 YAML files in the input parsed; the 11 Sigma rules had unique identifiers. Conversion against a Sigma backend and validation in Kibana were not run. Review field mappings and Windows audit prerequisites before deployment. Deployed rules can produce alert documents consumed by the poller.
