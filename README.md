# CYBER SHIELD


## AI-Powered Security Operations Center (SOC) & Digital Forensics Platform


**Project Documentation -- DEPI Graduation Project**


-   **Document version:** 1.0
-   **Documentation date:** December 2026
-   **Project type:** Graduation Project -- Cybersecurity / Blue Team /
    Security Operations
-   **Deployment model:** Local / On-Premises SIEM and AI Investigation
-   **Primary environment:** Windows 11 + WSL Ubuntu
-   **Primary language:** Python
-   **AI engine:** Ollama -- Qwen 2.5 3B


------------------------------------------------------------------------


# 1. Executive Summary


Cyber Shield is an AI-powered Security Operations Center (SOC) and
Digital Forensics platform designed to automate the collection,
detection, investigation, correlation, reporting, and notification of
cybersecurity incidents.


The platform integrates Windows endpoint telemetry, a centralized SIEM
stack, Sigma-based detection rules, automated evidence collection, local
Large Language Model (LLM) analysis, incident reporting, and
notification mechanisms.


The primary objective is to demonstrate how a SOC workflow can be
automated while maintaining evidence traceability, investigation
consistency, and controlled notification delivery.


The system is designed around the following workflow:


1.  Collect security events from Windows endpoints.
2.  Forward telemetry to Elasticsearch using Winlogbeat.
3.  Detect suspicious activity using Sigma-derived rules in Kibana.
4.  Retrieve generated SIEM alerts automatically.
5.  Collect related source events and investigation evidence.
6.  Analyze the evidence using a locally hosted AI model.
7.  Correlate related suspicious activities into attack sequences.
8.  Generate structured investigation reports.
9.  Notify authorized analysts through supported communication channels.


The platform prioritizes local processing and does not require an
external cloud AI provider for its primary investigation workflow.


**Implementation status note:** The project contains implemented and
locally verified components, including real local Ollama inference and
report generation. Some production delivery and operational acceptance

## Organized source tree on this branch

This integration branch adds the supplied source subset in seven populated technical components. The existing v19 release artifact and the existing README content are preserved.

- [Infrastructure & SIEM](1.%20Infrastructure%20%26%20SIEM/README.md)
- [Detection Engineering](2.%20Detection%20Engineering/README.md)
- [Alert Monitoring & Query Engine](3.%20Alert%20Monitoring%20%26%20Query%20Engine/README.md)
- [Evidence Collection & Correlation](4.%20Evidence%20Collection%20%26%20Correlation/README.md)
- [AI Investigation Engine](5.%20AI%20Investigation%20Engine/README.md)
- [Reporting Engine](6.%20Reporting%20Engine/README.md)
- [Telegram Bot & Integration](7.%20Telegram%20Bot%20%26%20Integration/README.md)
- [Sanitized configuration examples](config_templates/README.md)
- [Cross-component dependency map](docs/DEPENDENCY_MAP.md)
- [Source inventory, security review, and validation](GITHUB_UPLOAD_AUDIT.md)

The supplied source subset is not independently runnable: several imports and pinned runtime dependencies are absent, and these additions were syntax/configuration checked without starting services or exercising live integrations. The audit records the exact validation scope, excluded files, withheld operational configurations and real investigation evidence, and deployment limits. The shared-core/testing/deployment and demonstration-evidence components had no safe, eligible files to publish from this source folder.
