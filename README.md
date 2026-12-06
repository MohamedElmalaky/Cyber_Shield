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
gates remain subject to separate verification. This document does not
claim that every component has been fully verified in production.

# 2. Problem Statement

Security Operations Centers receive large volumes of security events
from endpoints, servers, network devices, and applications.

Security analysts must monitor incoming events, identify suspicious
activity, investigate alerts, collect supporting evidence, understand
relationships between multiple events, determine incident severity and
potential impact, prepare investigation reports, and notify the
appropriate personnel.

Performing these tasks manually can introduce delays, increase analyst
workload, and make investigations inconsistent.

Cyber Shield addresses these challenges by integrating SIEM technologies
with automated investigation and locally hosted AI. The platform aims to
reduce repetitive analyst work while keeping the investigation process
explainable and supported by collected evidence.

# 3. Project Objectives

The main objectives are:

1.  Build a centralized security monitoring environment.
2.  Collect Windows security and system telemetry.
3.  Normalize and store endpoint events.
4.  Implement Sigma-based threat detection.
5.  Automatically retrieve SIEM alerts.
6.  Collect related source events through bounded queries.
7.  Preserve evidence provenance and event references.
8.  Use local AI to support alert investigation.
9.  Correlate multiple events into potential attack sequences.
10. Generate structured security investigation reports.
11. Deliver notifications through controlled communication channels.
12. Maintain durable processing state and duplicate protection.
13. Provide an architecture that can be extended with additional
    endpoints and detection rules.

# 4. Project Scope

## 4.1 Included Components

-   Windows endpoint telemetry collection.
-   Winlogbeat integration.
-   Elasticsearch event storage.
-   Kibana SIEM monitoring.
-   Sigma detection rules.
-   Automated alert polling.
-   Alert deduplication and checkpointing.
-   Source-event evidence retrieval.
-   Local Ollama inference.
-   Investigation and triage logic.
-   Multi-event correlation.
-   Report generation.
-   Telegram notification integration.
-   Email notification integration.
-   Automated testing and operational evidence.

## 4.2 Out-of-Scope or Limited Components

The following areas are not considered fully production-verified merely
because their code or adapters exist:

-   Full enterprise-scale distributed deployment.
-   Multi-tenant SOC management.
-   Guaranteed delivery to arbitrary external recipients.
-   SMS and WhatsApp delivery without independently verified providers.
-   Fully automated incident containment or endpoint isolation.
-   Replacement of human security analyst decisions.
-   A formal forensic chain-of-custody certification.
-   A guarantee that AI-generated conclusions are always correct.

# 5. System Architecture

Cyber Shield uses a layered architecture.

## 5.1 Architecture Overview

``` text
+---------------------------------------------+
|              Windows Endpoint               |
| Windows Security / System / PowerShell Logs |
| Sysmon Events                               |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|                  Winlogbeat                 |
| Event Collection and Forwarding             |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|                Elasticsearch                |
| Event Storage, Data Streams, Search         |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|                    Kibana                   |
| SIEM Detection Rules and Alert Generation   |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|               Alert Poller                  |
| Retrieval, Deduplication, Cursor Management |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|          Evidence Collection Pipeline       |
| Alert Details, Source Events, Provenance    |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|           Investigation Engine             |
| Context Preparation and Local Ollama        |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|            Correlation Engine               |
| Related Events and Attack Sequences         |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|              Reporting Engine               |
| JSON / Markdown / HTML / PDF / DOCX         |
+----------------------+----------------------+
                       |
                       v
+---------------------------------------------+
|              Notification Layer             |
| Telegram, Email, Journal, Retry             |
+---------------------------------------------+
```

## 5.2 Architecture Layers

  Layer           Main responsibility              Technology
  --------------- -------------------------------- ------------------------
  Endpoint        Generate security telemetry      Windows, Sysmon
  Collection      Collect and forward events       Winlogbeat
  Storage         Store and search telemetry       Elasticsearch
  Detection       Detect suspicious activity       Kibana, Sigma
  Retrieval       Retrieve and process alerts      Python
  Evidence        Collect related source events    Elasticsearch / Kibana
  Investigation   Analyze evidence                 Ollama, Qwen 2.5 3B
  Correlation     Identify related attack stages   Python
  Reporting       Generate incident reports        Python
  Notification    Deliver investigation results    Telegram, Email

# 6. Technologies and Tools

## 6.1 Elasticsearch

Elasticsearch is the centralized search and storage engine. Its
responsibilities include receiving endpoint telemetry, storing indexed
events, supporting event searches, providing alert-related source data,
and supporting bounded investigation queries.

The documented environment uses Elasticsearch 9.5.5. The project uses a
Winlogbeat data stream associated with `winlogbeat-9.5.5`.

## 6.2 Kibana

Kibana provides the SIEM interface and detection functionality,
including security monitoring, detection rule management, alert
generation, alert inspection, Discover-based event investigation, and
rule execution monitoring.

The documented environment uses Kibana 9.5.5.

## 6.3 Winlogbeat

Winlogbeat collects Windows event logs and forwards them to
Elasticsearch.

The telemetry scope includes:

-   Windows Security events.
-   Windows System events.
-   PowerShell operational events.
-   Sysmon events, when configured.

Winlogbeat is deployed as a Windows service. The documented environment
uses Winlogbeat 9.5.5.

## 6.4 Sigma

Sigma is a generic rule format for describing suspicious log activity.
The project uses Sigma rules as the basis for Elastic-compatible
detection logic.

The documented project inventory includes ten canonical Sigma YAML
rules. The rules are converted and integrated into the Elastic detection
workflow.

## 6.5 Python

Python implements the automation and integration logic, including alert
polling, Elasticsearch and Kibana integration, evidence collection,
investigation orchestration, AI integration, correlation, report
generation, notification delivery, logging, and automated tests.

The project has used multiple Python environments during development and
verification. The runtime interpreter must be taken from the active
service configuration rather than assumed from the developer's local
environment.

## 6.6 Ollama

Ollama provides local LLM inference. The documented model is
`qwen2.5:3b`.

The model is used for security investigation support, evidence
interpretation, and structured findings. The local AI architecture
avoids sending primary investigation evidence to an external cloud AI
provider.

## 6.7 Telegram

Telegram provides a communication interface for authorized SOC users.

The bot is designed to support alert notifications, investigation
summaries, report retrieval, analyst questions, operational status
queries, and document attachments.

The bot uses an authorization and recipient approval model. Possession
of the bot username alone does not grant access to protected
investigation data.

# 7. Windows Telemetry Collection

## 7.1 Purpose

The telemetry layer collects endpoint activity that can be used for
threat detection and investigation.

## 7.2 Event Sources

  Source                   Purpose
  ------------------------ ---------------------------------------------
  Windows Security         Authentication, account and security events
  Windows System           Service and system activity
  PowerShell Operational   PowerShell activity
  Sysmon                   Detailed process and system activity

## 7.3 Important Event IDs

  -----------------------------------------------------------------------
  Event ID                Description             Investigation relevance
  ----------------------- ----------------------- -----------------------
  4688                    Process creation        Process execution
                                                  investigation

  4698                    Scheduled task creation Persistence detection

  4720                    User account created    Account management
                                                  monitoring

  4728                    Member added to a       Privilege and group
                          global security group   changes

  4732                    Member added to a local Privilege and group
                          security group          changes

  4756                    Member added to a       Group membership
                          universal security      changes
                          group                   

  7045                    Service installation    Persistence and service
                                                  abuse

  4103                    PowerShell module       PowerShell activity
                          logging                 

  4104                    PowerShell script block Script content
                          logging                 investigation

  4105 / 4106             PowerShell script block Execution context
                          invocation start/stop   

  1102                    Security audit log      Potential log tampering
                          cleared                 

  Sysmon Event ID 1       Process creation        Detailed process
                                                  investigation
  -----------------------------------------------------------------------

Event availability depends on audit policy, logging configuration, and
endpoint activity. A detection rule cannot reliably trigger when its
required telemetry is not being collected.

## 7.4 Data Flow

1.  Windows generates an event.
2.  The event is recorded in the appropriate Windows event channel.
3.  Winlogbeat reads the configured event channels.
4.  Winlogbeat forwards the event to Elasticsearch.
5.  Elasticsearch indexes the event.
6.  Kibana can search and display the event.

## 7.5 Telemetry Validation

The following checks are required:

-   Winlogbeat service is running.
-   Winlogbeat configuration is valid.
-   Elasticsearch is reachable.
-   The expected data stream exists.
-   New documents are being indexed.
-   Required event channels are configured.
-   Event IDs required by detection rules are available.

# 8. Sigma-Based Threat Detection

## 8.1 Purpose

The detection layer identifies suspicious activity through rules that
describe potentially malicious behavior.

## 8.2 Rule Processing

1.  Create or select a Sigma YAML rule.
2.  Validate the rule.
3.  Convert the rule to an Elastic-compatible query.
4.  Review field mappings and event channels.
5.  Configure the corresponding Kibana detection rule.
6.  Enable the rule after validation.
7.  Monitor generated alerts.

## 8.3 Documented Rule Categories

The project includes rules covering behaviors such as:

-   PowerShell Base64 decoding and execution.
-   PowerShell download and execution.
-   Privileged group membership changes.
-   Scheduled task creation.
-   Service installation.
-   Windows event log clearing.

Additional rules and rule versions must be documented from the active
`Sigma Rules` directory and the corresponding Kibana inventory.

## 8.4 Detection Limitations

Detection quality depends on correct event collection, field mappings,
query conversion, channel selection, rule scheduling, rule execution
status, and required audit policy settings.

A rule being enabled does not prove that its detection scenario is
operational. Each rule needs a controlled test and supporting event
evidence.

# 9. Automated SIEM Alert Processing

## 9.1 Alert Poller

The alert poller retrieves new SIEM alerts and initiates the
investigation workflow.

Primary entry point: `siem-alert-audit.py`.

The poller is designed to query Kibana alerts, identify eligible new
alerts, avoid processing the same alert repeatedly, maintain a durable
cursor, initiate investigation and notification processing, and recover
from supported process interruptions.

## 9.2 Deduplication

Deduplication prevents repeated processing of the same logical alert.
The system uses durable processing state and alert identity information
to avoid duplicate investigations and notifications.

## 9.3 Cursor Management

The cursor records the processing position. Its purpose is to resume
processing after a restart, avoid unnecessary historical replay,
preserve processing continuity, and reduce duplicate notifications.

Cursor state is critical operational data. It must not be reset or
overwritten during routine troubleshooting.

## 9.4 Polling Workflow

``` text
Start Poller
     |
     v
Load Persistent State
     |
     v
Query Kibana Alerts
     |
     v
Filter Eligible Alerts
     |
     v
Check Alert Identity
     |
     +---- Already Processed ----> Skip
     |
     v
Collect Investigation Evidence
     |
     v
Run Investigation Pipeline
     |
     v
Generate Report
     |
     v
Trigger Notification
     |
     v
Commit Processing State
```

The exact order of durable state commits and outbound delivery must
follow the implementation's transaction and retry guarantees. A
successful code path alone does not establish exactly-once delivery
across an external messaging service.

# 10. Evidence Collection and Investigation Context

## 10.1 Purpose

An alert is an indication of suspicious behavior, not a complete
investigation. The evidence pipeline retrieves the underlying source
events that support or explain the alert.

## 10.2 Main Components

-   `siem_event_pipeline.py`
-   `siem_query_discovery.py`

## 10.3 Evidence Sources

The investigation may include original alert details, related Windows
event records, process execution information, PowerShell script block
events, user and host context, event timestamps, event IDs, source index
and document identifiers, and related activity around the alert.

## 10.4 Evidence Provenance

Each retrieved record should preserve sufficient provenance information,
such as:

-   Elasticsearch index.
-   Document identifier.
-   Event timestamp.
-   Event ID.
-   Host identifier.
-   Original source fields.
-   Retrieval status.

The investigation report should distinguish between information directly
present in the alert, information retrieved from source events,
contextual information, AI-generated interpretations, and findings
requiring analyst validation.

## 10.5 Query Safety

Investigation queries should be bounded through time windows, result
limits, explicit filters, query timeouts, restricted data retrieval, and
clear handling of incomplete retrieval.

The system must not silently treat missing evidence as proof that an
event did not occur.

# 11. AI-Powered Investigation

## 11.1 Purpose

The AI investigation layer assists analysts in understanding security
alerts and related evidence. It is not intended to replace a human
analyst or make unsupported claims.

## 11.2 Model

The documented local model is `qwen2.5:3b`, running through Ollama.

## 11.3 Investigation Workflow

1.  Receive the alert.
2.  Retrieve supporting source events.
3.  Prepare a structured investigation context.
4.  Remove irrelevant or excessive data.
5.  Submit the context to the local model.
6.  Receive a structured response.
7.  Validate response structure.
8.  Extract findings and indicators.
9.  Identify missing evidence.
10. Generate the investigation report.

## 11.4 Expected Investigation Output

The investigation output may contain:

-   Alert summary.
-   Observed activity.
-   Confirmed findings.
-   Suspicious indicators.
-   Relevant event IDs.
-   Relevant timestamps.
-   Potential attack techniques.
-   Evidence references.
-   Investigation limitations.
-   Analyst review requirements.
-   Recommended defensive actions.

## 11.5 AI Safety and Reliability

The AI must not invent event records, claim that an action occurred
without evidence, treat a hypothesis as a confirmed finding, invent IP
addresses, users, processes, or timestamps, present an unsupported MITRE
ATT&CK mapping as confirmed, or replace the original evidence with
generated text.

The original source events remain the authoritative evidence.
AI-generated findings should be labeled as interpretations and reviewed
by an analyst when required.

# 12. MITRE ATT&CK and Threat Interpretation

MITRE ATT&CK provides a common knowledge base for describing adversary
tactics and techniques.

The project can use ATT&CK to classify observed behavior, including:

-   Execution.
-   Persistence.
-   Privilege Escalation.
-   Defense Evasion.
-   Credential Access.
-   Discovery.
-   Lateral Movement.
-   Collection.
-   Command and Control.

A technique should only be associated with an incident when the
collected evidence supports the mapping. Behavioral similarity alone is
not sufficient to prove that a particular attacker technique occurred.

# 13. Multi-Event Correlation Engine

## 13.1 Purpose

A single security event may provide limited information. Multiple
related events can reveal a broader attack sequence.

The correlation engine is designed to identify relationships between
suspicious activities and produce consolidated findings.

## 13.2 Component

`siem_correlation_engine.py`

## 13.3 Main Responsibilities

-   Analyze related event records.
-   Identify relationships between activities.
-   Track correlation state.
-   Recognize configured attack sequences.
-   Produce grounded findings.
-   Preserve state across supported restarts.
-   Avoid duplicate correlation results.

The documented development work includes five correlation sequences.

## 13.4 Example Attack Sequence

``` text
Suspicious PowerShell Execution
             |
             v
Encoded or Downloaded Payload
             |
             v
Persistence Mechanism
             |
             v
Service or Scheduled Task Activity
             |
             v
Privilege or Account Changes
             |
             v
Consolidated Investigation
```

This is an illustrative sequence. The actual engine only reports a
sequence when its configured conditions and supporting evidence are
satisfied.

## 13.5 Correlation Requirements

-   Stable event identities.
-   Consistent timestamps.
-   Host and user context.
-   Defined correlation windows.
-   Durable state.
-   Duplicate protection.
-   Evidence references.
-   Clear incomplete-sequence handling.

The documented correlation implementation was verified in isolation.
Production deployment and operational activation must be checked
independently.

# 14. Investigation Reporting System

## 14.1 Purpose

The reporting engine converts investigation data into structured reports
suitable for analysts and project evaluation.

## 14.2 Main Components

-   `siem_report.py`
-   `siem_soc_report.py`
-   `siem_report_presentation.py`
-   `siem_reporting_upgrade_render.py`
-   `siem_investigation_integration.py`

The active implementation and version of each component must be
confirmed from the project source and deployed runtime.

## 14.3 Report Formats

  Format     Purpose
  ---------- ------------------------------------------------
  JSON       Structured machine-readable investigation data
  Markdown   Human-readable technical report
  HTML       Browser-readable report
  PDF        Printable incident report
  DOCX       Editable document format

Not every format should be assumed to be generated in every production
execution. The active report pipeline must be verified.

## 14.4 Suggested Report Structure

1.  **Executive Summary:** concise explanation of the alert and
    investigation outcome.
2.  **Alert Information:** alert ID, detection rule, severity,
    timestamp, host, user, and detection source.
3.  **Incident Overview:** description of observed behavior.
4.  **Evidence:** relevant source events and references.
5.  **Investigation Findings:** confirmed findings and suspicious
    indicators.
6.  **Timeline:** chronological representation of relevant events.
7.  **MITRE ATT&CK Mapping:** evidence-supported tactics and techniques.
8.  **Risk Assessment:** potential impact and confidence level.
9.  **Recommendations:** defensive actions and further investigation
    steps.
10. **Limitations:** missing logs, incomplete evidence, and unresolved
    questions.
11. **Analyst Review:** actions that require human confirmation.

## 14.5 Report Integrity

Reports should preserve stable report IDs, alert references, evidence
references, generation timestamps, report format, version information,
and consistent findings across formats.

The JSON representation should remain the structured source for
downstream report rendering wherever the active implementation follows
the canonical report architecture.

# 15. Telegram SOC Bot

## 15.1 Purpose

The Telegram bot provides an analyst-facing interface for receiving
investigation results and retrieving reports.

Documented bot: `@CyberShieldSOCMonitorBot`.

## 15.2 Main Capabilities

The intended bot functionality includes alert notifications,
investigation summaries, report retrieval, analyst questions,
operational status information, and document delivery.

The exact command names and access behavior must be documented from the
current bot implementation and its command handlers.

## 15.3 Authorization Model

The bot uses an approval-oriented recipient model. Intended controls
include explicit user pairing, owner approval, an authorized recipient
registry, restricted access to protected operations, and separation
between public bot discovery and private data access.

An unauthorized Telegram user must not be able to retrieve private SOC
reports or operational data.

## 15.4 Notification Workflow

``` text
New Eligible SIEM Alert
          |
          v
Investigation Completed
          |
          v
Canonical Report Generated
          |
          v
Notification Adapter
          |
          v
Delivery Safety Gates
          |
          v
Telegram API
          |
          v
Message / Document Response
          |
          v
Delivery Journal
```

## 15.5 Delivery Reliability

The notification layer is designed to support delivery journals, retry
and backoff, idempotency, dry-run mode, production confirmation gates,
and message/document delivery tracking.

A successful mocked Telegram test does not prove that a real Telegram
message was delivered. A live delivery test should preserve the returned
Telegram message or document identifiers and corresponding delivery
evidence.

# 16. Email and Other Notification Channels

The project includes notification adapters for additional communication
channels. Email is part of the documented notification architecture.

SMS and WhatsApp-related adapters may exist in the codebase, but the
presence of an adapter does not prove that a real provider is configured
or that production delivery works.

Every notification channel should have separate configuration,
credential management, authorization, delivery tests, error handling,
retry behavior, and delivery records.

# 17. Data Storage and Project Organization

The project uses separate storage areas for source code, Sigma rules,
reports, investigation knowledge, logs, and release evidence.

Important logical paths include:

``` text
DEPI Graduation Project/
|
+-- Sigma Rules/
|
+-- reports/
|   |
|   +-- YYYY-MM-DD/
|       |
|       +-- rpt-<report-id>.json
|       +-- rpt-<report-id>.md
|       +-- rpt-<report-id>.html
|       +-- rpt-<report-id>.pdf
|
+-- kb/
|   |
|   +-- alerts/
|   |
|   +-- investigations.jsonl
|
+-- logs/
|
+-- backup/
|
+-- tools/
|
+-- tests/
|
+-- siem-alert-audit.py
+-- siem_event_pipeline.py
+-- siem_query_discovery.py
+-- siem_report.py
+-- siem_soc_report.py
+-- siem_notify.py
+-- siem_telegram_bot.py
+-- siem_correlation_engine.py
+-- siem_investigation_integration.py
+-- siem_investigation_upgrade.py
+-- siem_reporting_upgrade_render.py
+-- siem_report_presentation.py
+-- requirements.txt
```

This is a logical documentation structure, not a verified exhaustive
directory listing. The final submission should include an automatically
generated inventory of the actual project files.

## 17.1 Reports Directory

The reports directory stores generated investigation artifacts and
indexing information.

## 17.2 Knowledge Base

The `kb` directory contains investigation-related records and local
knowledge data. It must be treated as persistent investigation data
rather than temporary test output.

## 17.3 Logs and Evidence

The logs directory stores operational evidence, test results, audit
records, and release documentation. Evidence should not be deleted
simply to make a test or release appear clean.

# 18. Security Architecture

Security is a fundamental requirement of the platform.

## 18.1 Credential Protection

Credentials must not be hardcoded into source files. Sensitive values
should be supplied through protected environment configuration or an
appropriate secret-management mechanism.

Examples include Elasticsearch credentials, Telegram bot token, email
credentials, and external service credentials.

Credentials must not appear in Git repositories, screenshots, public
reports, debug logs, or test fixtures.

## 18.2 Access Control

The system should restrict bot commands, report retrieval, protected
investigation data, production notification settings, and service
management operations.

## 18.3 Network Security

The system should use appropriate TLS verification when communicating
with protected services. Disabling certificate verification must not be
treated as a normal production solution.

## 18.4 AI Data Protection

Investigation data should be processed locally through Ollama according
to the project's local AI design. External data transmission should be
explicitly configured and documented rather than assumed.

## 18.5 Auditability

The system should record alert processing activity, investigation
execution, report generation, notification attempts, delivery outcomes,
and operational errors.

Logs must avoid storing passwords, tokens, or other sensitive
credentials.

# 19. Reliability and Recovery

The platform is designed to continue processing after supported
interruptions.

Important reliability mechanisms include persistent cursors,
deduplication, atomic state updates, notification journals, retry and
backoff, service health checks, process recovery, and evidence
preservation.

## 19.1 Restart Recovery

After a restart, the system should:

1.  Load the last valid processing state.
2.  Confirm dependencies are available.
3.  Resume from the saved cursor.
4.  Avoid duplicate investigation.
5.  Avoid unnecessary historical replay.
6.  Continue processing eligible new alerts.

## 19.2 Failure Handling

Failures should be categorized clearly:

-   Elasticsearch unavailable.
-   Kibana unavailable.
-   Missing source events.
-   Ollama unavailable.
-   AI response invalid.
-   Report generation failure.
-   Telegram API failure.
-   Authorization failure.
-   State persistence failure.

The system must not report successful completion when a required stage
has failed.

# 20. Installation and Environment Requirements

The following are documented environment components. Exact package
versions, paths, credentials, and service settings should be verified
against the final deployment configuration.

## 20.1 Operating Environment

-   Windows 11 Pro.
-   WSL Ubuntu 24.04.
-   Elasticsearch 9.5.5.
-   Kibana 9.5.5.
-   Winlogbeat 9.5.5.
-   Python.
-   Ollama.
-   Qwen 2.5 3B.

## 20.2 Required Software

  Software           Purpose
  ------------------ ------------------------------------------------
  Windows 11         Endpoint and host environment
  WSL Ubuntu 24.04   Linux-based SIEM services
  Elasticsearch      Event storage and search
  Kibana             SIEM interface and detection
  Winlogbeat         Windows event collection
  Python             Automation and integration
  Ollama             Local AI inference
  Git                Source control, if used in the active workflow

## 20.3 Python Dependencies

The authoritative dependency list is `requirements.txt`.

Install using the project's selected Python environment:

``` powershell
python -m pip install -r requirements.txt
```

The Python interpreter used by a production service may differ from the
developer's default Python interpreter. Verify the configured
interpreter before installing or upgrading packages.

## 20.4 Elasticsearch and Kibana

Before starting the application:

-   Confirm Elasticsearch health.
-   Confirm the expected data stream exists.
-   Confirm Kibana is reachable.
-   Confirm the detection rules are present.
-   Confirm the application can authenticate.
-   Confirm TLS settings are correct.

## 20.5 Ollama

Verify that the local Ollama service is available and the required model
exists.

``` powershell
ollama list
```

``` powershell
ollama run qwen2.5:3b
```

The model must be available before enabling the investigation pipeline.

# 21. Testing Strategy

The testing strategy must distinguish between unit testing, integration
testing, isolated infrastructure testing, and real production
verification.

## 21.1 Unit Tests

Test individual components:

-   Alert parsing.
-   Alert identity.
-   Deduplication.
-   Cursor handling.
-   Evidence processing.
-   Report serialization.
-   Notification formatting.
-   Authorization.
-   Error handling.

## 21.2 Integration Tests

Test interactions between components:

-   Alert poller and alert retrieval.
-   Evidence pipeline and Elasticsearch.
-   Investigation engine and Ollama.
-   Canonical report model and renderers.
-   Notification adapter and delivery journal.

## 21.3 Isolated SIEM Tests

Use a separate test environment to validate SIEM interactions without
writing to protected production data.

The isolated environment should have its own configuration, credentials,
test indices, and cleanup rules.

## 21.4 Controlled End-to-End Test

A complete test should demonstrate:

1.  Generate a safe test event on the endpoint.
2.  Confirm the event exists in Windows Event Logs.
3.  Confirm Winlogbeat forwards it.
4.  Confirm Elasticsearch indexes it.
5.  Confirm the test detection rule matches it.
6.  Confirm Kibana generates the expected alert.
7.  Confirm the poller retrieves the alert.
8.  Confirm related evidence is collected.
9.  Confirm Ollama receives the evidence context.
10. Confirm a structured investigation is generated.
11. Confirm the report artifacts are generated.
12. Confirm the notification adapter is invoked.
13. Confirm an authorized Telegram recipient receives the message, when
    live delivery is explicitly authorized.
14. Record the actual message/document identifiers.
15. Run a second polling cycle and verify duplicate protection.

## 21.5 Acceptance Criteria

  Requirement          Acceptance evidence
  -------------------- -------------------------------------------------------
  Endpoint telemetry   Event visible in Windows and Elasticsearch
  Detection            Expected Kibana alert exists
  Alert retrieval      Poller audit record references the alert
  Evidence             Source-event references are present
  AI investigation     Actual local Ollama inference completes
  Findings             Structured findings are supported by evidence
  Correlation          Configured sequence is reproduced in an isolated test
  Reporting            Expected artifacts exist and are valid
  Notification         Actual provider response is recorded
  Deduplication        Repeated polling does not duplicate processing
  Recovery             Restart resumes from durable state
  Security             Unauthorized access is rejected

# 22. Known Limitations and Operational Considerations

The following points must remain explicit in the final project
submission:

1.  AI-generated conclusions require analyst validation.
2.  Detection depends on available endpoint telemetry and audit policy.
3.  Missing event IDs may prevent specific Sigma rules from triggering.
4.  Isolated test success does not prove production success.
5.  Mocked notification tests do not prove live delivery.
6.  An enabled detection rule does not guarantee successful alert
    generation.
7.  External notification delivery depends on network availability and
    provider behavior.
8.  Production changes require explicit authorization.
9.  A production deployment should be supported by a backup and rollback
    plan.
10. The final test count and release identity must be taken from the
    latest verified execution evidence.

## 22.1 Specific Detection Limitation

The `scheduled_task_creation` rule has previously been documented as
intentionally excluded or suppressed in the project history. It must not
be silently enabled without an explicit owner decision and the required
telemetry validation.

## 22.2 Production Verification

The project has historical evidence of real local AI inference, report
generation, and isolated investigation workflows.

However, the final acceptance report must separately establish whether
the current production poller and bot are running, whether the intended
configuration is inherited by their processes, and whether a new alert
completed the entire live delivery workflow.

# 23. Deployment and Release Management

## 23.1 Deployment Principles

A production deployment should:

-   Identify the exact release version.
-   Verify the release manifest.
-   Verify file hashes.
-   Capture a pre-deployment baseline.
-   Back up affected files.
-   Preserve protected state.
-   Apply only authorized changes.
-   Restart only approved services.
-   Verify service health.
-   Perform an approved end-to-end test.
-   Maintain a rollback procedure.

## 23.2 Production Services

The documented service architecture includes:

-   `siem-poller.service`
-   `siem-telegram-bot.service`
-   Elasticsearch.
-   Kibana.
-   Ollama.

Winlogbeat runs as a Windows service.

The exact services to restart must be determined from the approved
deployment plan. Restarting every service is not an acceptable default.

## 23.3 Rollback

A rollback plan should define:

1.  The release files to restore.
2.  Their original locations.
3.  The backup locations.
4.  The services affected.
5.  The restart order.
6.  The post-rollback health checks.
7.  The verification of cursor and journal preservation.

A rollback must not delete historical reports or reset durable
processing state.

# 24. Operational Monitoring

The platform should continuously monitor the health of its main
components.

  Component              Monitoring requirement
  ---------------------- ----------------------------------
  Winlogbeat             Service state and ingestion
  Elasticsearch          Cluster and indexing health
  Kibana                 Availability and rule execution
  Alert Poller           Process state and polling cycles
  Evidence Pipeline      Retrieval completeness
  Ollama                 Service and model availability
  Report Engine          Artifact generation success
  Telegram Bot           Process state and API errors
  Notification Journal   Delivery and retry outcomes

Operational monitoring should distinguish between service active,
service reachable, component functional, and end-to-end workflow
successful. These are different conditions and must not be treated as
interchangeable.

# 25. Project Demonstration Plan

A graduation demonstration should show the system working through a
controlled and reproducible scenario.

1.  **Generate endpoint activity:** Generate a safe Windows event that
    matches a dedicated test detection rule.
2.  **Show telemetry collection:** Open the Windows event source and
    show the event.
3.  **Show Elasticsearch ingestion:** Search for the corresponding event
    in Elasticsearch or Kibana Discover.
4.  **Show detection:** Show the configured Sigma-derived detection rule
    and the generated alert.
5.  **Show automated processing:** Show the poller retrieving the alert
    and recording its processing state.
6.  **Show evidence collection:** Show the alert's supporting source
    events and their references.
7.  **Show AI investigation:** Show the local Ollama model processing
    the investigation context.
8.  **Show correlation:** If the controlled scenario matches a
    configured correlation sequence, show the resulting consolidated
    findings.
9.  **Show investigation report:** Display the generated JSON, Markdown,
    HTML, and PDF reports where supported by the active pipeline.
10. **Show notification:** If live delivery is approved, demonstrate
    delivery to an authorized Telegram recipient and preserve the actual
    API response identifiers.
11. **Show duplicate protection:** Run another polling cycle and
    demonstrate that the same alert is not delivered again.

# 26. Future Enhancements

Potential future improvements include:

-   Multiple endpoint support.
-   Centralized SOC dashboard.
-   Role-based analyst access.
-   Advanced alert prioritization.
-   Improved incident correlation.
-   Additional Sigma rules.
-   More comprehensive threat intelligence enrichment.
-   Improved report visualization.
-   Analyst feedback and investigation review.
-   Additional notification providers.
-   Deployment automation.
-   Metrics and operational observability.
-   Scalable multi-host architecture.

These are future development opportunities, not claims about existing
functionality.

# 27. Conclusion

Cyber Shield demonstrates an integrated approach to security monitoring
and automated incident investigation.

By combining Windows telemetry collection, Elasticsearch, Kibana, Sigma
detection, Python automation, local AI inference, event correlation,
structured reporting, and notification integration, the platform
provides a foundation for an automated SOC workflow.

The main value of the project is the integration of multiple security
operations stages into a single evidence-oriented process.

The system is designed to help analysts move from raw endpoint telemetry
to structured investigation results while maintaining the distinction
between observed facts, supporting evidence, and AI-generated
interpretations.

The final project evaluation should be based on reproducible test
evidence and a clearly documented operational status.

# Appendix A -- Main Project Components

  -------------------------------------------------------------------------
  Component                             Main responsibility
  ------------------------------------- -----------------------------------
  `siem-alert-audit.py`                 Alert polling and processing
                                        orchestration

  `siem_event_pipeline.py`              Alert investigation and evidence
                                        retrieval

  `siem_query_discovery.py`             Bounded source-event queries

  `siem_notify.py`                      Notification adapters and delivery
                                        controls

  `siem_telegram_bot.py`                Telegram bot interface

  `siem_correlation_engine.py`          Multi-event correlation

  `siem_report.py`                      Report generation

  `siem_soc_report.py`                  SOC investigation report rendering

  `siem_investigation_integration.py`   Canonical investigation/report
                                        integration

  `siem_investigation_upgrade.py`       Structured investigation model

  `siem_reporting_upgrade_render.py`    Reporting presentation and
                                        rendering

  `siem_report_presentation.py`         Report presentation layer
  -------------------------------------------------------------------------

The table identifies documented components. Their active versions, call
relationships, and production status must be confirmed from the current
source tree.

# Appendix B -- Important Configuration Locations

  -------------------------------------------------------------------------------------
  Path                                              Purpose
  ------------------------------------------------- -----------------------------------
  `C:\\Program Files\\Winlogbeat\\winlogbeat.yml`   Winlogbeat configuration

  `/etc/elasticsearch/elasticsearch.yml`            Elasticsearch configuration

  `/etc/kibana/kibana.yml`                          Kibana configuration

  `DEPI Graduation Project\\Sigma Rules\\`          Project Sigma rules

  `DEPI Graduation Project\\reports\\`              Investigation reports

  `DEPI Graduation Project\\kb\\`                   Investigation knowledge base

  `DEPI Graduation Project\\logs\\`                 Audit and test evidence
  -------------------------------------------------------------------------------------

Credentials and private tokens must never be included in this document.

# Appendix C -- Final Submission Checklist

-   [ ] Project source inventory generated.
-   [ ] Architecture diagram reviewed against source code.
-   [ ] End-to-end workflow verified.
-   [ ] Sigma rule inventory documented.
-   [ ] Windows telemetry configuration documented.
-   [ ] Elasticsearch and Kibana configuration documented.
-   [ ] Ollama model and configuration documented.
-   [ ] Alert polling and deduplication explained.
-   [ ] Evidence provenance explained.
-   [ ] Correlation logic documented.
-   [ ] Report formats verified.
-   [ ] Telegram authorization model documented.
-   [ ] Security controls reviewed.
-   [ ] Full test results attached.
-   [ ] Live delivery evidence attached, if approved and performed.
-   [ ] Known limitations documented.
-   [ ] Installation and operation instructions tested.
-   [ ] Deployment and rollback plans reviewed.
-   [ ] Release manifest and SHA-256 checksums verified.
-   [ ] Screenshots and demonstration evidence prepared.
-   [ ] Final Arabic executive summary prepared.

------------------------------------------------------------------------

**Documentation status:** Initial comprehensive technical documentation.
It should be reconciled with the final source inventory, verified
configuration, current production baseline, and final acceptance
evidence before being presented as the definitive as-built
documentation.

## Repository Structure

The organized source is grouped by function. The four evidence folders are documented separately; real alert, host, and chat artifacts remain in the project owner's local source tree because the originals contain sensitive operational context.

| Folder | Purpose |
|---|---|
| [01-infrastructure-siem](01-infrastructure-siem/README.md) | SIEM event pipeline, Winlogbeat reference, and sanitized configuration examples. |
| [02-detection-engineering](02-detection-engineering/README.md) | Sigma detection rules. |
| [03-alert-monitoring-query-engine](03-alert-monitoring-query-engine/README.md) | Alert browsing, natural-language query, and SIEM status helpers. |
| [04-evidence-collection-correlation](04-evidence-collection-correlation/README.md) | Event evidence collection and correlation pipeline. |
| [05-ai-investigation-engine](05-ai-investigation-engine/README.md) | Investigation runtime, knowledge base, and SOC assistant modules. |
| [06-reporting-engine](06-reporting-engine/README.md) | Structured and rendered investigation report generation. |
| [07-telegram-bot-integration](07-telegram-bot-integration/README.md) | Telegram bot, notification, intent, HTML, and state helpers. |
| [08-shared-core-testing-deployment](08-shared-core-testing-deployment/README.md) | Cross-component dependency map and publication audit; no independent test/deployment harness was supplied in the source set. |
| [Investigation Reports](Investigation%20Reports/README.md) | Manifest for the locally retained four-format investigation reports. |
| [MD Investigation Report](MD%20Investigation%20Report/README.md) | Inventory of nine locally retained Markdown investigation screenshots. |
| [Telegram Alert Monitoring](Telegram%20Alert%20Monitoring/README.md) | Manifest for locally retained alert-monitoring evidence. |
| [Telegram Investigation Workflow & Generated Reports Delivery](Telegram%20Investigation%20Workflow%20%26%20Generated%20Reports%20Delivery/README.md) | Inventory for locally retained investigation response screenshots and report-delivery evidence. |

### Investigation demonstration evidence

- [Investigation Reports](Investigation%20Reports/README.md)
- [MD Investigation Report](MD%20Investigation%20Report/README.md)
- [Telegram Alert Monitoring](Telegram%20Alert%20Monitoring/README.md)
- [Telegram Investigation Workflow & Generated Reports Delivery](Telegram%20Investigation%20Workflow%20%26%20Generated%20Reports%20Delivery/README.md)

Evidence manifests are not substitutes for the original artifacts. The source screenshots and reports were accounted for locally but are not published in this public repository because they contain real telemetry and conversation context. No screenshots or reports were altered or fabricated.
