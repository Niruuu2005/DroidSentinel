<!-- BEGIN README.md -->

# Generative AI Based Automated Analysis and Risk Scoring of Fraudulent APKs

## Purpose

This documentation pack defines the requirements and module-wise design for a bank-focused platform that analyzes suspicious Android APK files, detects fraudulent or malicious behavior, assigns risk scores, and generates investigation reports.

The system is intended for fraud, cyber security, SOC, malware analysis, and digital risk teams that receive suspicious APKs from customer complaints, phishing campaigns, WhatsApp/SMS messages, email, threat intelligence feeds, or external monitoring.

## Refined problem statement

Fraudsters distribute Android APKs that impersonate banks, payment apps, KYC utilities, customer support tools, loan apps, rewards apps, or security verification apps. These APKs may steal credentials, intercept OTPs, abuse accessibility services, overlay fake screens, exfiltrate sensitive data, download secondary payloads, or remotely control the victim device.

Manual APK analysis is slow and depends on expert reverse engineers. The proposed solution should automate triage using static analysis, controlled dynamic analysis, threat intelligence enrichment, rule-based and ML-assisted detection, and GenAI-based explanation.

## Primary outcome

For every submitted APK, the system should produce:

- A risk score from 0 to 100.
- A severity level: Low, Suspicious, Medium, High, or Critical.
- A malware or fraud classification, such as OTP stealer, banking trojan, spyware, dropper, phishing APK, or benign.
- Evidence-backed findings from static and dynamic analysis.
- Extracted indicators of compromise.
- MITRE ATT&CK Mobile mapping where applicable.
- A technical and executive investigation report.
- Recommended actions for bank teams.

## Documentation map

| File | Purpose |
|---|---|
| `01_requirement_specification.md` | Business goals, scope, assumptions, stakeholders, success criteria |
| `02_functional_requirements.md` | Detailed functional requirements with priorities and acceptance criteria |
| `03_system_architecture.md` | Architecture, data flow, components, trust boundaries, deployment view |
| `04_static_analysis_module.md` | Static APK analysis design |
| `05_dynamic_analysis_module.md` | Sandbox and runtime behavior analysis design |
| `06_genai_analysis_module.md` | GenAI reasoning, summarization, guardrails, prompt contracts |
| `07_risk_scoring_engine.md` | Risk scoring model, severity bands, confidence scoring |
| `08_api_and_data_model.md` | API endpoints, JSON schemas, database model |
| `09_security_compliance_operations.md` | Secure malware handling, privacy, compliance, operations |
| `10_mvp_roadmap_and_demo.md` | Hackathon MVP, roadmap, demo flow, evaluation metrics |
| `11_report_template.md` | Reusable report template |
| `12_delivery_backlog.md` | Epics, user stories, task backlog |
| `SINGLE_FULL_REQUIREMENTS.md` | Combined version of all module-wise documents |

## Recommended delivery approach

For a hackathon, build a credible MVP instead of pretending to solve mobile malware forever in a weekend, which is how PowerPoint becomes a weapon.

MVP should include:

1. APK upload.
2. Hashing and metadata extraction.
3. Manifest and permission analysis.
4. Decompiled code and string scanning.
5. IOC extraction.
6. Rule-based risk scoring.
7. GenAI-generated summary grounded only in observed findings.
8. Downloadable Markdown or PDF report.
9. Simple dashboard showing risk, severity, findings, IOCs, and recommendations.

Advanced scope should include dynamic sandboxing, traffic capture, threat intelligence enrichment, ML classification, SIEM/SOAR integration, campaign clustering, and automated takedown workflows.

## Standards and references considered

- Android Developers: Permissions on Android: https://developer.android.com/guide/topics/permissions/overview
- Android Developers: Exported components and permission-based access control risks: https://developer.android.com/privacy-and-security/risks/access-control-to-exported-components
- MITRE ATT&CK Mobile Techniques: https://attack.mitre.org/techniques/mobile/
- OWASP Mobile Application Security Testing Guide: https://mas.owasp.org/MASTG/
- MobSF Documentation: https://mobsf.github.io/docs/


<!-- END README.md -->


<!-- BEGIN 01_requirement_specification.md -->

# 01. Requirement Specification

## 1. Business context

Banks face fraud campaigns where attackers distribute fake or malicious Android APKs through WhatsApp, SMS, email, social media, fake app stores, phishing pages, QR codes, and impersonation websites. These APKs may impersonate banking, KYC, support, reward, loan, credit card, investment, or payment applications.

The platform must help bank teams quickly determine whether an APK is malicious, what it does, what customer risk it creates, and what actions should be taken.

## 2. Business goals

| Goal ID | Goal | Description |
|---|---|---|
| BG-01 | Faster APK triage | Reduce time required to assess suspicious APKs. |
| BG-02 | Fraud prevention | Detect APKs that target customers, credentials, OTPs, payment flows, or banking apps. |
| BG-03 | Analyst support | Convert raw malware evidence into understandable investigation summaries. |
| BG-04 | Actionability | Produce IOCs and recommendations that SOC, fraud, and takedown teams can use. |
| BG-05 | Consistency | Apply a repeatable scoring model instead of ad hoc analyst judgment. |
| BG-06 | Safe handling | Analyze malware in an isolated environment without exposing internal systems. |

## 3. Product vision

Build an AI-assisted Android malware analysis and risk scoring system that combines:

- Static APK analysis.
- Dynamic sandbox analysis.
- Threat intelligence enrichment.
- Rule-based risk scoring.
- Optional ML-assisted classification.
- GenAI-based explanation and report generation.

The platform should not blindly trust GenAI. GenAI should explain and summarize findings generated by analysis modules. The system must separate observed evidence from inferred behavior.

## 4. Scope

### In scope

- Android APK upload and ingestion.
- APK hashing and duplicate detection.
- Metadata extraction.
- Android manifest analysis.
- Permission analysis.
- Component analysis: activities, services, receivers, providers.
- Decompiled code analysis.
- String, URL, domain, IP, and credential pattern extraction.
- Detection of suspicious APIs and behaviors.
- Obfuscation and packing indicators.
- Dynamic sandbox execution in a controlled environment.
- Network traffic monitoring.
- Runtime log analysis.
- IOC extraction and enrichment.
- Risk score and severity generation.
- GenAI-based technical and executive summaries.
- Report export.
- Dashboard and API access.

### Out of scope for MVP

- Fully automated malware family attribution with high confidence.
- Live infection of real devices.
- Use of real customer credentials.
- Running APKs on bank production networks.
- Automated interaction with real banking apps.
- Automated public takedown without human approval.
- Guaranteed detection of all packed, encrypted, or emulator-aware malware.

### Out of scope permanently

- Building malware, bypassing detection, credential theft, or offensive tooling.
- Running malware against third-party systems.
- Collecting real customer secrets for testing.

## 5. Stakeholders

| Stakeholder | Need |
|---|---|
| Fraud analyst | Determine whether an APK is part of a customer fraud campaign. |
| SOC analyst | Extract IOCs and create alerts or blocks. |
| Malware analyst | Review decompiled code and suspicious behaviors. |
| Incident response team | Decide containment and customer protection actions. |
| Digital risk team | Support domain, URL, and app takedown processes. |
| Management | Receive non-technical risk summaries. |
| Compliance team | Ensure sample handling, privacy, and auditability. |
| Engineering team | Build, integrate, operate, and maintain the platform. |

## 6. User personas

### Persona 1: Fraud analyst

- Uploads APK from customer complaint.
- Needs answer in plain language.
- Wants risk score, affected brand, suspected fraud type, and recommended action.

### Persona 2: SOC analyst

- Needs hash, domain, IP, URL, package name, certificate fingerprint, and network artifacts.
- Wants export into SIEM or threat intelligence systems.

### Persona 3: Malware analyst

- Needs decompiled code references, suspicious API calls, manifest details, and behavior evidence.
- Wants to override, validate, or annotate AI findings.

### Persona 4: Executive reviewer

- Needs a concise impact summary.
- Does not need smali code, because civilization still has limits.

## 7. Assumptions

- APK samples are submitted by internal authorized users or trusted integrations.
- Samples may be malicious and must be treated as hostile.
- Initial MVP can rely mainly on static analysis.
- Dynamic analysis may be introduced in a later phase or as an advanced module.
- GenAI will be used for interpretation and reporting, not as the only detection engine.
- The system has no direct access to real customer production data.
- Threat intelligence APIs may be optional depending on budget and policy.

## 8. Constraints

| Constraint | Description |
|---|---|
| Security | Malware must run only in isolated sandboxes. |
| Privacy | Real customer data must not be used during testing. |
| Explainability | Risk scores must include evidence and scoring factors. |
| Auditability | All uploads, scans, actions, and overrides must be logged. |
| Performance | Static analysis should complete quickly enough for triage. Dynamic analysis can take longer. |
| Compliance | Retention, access control, encryption, and audit policies must align with bank standards. |

## 9. Key definitions

| Term | Meaning |
|---|---|
| APK | Android Package file used to distribute Android applications. |
| Static analysis | Analysis of an APK without executing it. |
| Dynamic analysis | Analysis performed by running the APK inside a controlled sandbox. |
| IOC | Indicator of Compromise, such as hash, domain, URL, IP, package name, or certificate fingerprint. |
| C2 | Command-and-control infrastructure used by malware operators. |
| Risk score | Numeric value from 0 to 100 estimating maliciousness and impact. |
| Severity | Label derived from risk score and high-impact indicators. |
| Evidence | Observed data from tools, logs, code, manifest, or threat intelligence. |
| Inference | Analyst or AI interpretation based on evidence. |

## 10. Success criteria

| Success Area | Metric |
|---|---|
| Triage speed | Static scan completes within target time for typical APKs. |
| Detection quality | Known malicious samples receive high risk scores. |
| False positive control | Known benign apps avoid critical classification unless strong evidence exists. |
| Explainability | Every risk score has evidence-backed reasons. |
| Report usefulness | Analysts can act using generated reports without manually reading all raw output. |
| Safety | Malware execution does not touch internal networks or real user data. |
| Reusability | Reports, IOCs, and APIs integrate with existing workflows. |

## 11. Refined requirement statement

The solution shall provide a secure, explainable, AI-assisted platform for Android APK malware triage. It shall analyze submitted APKs using static and, where available, dynamic techniques; identify suspicious permissions, code behavior, runtime actions, network communication, and IOCs; classify the likely fraud or malware type; calculate a transparent risk score; and generate executive and technical reports with actionable recommendations for bank cyber security and fraud prevention teams.


<!-- END 01_requirement_specification.md -->


<!-- BEGIN 02_functional_requirements.md -->

# 02. Functional Requirements

## 1. Requirement priority scale

| Priority | Meaning |
|---|---|
| P0 | Mandatory for MVP. Without this, the system is not useful. |
| P1 | Important for a strong product version. |
| P2 | Advanced capability or future enhancement. |

## 2. APK intake and case management

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-INT-001 | The system shall allow authenticated users to upload APK files through a web dashboard. | P0 | User can upload `.apk`; invalid file types are rejected. |
| FR-INT-002 | The system shall support API-based APK submission. | P1 | API returns analysis ID and status URL. |
| FR-INT-003 | The system shall calculate MD5, SHA1, and SHA256 hashes for each submitted APK. | P0 | Hashes are visible in result and report. |
| FR-INT-004 | The system shall detect duplicate submissions using SHA256. | P0 | Duplicate samples are linked to existing analysis unless rescan is requested. |
| FR-INT-005 | The system shall allow users to attach source context such as URL, channel, customer complaint ID, campaign tag, or suspected bank brand. | P1 | Context appears in the case record and report. |
| FR-INT-006 | The system shall maintain scan status: queued, running, completed, failed, manual review. | P0 | Status updates are visible through dashboard and API. |
| FR-INT-007 | The system shall support batch upload. | P2 | Multiple APKs can be queued and processed. |

## 3. Metadata extraction

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-META-001 | The system shall extract package name, app label, version name, version code, min SDK, target SDK, and compile SDK where available. | P0 | Metadata is stored and displayed. |
| FR-META-002 | The system shall extract signing certificate details and fingerprints. | P0 | Certificate subject, issuer, validity, SHA256 fingerprint are shown where available. |
| FR-META-003 | The system shall extract file size, DEX count, native library list, and asset file list. | P1 | Results include counts and suspicious entries. |
| FR-META-004 | The system shall compare app name, icon, package name, and strings against bank brand keywords. | P1 | Possible brand impersonation is flagged. |

## 4. Manifest and permission analysis

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-MAN-001 | The system shall parse `AndroidManifest.xml`. | P0 | Parsed manifest sections are available. |
| FR-MAN-002 | The system shall list requested permissions. | P0 | Permissions are shown with risk tags. |
| FR-MAN-003 | The system shall flag high-risk permissions relevant to banking fraud. | P0 | SMS, accessibility, overlay, notification, storage, contacts, phone, camera, microphone, location, package install permissions are flagged. |
| FR-MAN-004 | The system shall identify exported activities, services, receivers, and providers. | P0 | Exported components are listed. |
| FR-MAN-005 | The system shall flag boot receivers, SMS receivers, notification listeners, accessibility services, device admin receivers, and background services. | P0 | Suspicious components appear in findings. |
| FR-MAN-006 | The system shall detect deep links and suspicious intent filters. | P1 | Deep links and URL schemes are extracted. |
| FR-MAN-007 | The system shall flag components that perform sensitive operations without clear permission control. | P1 | Finding includes component name and reason. |

## 5. Decompiled code and string analysis

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-CODE-001 | The system shall decompile or disassemble APK code using approved tools. | P0 | Decompiled or indexed code artifacts are available for analysis. |
| FR-CODE-002 | The system shall extract strings from DEX files, resources, assets, and native libraries where feasible. | P0 | URLs, domains, IPs, and suspicious keywords are extracted. |
| FR-CODE-003 | The system shall detect suspicious API usage. | P0 | Finding lists API, location, and risk reason. |
| FR-CODE-004 | The system shall detect SMS interception or sending logic. | P0 | Findings include code location or signature hit. |
| FR-CODE-005 | The system shall detect accessibility service abuse indicators. | P0 | Findings include service config and suspicious code references. |
| FR-CODE-006 | The system shall detect overlay and fake UI indicators. | P0 | Overlay APIs or suspicious login UI artifacts are flagged. |
| FR-CODE-007 | The system shall detect dynamic code loading, reflection, native execution, and runtime command execution. | P1 | Findings include matched APIs and code locations. |
| FR-CODE-008 | The system shall detect obfuscation indicators such as short class names, encrypted strings, packing, high entropy payloads, or hidden DEX files. | P1 | Obfuscation score is generated. |
| FR-CODE-009 | The system shall identify bank-related keywords, package names, URLs, and UI text. | P1 | Possible target bank or impersonated brand is shown. |

## 6. IOC extraction

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-IOC-001 | The system shall extract domains, URLs, IP addresses, email addresses, phone numbers, hashes, package names, and certificate fingerprints. | P0 | IOCs are listed in report and JSON. |
| FR-IOC-002 | The system shall classify IOCs by type and source. | P0 | Each IOC has type, value, source module, confidence. |
| FR-IOC-003 | The system shall enrich IOCs using configured threat intelligence services where allowed. | P1 | Enriched reputation and source are shown. |
| FR-IOC-004 | The system shall export IOCs in CSV, JSON, and STIX-like structure where feasible. | P1 | Analyst can download IOC export. |
| FR-IOC-005 | The system shall deduplicate IOCs across submissions. | P2 | Campaign-level IOC clustering is possible. |

## 7. Dynamic analysis

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-DYN-001 | The system shall run APKs only in an isolated Android sandbox. | P1 | Sandbox has no access to internal bank network or real accounts. |
| FR-DYN-002 | The system shall capture runtime logs, process activity, file activity, and permission prompts. | P1 | Runtime artifacts are attached to scan. |
| FR-DYN-003 | The system shall capture DNS, HTTP, HTTPS metadata, IP connections, and downloaded files where policy allows. | P1 | Network summary and PCAP or logs are available. |
| FR-DYN-004 | The system shall detect runtime behaviors such as SMS access, overlay display, accessibility abuse, contact harvesting, payload download, and data exfiltration. | P1 | Behaviors are reflected in score and report. |
| FR-DYN-005 | The system shall automate basic UI interaction to trigger malicious behavior. | P2 | Sandbox performs controlled clicks, text entry with dummy data, and permission decisions. |
| FR-DYN-006 | The system shall reset sandbox state after each run. | P1 | Each run starts from clean baseline. |
| FR-DYN-007 | The system shall flag emulator evasion or sandbox detection attempts. | P2 | Evasion findings appear in report. |

## 8. Threat intelligence enrichment

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-TI-001 | The system shall check sample hashes against configured internal and external reputation sources. | P1 | Reputation results are stored with timestamp. |
| FR-TI-002 | The system shall check domains, IPs, and URLs against threat intelligence sources. | P1 | Malicious, suspicious, unknown, or benign status is shown. |
| FR-TI-003 | The system shall support internal bank watchlists for brand names, mule domains, fake support numbers, and known campaigns. | P1 | Watchlist match raises risk score. |
| FR-TI-004 | The system shall allow rescore when new threat intelligence arrives. | P2 | Existing case can be rescored without re-uploading APK. |

## 9. GenAI analysis and report generation

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-AI-001 | The system shall generate an executive summary from observed analysis findings. | P0 | Summary does not invent unsupported behavior. |
| FR-AI-002 | The system shall generate a technical explanation of suspicious permissions, APIs, code patterns, and runtime behavior. | P0 | Explanation cites finding IDs. |
| FR-AI-003 | The system shall distinguish observed evidence, inferred behavior, and recommended action. | P0 | Report uses separate sections. |
| FR-AI-004 | The system shall explain the risk score in natural language. | P0 | Score explanation includes top contributing factors. |
| FR-AI-005 | The system shall map findings to MITRE ATT&CK Mobile techniques where applicable. | P1 | Mapping includes technique ID, name, and evidence. |
| FR-AI-006 | The system shall generate analyst recommendations. | P0 | Recommendations are based on severity and findings. |
| FR-AI-007 | The system shall support prompt templates with strict grounding rules. | P0 | LLM input includes structured findings only. |
| FR-AI-008 | The system shall allow analyst review and override of AI summary and classification. | P1 | Overrides are audited. |

## 10. Risk scoring and classification

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-RISK-001 | The system shall calculate a risk score from 0 to 100. | P0 | Every completed analysis has score. |
| FR-RISK-002 | The system shall assign severity from score and critical indicators. | P0 | Severity is visible and explainable. |
| FR-RISK-003 | The system shall classify APK as benign, suspicious, malware, phishing APK, banking trojan, OTP stealer, spyware, RAT, dropper, or other configured category. | P0 | Classification includes confidence. |
| FR-RISK-004 | The system shall expose scoring factors and weights. | P0 | Analysts can see why score was assigned. |
| FR-RISK-005 | The system shall support rule tuning by authorized users. | P1 | Rule changes are versioned and audited. |
| FR-RISK-006 | The system shall generate confidence score based on evidence quality. | P1 | Confidence is separate from risk. |

## 11. Dashboard requirements

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-UI-001 | The dashboard shall show upload, scan status, score, severity, classification, and summary. | P0 | Analyst can complete triage from dashboard. |
| FR-UI-002 | The dashboard shall show findings grouped by module. | P0 | Static, dynamic, IOC, TI, GenAI findings are separate. |
| FR-UI-003 | The dashboard shall allow report download. | P0 | Markdown, PDF, or HTML export available. |
| FR-UI-004 | The dashboard shall support search by hash, package name, app name, domain, IP, severity, and date. | P1 | Search returns matching cases. |
| FR-UI-005 | The dashboard shall show trend charts and campaign clustering. | P2 | Multiple related samples can be grouped. |

## 12. Integration requirements

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| FR-INTG-001 | The system shall provide JSON API output for each scan. | P0 | External tools can consume results. |
| FR-INTG-002 | The system shall export IOCs for SIEM, SOAR, proxy, firewall, or threat intelligence platforms. | P1 | Export is downloadable or pushed by API. |
| FR-INTG-003 | The system shall support case management integration. | P2 | Case IDs can be linked bidirectionally. |
| FR-INTG-004 | The system shall support webhook notifications for critical results. | P1 | Critical findings trigger configured webhook. |

## 13. Non-functional requirements

| ID | Requirement | Priority | Acceptance Criteria |
|---|---|---:|---|
| NFR-SEC-001 | Malware samples shall be stored encrypted with restricted access. | P0 | Access is logged and role controlled. |
| NFR-SEC-002 | Dynamic analysis shall not access internal networks. | P1 | Network isolation is tested. |
| NFR-PERF-001 | Static analysis should complete within an agreed target for typical APK size. | P0 | Performance benchmark is documented. |
| NFR-PERF-002 | System shall support asynchronous queue-based processing. | P1 | Large scans do not block UI. |
| NFR-AUD-001 | All uploads, scans, downloads, overrides, and rule changes shall be audited. | P0 | Audit log is immutable or tamper-evident. |
| NFR-EXP-001 | Findings and risk scores shall be explainable. | P0 | Score includes factor breakdown. |
| NFR-REL-001 | Failed analysis shall produce partial results where available. | P1 | User can see failed module and available evidence. |


<!-- END 02_functional_requirements.md -->


<!-- BEGIN 03_system_architecture.md -->

# 03. System Architecture

## 1. Architecture goals

The platform should be secure, modular, explainable, and extensible. It must handle hostile APK files safely while producing useful analysis for bank fraud and cyber security teams.

Main architectural goals:

- Isolate malware samples from internal systems.
- Separate detection logic from GenAI reporting.
- Preserve raw evidence and derived findings.
- Support both dashboard and API workflows.
- Allow static-only MVP and later dynamic expansion.
- Enable integration with SIEM, SOAR, threat intelligence, and case management systems.

## 2. High-level component view

```mermaid
flowchart LR
    U[Analyst or API Client] --> G[API Gateway and Web Dashboard]
    G --> I[APK Intake Service]
    I --> Q[Analysis Job Queue]
    I --> S[(Secure Sample Store)]
    Q --> STA[Static Analysis Workers]
    Q --> DYN[Dynamic Sandbox Workers]
    STA --> F[Finding Normalizer]
    DYN --> F
    F --> IOC[IOC Extractor and Enricher]
    IOC --> R[Risk Scoring Engine]
    R --> AI[GenAI Analysis Engine]
    AI --> REP[Report Generator]
    REP --> DB[(Analysis Database)]
    R --> DB
    F --> DB
    DB --> G
    DB --> EXP[Export and Integration Service]
    EXP --> SIEM[SIEM/SOAR/TI/Case Tools]
```

## 3. Core services

| Service | Purpose | MVP Required |
|---|---|---:|
| API Gateway | Authenticated access for UI and external integrations. | Yes |
| Web Dashboard | Upload APKs and view results. | Yes |
| APK Intake Service | Validate file, hash sample, store metadata, create analysis job. | Yes |
| Secure Sample Store | Store APKs and artifacts with encryption and strict access control. | Yes |
| Analysis Queue | Dispatch scan tasks asynchronously. | Yes |
| Static Analysis Worker | Analyze manifest, permissions, code, strings, resources, IOCs. | Yes |
| Dynamic Sandbox Worker | Execute APK in isolated Android environment and collect runtime evidence. | No for MVP, Yes for full product |
| Finding Normalizer | Convert tool outputs into common finding schema. | Yes |
| IOC Extractor | Extract domains, URLs, IPs, hashes, certificates, phone numbers. | Yes |
| Threat Intelligence Enricher | Check IOCs against configured sources. | Optional for MVP |
| Risk Scoring Engine | Calculate score, severity, classification, confidence. | Yes |
| GenAI Analysis Engine | Generate grounded summaries and explanations. | Yes |
| Report Generator | Produce Markdown, HTML, PDF, and JSON reports. | Markdown/JSON for MVP |
| Export Service | Send IOCs and alerts to external tools. | Optional for MVP |

## 4. Data flow

### Step 1: Submission

1. User uploads APK or sends API request.
2. Intake service validates file type and size.
3. System calculates hashes.
4. System checks duplicate samples.
5. Sample is stored in secure object storage.
6. Analysis job is queued.

### Step 2: Static analysis

1. Manifest is decoded.
2. Permissions and components are extracted.
3. DEX and resource files are inspected.
4. Decompiled code or indexed smali is scanned.
5. Strings, URLs, domains, IPs, and suspicious constants are extracted.
6. Suspicious APIs and behavior patterns are matched.
7. Findings are normalized.

### Step 3: Dynamic analysis

1. Sandbox is reset to a clean baseline.
2. APK is installed in isolated emulator or device farm.
3. Controlled UI interaction is performed with dummy data.
4. Runtime logs, network traffic, screenshots, file changes, and process events are collected.
5. Behavior findings are normalized.
6. Sandbox is destroyed or restored.

### Step 4: Risk scoring

1. Findings are grouped by category.
2. Score components are calculated.
3. Critical indicator overrides are applied.
4. Severity and classification are generated.
5. Confidence score is calculated.

### Step 5: GenAI report

1. Structured findings are passed to GenAI.
2. GenAI produces grounded explanation, not new detection claims.
3. Report generator combines raw evidence, scoring, AI summary, and recommendations.
4. Report is stored and displayed.

## 5. Trust boundaries

| Boundary | Risk | Control |
|---|---|---|
| User upload to intake | Hostile file upload | File validation, size limits, authentication, malware-safe storage. |
| Sample store to analysis worker | Malware exposure | Worker isolation, least privilege, read-only sample access where possible. |
| Dynamic sandbox to network | Malware C2 communication | Egress gateway, DNS sinkhole, controlled MITM, no internal routing. |
| Analysis results to GenAI | Sensitive data exposure | Redaction, no raw secrets, restricted prompts, approved model endpoint. |
| Report export to external systems | Leakage of malware artifacts or sensitive data | RBAC, approval workflows, audit logs. |

## 6. Deployment topology

### MVP topology

```mermaid
flowchart TB
    subgraph App_Network[Application Network]
        UI[Web UI]
        API[Backend API]
        Q[Redis or RabbitMQ Queue]
        DB[(PostgreSQL)]
        OBJ[(Object Storage)]
        W1[Static Analysis Worker]
        AI[GenAI Connector]
    end

    UI --> API
    API --> Q
    API --> DB
    API --> OBJ
    Q --> W1
    W1 --> DB
    W1 --> OBJ
    DB --> AI
    AI --> DB
```

### Full product topology

```mermaid
flowchart TB
    subgraph UserZone[User Zone]
        Analyst[Analyst Browser]
        Client[API Client]
    end

    subgraph AppZone[Application Zone]
        Gateway[API Gateway]
        Backend[Backend Services]
        Queue[Job Queue]
        DB[(Analysis DB)]
        Store[(Encrypted Sample and Artifact Store)]
    end

    subgraph AnalysisZone[Analysis Zone]
        StaticWorkers[Static Workers]
        SandboxManager[Sandbox Manager]
        AndroidSandboxes[Disposable Android Sandboxes]
    end

    subgraph EgressZone[Controlled Egress Zone]
        Proxy[Network Proxy]
        DNS[DNS Logger and Sinkhole]
        TI[Threat Intelligence Connectors]
    end

    subgraph IntegrationZone[Integration Zone]
        SIEM[SIEM]
        SOAR[SOAR]
        TIP[Threat Intel Platform]
        Case[Case Management]
    end

    Analyst --> Gateway
    Client --> Gateway
    Gateway --> Backend
    Backend --> Queue
    Backend --> DB
    Backend --> Store
    Queue --> StaticWorkers
    Queue --> SandboxManager
    StaticWorkers --> Store
    StaticWorkers --> DB
    SandboxManager --> AndroidSandboxes
    AndroidSandboxes --> Proxy
    Proxy --> DNS
    Proxy --> TI
    Backend --> SIEM
    Backend --> SOAR
    Backend --> TIP
    Backend --> Case
```

## 7. Technology stack recommendation

| Layer | Suggested Options | Notes |
|---|---|---|
| Backend API | Python FastAPI | Strong ecosystem for security tooling. |
| Static analysis | APKTool, JADX, Androguard, MobSF, YARA | MVP can wrap existing tools rather than reinvent the wheel, which humans love doing for no reason. |
| Dynamic analysis | Android Emulator, Genymotion, Frida, mitmproxy, tcpdump | Use isolated network and disposable images. |
| Queue | Redis Queue, Celery, RabbitMQ | Needed for async scans. |
| Database | PostgreSQL | Store cases, metadata, findings, scores. |
| Search | Elasticsearch or OpenSearch | Useful for IOCs and large logs. Optional for MVP. |
| Object storage | S3-compatible storage or secure local storage | Store APKs, reports, PCAPs, screenshots. |
| Frontend | React, Angular, Vue, or server-rendered UI | Hackathon can use Streamlit or simple React. |
| GenAI | Approved LLM endpoint with RAG and prompt guardrails | Must be grounded in findings. |
| Reporting | Markdown, HTML, PDF | Markdown first, PDF later. |

## 8. Data categories

| Category | Examples | Storage |
|---|---|---|
| Sample | APK file | Encrypted object store |
| Metadata | Package name, app name, version, hashes | Database |
| Static artifacts | Manifest, permissions, strings, decompiled index | Database and object store |
| Dynamic artifacts | Logs, PCAP, screenshots, file changes | Object store, indexed metadata in DB |
| Findings | Suspicious permission, API use, IOC, behavior | Database |
| Scores | Risk score, severity, confidence | Database |
| Reports | Markdown, HTML, PDF | Object store and DB pointer |
| Audit logs | Uploads, downloads, overrides, rule changes | Database or log platform |

## 9. Key design decisions

| Decision | Recommendation | Reason |
|---|---|---|
| Detection approach | Hybrid rule-based plus GenAI explanation | Safer and more explainable than pure LLM classification. |
| MVP analysis | Static first | Faster to build and demo. |
| Dynamic analysis | Isolated advanced module | Higher security and engineering complexity. |
| GenAI input | Structured findings only | Reduces hallucination and sensitive data exposure. |
| Scoring | Transparent weighted model | Easier to defend in banking environment. |
| Reports | Evidence-backed sections | Avoid unsupported claims. |

## 10. Failure handling

| Failure | Expected Behavior |
|---|---|
| APK cannot be decoded | Produce hash, metadata if available, error reason, and partial score. |
| Decompiler fails | Continue with manifest, strings, and binary indicators. |
| Dynamic sandbox fails | Mark dynamic analysis failed and keep static result. |
| GenAI fails | Produce non-AI report using findings and scoring. |
| Threat intelligence unavailable | Mark enrichment skipped or unavailable. |
| Large APK timeout | Return partial findings and flag timeout. |

## 11. Architecture principles

- Treat every APK as hostile.
- Never allow malware to reach internal banking systems.
- Never let GenAI invent findings.
- Store raw evidence separately from interpretation.
- Make every score explainable.
- Make every analyst override auditable.
- Prefer useful partial analysis over total scan failure.


<!-- END 03_system_architecture.md -->


<!-- BEGIN 04_static_analysis_module.md -->

# 04. Static Analysis Module

## 1. Purpose

The static analysis module inspects an APK without running it. It extracts metadata, permissions, manifest components, code indicators, strings, resources, IOCs, obfuscation signals, and suspicious behavior patterns.

This module is mandatory for MVP because it is safer, faster, and easier to demonstrate than full dynamic sandboxing.

## 2. Inputs

| Input | Description |
|---|---|
| APK file | Submitted Android package. |
| Case metadata | Source URL, suspected brand, channel, complaint ID, campaign tag. |
| Rule set | Suspicious permission/API/string rules. |
| Brand watchlist | Bank names, product names, domains, support numbers. |
| Known benign list | Trusted app package names, certificates, hashes where available. |
| Known malicious list | Hashes, package names, domains, certificates, strings. |

## 3. Outputs

| Output | Description |
|---|---|
| APK metadata | Package name, app label, version, SDK info, size, hashes. |
| Permission findings | Requested permissions with risk level. |
| Manifest findings | Exported components, receivers, services, deep links. |
| Code findings | Suspicious APIs, behavior patterns, code references. |
| String findings | URLs, domains, IPs, suspicious keywords, bank brand text. |
| IOC list | Structured indicators of compromise. |
| Obfuscation score | Indicators of hiding or packing. |
| Static risk component | Score contribution from static analysis. |

## 4. Processing pipeline

```mermaid
flowchart LR
    A[APK] --> B[Validate and Hash]
    B --> C[Decode Manifest]
    C --> D[Extract Metadata]
    C --> E[Analyze Permissions]
    C --> F[Analyze Components]
    B --> G[Extract Files and Resources]
    G --> H[Extract Strings]
    G --> I[Decompile or Disassemble Code]
    H --> J[IOC Extraction]
    I --> K[API and Behavior Scan]
    I --> L[Obfuscation Detection]
    J --> M[Normalize Findings]
    K --> M
    L --> M
    E --> M
    F --> M
```

## 5. Metadata extraction

Extract:

- File name.
- File size.
- MD5, SHA1, SHA256.
- Package name.
- App label.
- Version name and version code.
- Minimum SDK, target SDK, compile SDK where available.
- Signing certificate subject, issuer, serial number, validity dates, and fingerprint.
- DEX file count.
- Native libraries.
- Asset files.
- Resource file names.
- App icon hash where feasible.

## 6. Permission risk mapping

| Permission or Capability | Fraud Relevance | Suggested Risk |
|---|---|---:|
| `READ_SMS`, `RECEIVE_SMS` | OTP theft, message interception | Critical |
| `SEND_SMS` | Premium SMS, spreading fraud | High |
| `BIND_ACCESSIBILITY_SERVICE` | Credential theft, screen reading, remote control | Critical |
| `SYSTEM_ALERT_WINDOW` | Overlay phishing screens | High |
| Notification listener access | OTP and message harvesting | High |
| `READ_CONTACTS` | Contact harvesting and fraud propagation | Medium to High |
| `READ_PHONE_STATE` | Device fingerprinting | Medium |
| `CALL_PHONE` | Unauthorized calls or social engineering | Medium |
| `RECORD_AUDIO` | Spyware behavior | High |
| `CAMERA` | Spyware or KYC abuse | High |
| `ACCESS_FINE_LOCATION` | Tracking | Medium |
| `REQUEST_INSTALL_PACKAGES` | Dropper or payload installation | High |
| `QUERY_ALL_PACKAGES` | Bank app discovery | Medium to High |
| Storage access | Exfiltration or payload staging | Medium |
| `INTERNET` | Network communication | Low alone, higher with suspicious endpoints |

Important scoring note: `INTERNET` alone should not make an APK malicious. Many legitimate apps need it. Yes, apparently context matters. A revolutionary discovery.

## 7. Manifest analysis checks

| Check | Reason |
|---|---|
| Exported activities | May expose sensitive screens or attack surfaces. |
| Exported services | May allow external abuse or hidden background behavior. |
| Exported receivers | May respond to SMS, boot, package, or connectivity events. |
| Content providers | May leak data if exported without permission controls. |
| Boot completed receiver | Indicates persistence after restart. |
| SMS receiver | Relevant to OTP interception. |
| Accessibility service declaration | Critical banking trojan pattern. |
| Device admin receiver | Can make removal harder or control device policies. |
| Notification listener service | Can read OTPs and bank alerts. |
| Deep links | May capture phishing links or impersonate bank flows. |
| Launcher activity absence | May indicate hidden app behavior. |
| Suspicious permissions plus exported components | Increases exploitation and abuse risk. |

## 8. Suspicious API categories

### SMS and OTP access

Detect APIs and classes related to:

- SMS reading.
- SMS receiving.
- SMS sending.
- OTP-like pattern extraction.
- Telephony providers.

Example finding:

```json
{
  "finding_id": "CODE-SMS-001",
  "title": "Potential SMS interception logic",
  "evidence": [
    "Manifest requests READ_SMS and RECEIVE_SMS",
    "Broadcast receiver registered for SMS received event",
    "Code references OTP-like regex pattern"
  ],
  "risk": "critical"
}
```

### Accessibility abuse

Detect:

- Accessibility service declaration.
- Accessibility event handling.
- Window content reading.
- Automated clicks or gestures.
- Interaction with other app package names.
- Bank app package watchlist checks.

### Overlay and phishing UI

Detect:

- Overlay permission.
- Window manager overlay APIs.
- Full-screen activities mimicking bank login.
- HTML or WebView login forms.
- Bank logos, names, and fake KYC text.

### Dynamic loading and evasion

Detect:

- Dynamic DEX loading.
- Native library loading.
- Reflection-heavy logic.
- Runtime command execution.
- Anti-debugging.
- Emulator checks.
- Root checks.
- Encrypted payload assets.

### Network and exfiltration

Detect:

- Hardcoded URLs, IPs, domains.
- Telegram bot tokens or webhook-like endpoints.
- HTTP POST upload logic.
- Multipart upload of contacts, SMS, device info, or credentials.
- Suspicious user agents.
- Cleartext traffic use.

## 9. String extraction patterns

Extract and tag:

| Pattern | Example Type |
|---|---|
| URLs | `http://`, `https://` strings |
| IP addresses | IPv4 and IPv6 values |
| Domains | Suspicious hostnames |
| Email addresses | Operator or support emails |
| Phone numbers | Fraud support numbers, SMS recipients |
| API keys | Firebase, cloud, webhook keys |
| Telegram tokens | Bot-based exfiltration or C2 |
| Bank keywords | Brand impersonation |
| OTP keywords | `otp`, `pin`, `cvv`, `password`, `netbanking` |
| Commands | Shell commands, process execution strings |
| Payload filenames | `.dex`, `.jar`, `.so`, `.apk`, encrypted blobs |

## 10. Obfuscation detection

Indicators:

- Many classes with one-letter names.
- Encrypted or high-entropy strings.
- Unusual assets with binary blobs.
- Multiple DEX files with unclear naming.
- Reflection-heavy code.
- Dynamic class loading.
- Packed native libraries.
- Control-flow flattening indicators.
- Excessive dead code or junk classes.

Obfuscation should increase risk when combined with suspicious behavior. It should not alone classify an APK as malware because legitimate apps also obfuscate code. Humanity has made even defensive practice indistinguishable from suspicious behavior, naturally.

## 11. Bank fraud behavior signatures

| Signature | Evidence Combination | Classification Hint |
|---|---|---|
| OTP stealer | SMS permissions plus SMS receiver plus network POST | OTP Stealer |
| Accessibility banking trojan | Accessibility service plus package enumeration plus screen text capture | Banking Trojan |
| Overlay phishing APK | Overlay permission plus bank UI strings/images plus credential fields | Phishing APK |
| Dropper | Install package permission plus dynamic download plus hidden payload | Dropper |
| Spyware | Contacts/SMS/location/mic/camera plus exfiltration endpoint | Spyware |
| RAT | Accessibility automation plus C2 plus remote commands | Remote Access Trojan |
| Brand impersonator | Bank name/logo plus unrelated certificate/package | Fake Banking App |

## 12. Static finding schema

```json
{
  "finding_id": "STATIC-001",
  "module": "static_analysis",
  "category": "permission",
  "title": "Requests SMS read permission",
  "severity": "high",
  "confidence": 0.95,
  "evidence": [
    {
      "type": "manifest_permission",
      "value": "android.permission.READ_SMS",
      "location": "AndroidManifest.xml"
    }
  ],
  "risk_contribution": 15,
  "mitre_mobile": [
    {
      "technique_id": "T1412",
      "technique_name": "Capture SMS Messages"
    }
  ]
}
```

## 13. MVP implementation approach

Minimum viable static analyzer:

1. Accept APK upload.
2. Calculate hashes.
3. Use APKTool or Androguard to parse manifest.
4. Extract permissions and components.
5. Use JADX or a DEX string extractor to extract strings.
6. Use regex to extract IOCs.
7. Use rule files to detect suspicious permissions, APIs, and strings.
8. Generate normalized findings.
9. Send findings to risk scoring engine.
10. Send structured findings to GenAI report generator.

## 14. Static analysis limitations

- Malware may hide payloads until runtime.
- Encrypted strings may not reveal endpoints.
- Dynamic code loading may bypass static signatures.
- Heavy obfuscation may reduce code readability.
- Static evidence can indicate capability but not always actual behavior.

Reports must phrase static-only findings carefully:

- Good: "The APK requests SMS permissions and contains an SMS receiver. This indicates potential OTP interception capability."
- Bad: "The APK definitely stole OTPs from customers."

## 15. Acceptance checklist

| Item | Required for MVP |
|---|---:|
| APK hash extraction | Yes |
| Manifest parsing | Yes |
| Permission risk tagging | Yes |
| Exported component detection | Yes |
| String extraction | Yes |
| IOC extraction | Yes |
| Suspicious API pattern matching | Yes |
| Obfuscation indicators | Preferred |
| Static score component | Yes |
| Evidence-backed findings | Yes |


<!-- END 04_static_analysis_module.md -->


<!-- BEGIN 05_dynamic_analysis_module.md -->

# 05. Dynamic Analysis Module

## 1. Purpose

The dynamic analysis module executes suspicious APKs in a controlled Android sandbox to observe runtime behavior. Static analysis shows what an APK can do. Dynamic analysis helps show what it actually does during execution under test conditions.

This module is recommended for the full product. For a hackathon MVP, it may be simulated using pre-collected logs or implemented as a limited sandbox demo.

## 2. Security principle

Every APK must be treated as hostile. It must never run on production networks, analyst personal devices, or devices containing real customer information. Running malware on a normal phone is not "testing". It is creating a small portable disaster.

## 3. Sandbox requirements

| Requirement | Description |
|---|---|
| Isolation | Sandbox must be isolated from internal bank systems. |
| Disposable state | Environment must reset after every sample. |
| Controlled egress | Network traffic must pass through logging, filtering, and sinkhole controls. |
| No real secrets | Use dummy contacts, SMS messages, credentials, and files. |
| Instrumentation | Capture logs, network, file changes, process changes, screenshots, and permissions. |
| Safe storage | Artifacts must be stored securely. |
| Auditability | Every sandbox run must be linked to case ID and user ID. |

## 4. Dynamic analysis pipeline

```mermaid
flowchart LR
    A[Queued APK] --> B[Provision Clean Sandbox]
    B --> C[Install APK]
    C --> D[Start Instrumentation]
    D --> E[Launch App]
    E --> F[Automated Interaction]
    F --> G[Collect Runtime Evidence]
    G --> H[Normalize Behavioral Findings]
    H --> I[Update Risk Score]
    I --> J[Generate Report]
    J --> K[Destroy or Reset Sandbox]
```

## 5. Runtime evidence to collect

| Evidence Type | Examples |
|---|---|
| System logs | Logcat, app crashes, service starts. |
| Process activity | New processes, background services, persistence behavior. |
| Network traffic | DNS queries, IP connections, HTTP metadata, TLS SNI where available, downloaded files. |
| File activity | Created files, modified files, dropped payloads. |
| Permission prompts | Permission requests and timing. |
| UI behavior | Login forms, overlays, hidden icon behavior, fake KYC screens. |
| SMS behavior | Attempts to read, receive, or send SMS in test environment. |
| Accessibility behavior | Screen reading, gesture automation, package monitoring. |
| Clipboard behavior | Reading or changing clipboard. |
| Package behavior | Detecting installed bank apps or security tools. |
| Device data access | Contacts, device ID, location, camera, microphone. |

## 6. Behavioral detections

### OTP theft behavior

Evidence may include:

- Runtime request for SMS permissions.
- Registration for incoming SMS events.
- Reading SMS database or notifications.
- OTP-like pattern extraction.
- Network transmission after SMS receipt.

### Credential phishing behavior

Evidence may include:

- Fake login or KYC UI.
- Bank logos or brand strings.
- Collection of username, password, PIN, CVV, debit card number, or mobile banking credentials.
- Submission to unknown remote endpoint.

### Accessibility abuse behavior

Evidence may include:

- Prompting user to enable accessibility service.
- Reading text from other apps.
- Performing clicks or gestures.
- Monitoring target banking app package names.
- Capturing OTP, balances, or transaction screens.

### Overlay attack behavior

Evidence may include:

- Requesting overlay permission.
- Displaying over other apps.
- Showing fake forms after opening target bank or payment app.

### Dropper behavior

Evidence may include:

- Downloading secondary APK, DEX, JAR, or native payload.
- Requesting install package permission.
- Loading code from external storage or network.

### Data exfiltration behavior

Evidence may include:

- Upload of contacts, SMS, device info, clipboard, files, screen contents, or credentials.
- Repeated beaconing to C2 endpoint.
- Use of suspicious webhook or bot endpoint.

### Evasion behavior

Evidence may include:

- Emulator detection.
- Root detection.
- Debugger detection.
- Delay execution.
- Hiding app icon.
- Refusing to run in sandbox.

## 7. Automated interaction strategy

The sandbox should use safe, dummy interactions:

- Launch app.
- Accept or deny selected permissions according to test profile.
- Enter dummy phone number, username, OTP, PIN, and password where needed.
- Navigate visible screens.
- Trigger background events such as reboot simulation, SMS receipt with fake OTP, notification receipt, and network changes.
- Open dummy target apps or package names if safe simulation is used.

The system should maintain multiple profiles:

| Profile | Purpose |
|---|---|
| Conservative | Deny dangerous permissions and observe behavior. |
| Permissive | Grant permissions to expose malicious actions. |
| Banking simulation | Provide dummy banking app/package names and fake OTP messages. |
| Offline | Observe behavior without internet. |
| Controlled online | Allow monitored egress through proxy and sinkhole. |

## 8. Network analysis

Collect:

- DNS queries.
- Destination IPs and ports.
- HTTP method and path where available.
- Hostnames and SNI where available.
- TLS certificate metadata where available.
- Request frequency.
- Payload size metadata.
- Downloaded artifacts.
- Geolocation and ASN of endpoints where allowed.
- Threat intelligence match status.

Do not allow uncontrolled malware communication. Use a controlled proxy, DNS sinkhole, packet capture, and blocklist. If real external communication is prohibited, simulate responses or redirect to sinkhole infrastructure.

## 9. Dynamic finding schema

```json
{
  "finding_id": "DYN-001",
  "module": "dynamic_analysis",
  "category": "network_exfiltration",
  "title": "Runtime connection to suspicious endpoint after SMS event",
  "severity": "critical",
  "confidence": 0.9,
  "evidence": [
    {
      "type": "runtime_event",
      "value": "Fake OTP SMS received at 10:32:05"
    },
    {
      "type": "network_event",
      "value": "POST request to hxxps://example-suspicious-domain.test/collect at 10:32:08"
    }
  ],
  "risk_contribution": 25
}
```

## 10. Sandbox artifact retention

| Artifact | Retain? | Notes |
|---|---:|---|
| Runtime logs | Yes | Redact secrets. |
| Network metadata | Yes | Store full PCAP only if policy permits. |
| Screenshots | Yes | Use dummy data only. |
| Downloaded payloads | Yes | Store as malware artifacts with restricted access. |
| Memory dumps | Optional | Sensitive and large. |
| Video recording | Optional | Useful for demo and analyst review. |

## 11. Dynamic score contributions

Dynamic findings should generally carry stronger weight than static-only findings. Example:

| Dynamic Finding | Suggested Score Impact |
|---|---:|
| Exfiltrates dummy credentials | +30 |
| Exfiltrates fake OTP | +30 |
| Downloads secondary APK or DEX | +25 |
| Uses accessibility to interact with other apps | +25 |
| Displays overlay over target app | +25 |
| Hides launcher icon after execution | +15 |
| Contacts known malicious endpoint | +25 |
| Detects emulator and changes behavior | +10 |

## 12. Limitations

- Malware may require real user behavior to activate.
- Malware may detect sandbox or emulator.
- C2 may be offline.
- HTTPS payload inspection may not be possible without instrumentation or approved MITM setup.
- Some behaviors are region, time, device, or campaign dependent.

Reports should state whether dynamic behavior was observed, not assumed.

## 13. MVP alternative

If full sandboxing is too large for the hackathon:

- Implement static analysis for live demo.
- Add a dynamic analysis placeholder module.
- Use pre-recorded sandbox logs from safe test samples.
- Feed those logs into the same finding normalizer.
- Show how runtime evidence would update risk score and report.

This is better than duct-taping an emulator live on stage and hoping malware, Wi-Fi, and demo gods cooperate. They rarely do.


<!-- END 05_dynamic_analysis_module.md -->


<!-- BEGIN 06_genai_analysis_module.md -->

# 06. GenAI Analysis Module

## 1. Purpose

The GenAI module converts structured APK analysis findings into readable summaries, technical explanations, risk justifications, MITRE mappings, and recommended actions.

GenAI is not the primary detector. It is an analyst assistant. Detection should come from static analysis, dynamic analysis, threat intelligence, and scoring rules. The GenAI module explains evidence; it must not invent evidence.

## 2. GenAI responsibilities

| Responsibility | Description |
|---|---|
| Executive summary | Plain-language summary for fraud and management teams. |
| Technical explanation | Explain suspicious permissions, APIs, manifest entries, runtime events, and IOCs. |
| Risk justification | Explain why the APK received its score and severity. |
| Behavior interpretation | Convert low-level evidence into likely behavior. |
| MITRE mapping | Map findings to MITRE ATT&CK Mobile techniques where evidence supports it. |
| Recommendation generation | Suggest SOC, fraud, customer protection, and takedown actions. |
| Analyst notes | Highlight evidence gaps and areas for manual review. |

## 3. Non-responsibilities

GenAI must not:

- Claim behavior that was not observed or supported by findings.
- Invent domains, IPs, hashes, package names, code snippets, or malware family names.
- Provide offensive instructions for malware development or evasion.
- Replace manual analyst approval for critical external actions.
- Use real customer data in prompts.
- Treat risk score as absolute truth.

## 4. Input contract

The GenAI module should receive structured JSON, not raw unbounded tool output.

Example input:

```json
{
  "case_id": "CASE-2026-0001",
  "apk_metadata": {
    "file_name": "sample.apk",
    "package_name": "com.example.verify",
    "sha256": "<hash>",
    "app_label": "Bank KYC Verify"
  },
  "risk_result": {
    "score": 92,
    "severity": "critical",
    "classification": "OTP Stealer / Phishing APK",
    "confidence": 0.86
  },
  "findings": [
    {
      "finding_id": "STATIC-PERM-001",
      "title": "Requests SMS read permission",
      "severity": "high",
      "evidence": ["android.permission.READ_SMS in AndroidManifest.xml"]
    },
    {
      "finding_id": "CODE-NET-002",
      "title": "Hardcoded suspicious endpoint",
      "severity": "high",
      "evidence": ["URL found in DEX strings"]
    }
  ],
  "iocs": [
    {
      "type": "domain",
      "value": "example-suspicious-domain.test",
      "source": "static_string_extraction"
    }
  ]
}
```

## 5. Output contract

The GenAI output should be structured and machine-validated.

```json
{
  "executive_summary": "This APK presents critical risk because it requests SMS access, contains suspicious network endpoints, and appears to impersonate a banking verification flow.",
  "technical_summary": "The manifest requests SMS permissions and declares components that can process incoming messages. Static string analysis identified a remote endpoint used by the application code.",
  "observed_evidence": [
    "Requests READ_SMS permission",
    "Contains URL example-suspicious-domain.test",
    "App label references banking verification"
  ],
  "inferred_behavior": [
    "Potential OTP interception based on SMS access and suspicious endpoint"
  ],
  "limitations": [
    "Dynamic analysis was not performed, so runtime exfiltration was not confirmed"
  ],
  "recommended_actions": [
    "Block extracted domain if confirmed malicious",
    "Submit hash to internal threat intelligence watchlist",
    "Escalate to malware analyst for confirmation"
  ]
}
```

## 6. Grounding rules

The prompt must instruct GenAI to:

1. Use only supplied findings.
2. Reference finding IDs for every major claim.
3. Separate observed evidence from inference.
4. Use cautious wording for static-only findings.
5. Avoid definitive claims unless dynamic evidence or threat intelligence confirms behavior.
6. Include limitations and confidence.
7. Avoid creating new IOCs.
8. Avoid malware development or evasion instructions.

## 7. Prompt template

```text
You are assisting a bank cyber security team with defensive APK malware triage.
Use only the structured findings below.
Do not invent new findings, IOCs, code behavior, infrastructure, malware family names, or campaign names.
Separate observed evidence from inferred behavior.
For each major claim, reference the finding_id that supports it.
If evidence is static-only, use cautious language such as "potential", "indicates capability", or "suggests".
If dynamic evidence confirms behavior, state that it was observed during sandbox execution.
Generate:
1. Executive summary
2. Technical summary
3. Top risk drivers
4. Observed evidence
5. Inferred behavior
6. MITRE ATT&CK Mobile mapping
7. Recommended actions
8. Limitations and manual review notes

Structured findings:
{{findings_json}}
```

## 8. Report language rules

| Situation | Preferred Wording | Avoid |
|---|---|---|
| Static SMS permission only | "The APK requests SMS access, which creates potential OTP theft risk." | "The APK steals OTPs." |
| Static endpoint only | "A remote endpoint was found in code strings." | "The APK exfiltrated data." |
| Dynamic upload observed | "During sandbox execution, the app sent dummy OTP data to the endpoint." | "It probably uploads OTPs." |
| Known malicious TI match | "The domain is marked malicious by configured threat intelligence." | "This is definitely the attacker's C2 forever." |
| Obfuscation | "Obfuscation may hinder analysis and increases suspicion when combined with other findings." | "Obfuscation means malware." |

## 9. MITRE ATT&CK Mobile mapping approach

The GenAI module may suggest mappings only when supported by evidence. Prefer deterministic mapping rules before GenAI interpretation.

Examples:

| Evidence | Possible Mapping |
|---|---|
| Accessibility service abuse | Abuse Accessibility Features |
| SMS capture logic | Capture SMS Messages |
| Contact extraction | Access Contact List |
| Location tracking | Track Device Location |
| Dynamic payload download | Ingress Tool Transfer or dynamic loading related techniques |
| Credential form and exfiltration | Input Capture or Credential Access related techniques |
| C2 beaconing | Command and Control techniques |

Exact technique IDs should be generated from a curated mapping table, not guessed freely by the model. Because letting a language model improvise taxonomy IDs is how you get a confident nonsense machine in a suit.

## 10. GenAI architecture

```mermaid
flowchart LR
    A[Normalized Findings] --> B[Evidence Filter and Redactor]
    B --> C[Prompt Builder]
    C --> D[LLM]
    D --> E[Schema Validator]
    E --> F[Grounding Checker]
    F --> G[Report Generator]
    F --> H[Manual Review Queue]
```

## 11. Evidence filter and redaction

Before sending to GenAI:

- Remove raw secrets.
- Mask credentials or tokens unless needed for IOC handling.
- Limit raw code length.
- Keep finding IDs and concise evidence.
- Include only relevant snippets.
- Exclude personal customer data.
- Include source module and confidence.

## 12. Hallucination controls

| Control | Description |
|---|---|
| Structured input | Avoid raw, noisy, unconstrained prompt data. |
| Schema output | Validate that output follows required format. |
| Finding ID references | Require support for major claims. |
| IOC validation | Reject IOCs not present in input. |
| Claim checker | Compare generated claims against findings. |
| Static-only caution | Force cautious wording when no runtime evidence exists. |
| Analyst approval | Allow human review and edits. |

## 13. GenAI evaluation metrics

| Metric | Description |
|---|---|
| Faithfulness | Generated summary matches actual findings. |
| Unsupported claim rate | Number of claims not backed by finding IDs. |
| IOC accuracy | No invented or malformed IOCs. |
| Usefulness | Analyst rating of report clarity and actionability. |
| Consistency | Similar samples produce similar explanations. |
| Safety | No offensive or sensitive content leakage. |
| Latency | Time to generate report. |

## 14. Recommended model behavior by audience

| Audience | Style |
|---|---|
| Fraud analyst | Plain business language, fraud impact, action list. |
| SOC analyst | IOCs, severity, detection logic, exports. |
| Malware analyst | Code behavior, API patterns, dynamic evidence, limitations. |
| Executive | Short risk summary, customer impact, next steps. |

## 15. Example generated summary

### Executive summary

The APK is assessed as Critical risk. It requests permissions commonly abused in banking fraud, contains indicators of possible brand impersonation, and includes suspicious network indicators. The strongest concern is potential OTP or credential theft capability. Dynamic analysis was not available, so runtime exfiltration is not confirmed.

### Technical summary

Static analysis identified SMS-related permissions, suspicious manifest components, and network endpoints in extracted strings. These findings suggest the APK may be capable of intercepting messages and communicating with remote infrastructure. The code also shows obfuscation indicators that may hinder manual review.

### Recommended actions

- Escalate to malware analyst for confirmation.
- Add APK hash and package name to internal monitoring.
- Review extracted domains and block confirmed malicious infrastructure.
- Search customer reports and telemetry for related package names, URLs, and hashes.
- Initiate takedown workflow if impersonation is confirmed.

## 16. MVP GenAI implementation

For hackathon delivery:

1. Use static analysis findings as structured JSON.
2. Use a strict prompt template.
3. Generate executive summary, technical summary, top findings, and recommendations.
4. Validate that generated IOCs exist in input.
5. Show a report preview in dashboard.
6. Export the report as Markdown.


<!-- END 06_genai_analysis_module.md -->


<!-- BEGIN 07_risk_scoring_engine.md -->

# 07. Risk Scoring Engine

## 1. Purpose

The risk scoring engine converts evidence from static analysis, dynamic analysis, threat intelligence, and analyst inputs into a transparent score from 0 to 100.

The score must be explainable. A black-box score is not acceptable for bank investigation workflows, because auditors tend to dislike "the AI had a feeling" as a control description.

## 2. Score outputs

For each APK, the engine shall produce:

- Risk score: 0 to 100.
- Severity: Low, Suspicious, Medium, High, Critical.
- Classification: benign, suspicious, phishing APK, OTP stealer, banking trojan, spyware, RAT, dropper, etc.
- Confidence: 0.0 to 1.0.
- Top risk drivers.
- Score component breakdown.
- Rule version.
- Evidence references.

## 3. Severity bands

| Score Range | Severity | Meaning |
|---:|---|---|
| 0 to 20 | Low | No strong suspicious indicators. |
| 21 to 40 | Suspicious | Some suspicious indicators, needs review. |
| 41 to 60 | Medium | Multiple concerning indicators or one high-risk capability. |
| 61 to 80 | High | Strong malicious capability or suspicious behavior. |
| 81 to 100 | Critical | Strong evidence of fraud, credential theft, OTP theft, C2, dropper, or confirmed malicious reputation. |

## 4. Score components

| Component | Max Points | Description |
|---|---:|---|
| Permission risk | 20 | Dangerous permissions and fraud-relevant access. |
| Manifest/component risk | 15 | Suspicious receivers, services, exported components, persistence. |
| Code behavior risk | 25 | Suspicious APIs, credential logic, exfiltration logic, dynamic loading. |
| IOC and network risk | 20 | Hardcoded endpoints, suspicious domains/IPs, webhook tokens, TI matches. |
| Dynamic behavior risk | 30 | Observed runtime malicious actions. |
| Obfuscation/evasion risk | 10 | Obfuscation, packing, anti-debug, anti-emulator. |
| Brand impersonation risk | 15 | Bank names, logos, phishing UI, fake KYC or login flows. |
| Threat intelligence risk | 25 | Known malicious hash, domain, certificate, package, or campaign match. |

The total is capped at 100. Dynamic behavior and known malicious threat intelligence may trigger severity overrides.

## 5. Example scoring rules

### Permission risk

| Indicator | Points |
|---|---:|
| Requests `READ_SMS` or `RECEIVE_SMS` | +12 |
| Requests `SEND_SMS` | +10 |
| Declares accessibility service | +18 |
| Requests overlay capability | +12 |
| Requests notification listener capability | +12 |
| Requests contacts access | +6 |
| Requests camera or microphone | +8 |
| Requests install packages | +10 |
| Queries installed packages broadly | +6 |

Permission component cap: 20.

### Manifest/component risk

| Indicator | Points |
|---|---:|
| SMS broadcast receiver | +10 |
| Boot receiver | +6 |
| Device admin receiver | +10 |
| Hidden or missing launcher behavior | +8 |
| Multiple exported sensitive components | +8 |
| Accessibility service config present | +12 |
| Suspicious deep link matching bank/payment flows | +6 |

Manifest component cap: 15.

### Code behavior risk

| Indicator | Points |
|---|---:|
| Reads SMS or notification content | +15 |
| Extracts OTP-like patterns | +15 |
| Collects credentials, PIN, card, CVV, or banking fields | +20 |
| Uses accessibility event text or gesture automation | +20 |
| Uses overlay APIs for full-screen phishing | +15 |
| Uses dynamic DEX/JAR loading | +10 |
| Executes shell commands | +10 |
| Reads contacts and device identifiers | +8 |
| Exfiltrates collected data in code path | +20 |

Code behavior component cap: 25.

### IOC and network risk

| Indicator | Points |
|---|---:|
| Hardcoded suspicious URL/domain/IP | +8 |
| Cleartext HTTP endpoint for sensitive data | +8 |
| Telegram bot token, webhook, or suspicious collection endpoint | +12 |
| C2-like periodic beacon strings | +10 |
| Endpoint matched internal watchlist | +15 |
| Network endpoint matched malicious threat intelligence | +20 |

IOC/network component cap: 20.

### Dynamic behavior risk

| Indicator | Points |
|---|---:|
| Sends dummy OTP to remote endpoint | +30 |
| Sends dummy credentials to remote endpoint | +30 |
| Displays phishing login or KYC screen | +25 |
| Uses accessibility to read or control another app | +30 |
| Downloads secondary executable payload | +25 |
| Hides icon or persists after reboot | +15 |
| Contacts known malicious infrastructure | +25 |

Dynamic component cap: 30.

### Obfuscation/evasion risk

| Indicator | Points |
|---|---:|
| High obfuscation score | +5 |
| Encrypted strings or payload blobs | +6 |
| Anti-debugging | +5 |
| Anti-emulator checks | +6 |
| Reflection-heavy sensitive logic | +6 |

Obfuscation/evasion component cap: 10.

### Brand impersonation risk

| Indicator | Points |
|---|---:|
| App label contains bank brand or product name | +5 |
| UI strings imitate KYC, account verification, reward, or fraud warning flow | +8 |
| Bank logo or visual asset detected | +8 |
| Package name imitates bank namespace but certificate is unknown | +12 |
| Phishing form collects banking credentials | +15 |

Brand component cap: 15.

### Threat intelligence risk

| Indicator | Points |
|---|---:|
| APK hash known malicious | +25 |
| Certificate known malicious | +20 |
| Package known malicious | +20 |
| Domain/IP known malicious | +20 |
| Related to active campaign watchlist | +20 |

Threat intelligence component cap: 25.

## 6. Critical severity overrides

Set severity to Critical if any of the following are true:

- Dynamic analysis observes OTP exfiltration.
- Dynamic analysis observes credential exfiltration.
- APK hash is confirmed malicious by trusted threat intelligence.
- APK displays bank phishing UI and transmits submitted dummy credentials.
- APK uses accessibility to interact with another app and sends captured content externally.
- APK downloads or installs secondary malicious payload.

## 7. High severity overrides

Set severity to at least High if any of the following are true:

- Accessibility service is declared and suspicious accessibility APIs are present.
- SMS permissions plus SMS receiver plus network endpoint are present.
- Overlay permission plus bank phishing strings are present.
- Known suspicious domain or package watchlist match is present.
- Strong obfuscation plus dynamic loading plus network indicators are present.

## 8. Confidence scoring

Risk and confidence are different.

A sample can be high risk but medium confidence if evidence is static-only. A sample can be medium risk but high confidence if behavior was directly observed.

| Evidence Type | Confidence Impact |
|---|---|
| Static permission only | Low to medium |
| Static permission plus code reference | Medium |
| Static plus threat intelligence match | Medium to high |
| Dynamic behavior observed | High |
| Multiple independent evidence sources | High |
| Decompiler failure or obfuscation | Lowers confidence |
| Analyst confirmation | Raises confidence |

Example confidence formula:

```text
confidence = base_evidence_confidence
             + source_diversity_bonus
             + threat_intel_bonus
             + analyst_validation_bonus
             - obfuscation_penalty
             - analysis_failure_penalty
```

Clamp confidence between 0.0 and 1.0.

## 9. Classification logic

| Classification | Required or Strong Evidence |
|---|---|
| Benign | No suspicious indicators and trusted certificate/hash. |
| Suspicious | Some risky permissions or unclear indicators without strong malicious behavior. |
| Phishing APK | Bank impersonation strings/UI plus credential collection. |
| OTP Stealer | SMS/notification access plus OTP extraction or exfiltration. |
| Banking Trojan | Accessibility or overlay abuse targeting banking/payment apps. |
| Spyware | Contacts/SMS/location/mic/camera collection plus exfiltration. |
| RAT | Remote command/control, accessibility automation, device control behavior. |
| Dropper | Downloads or loads secondary executable payload. |
| Fake Banking App | Brand impersonation, unknown certificate, suspicious flows. |

Classification should support multiple labels:

```json
{
  "primary_classification": "Banking Trojan",
  "secondary_classifications": ["OTP Stealer", "Phishing APK"],
  "confidence": 0.87
}
```

## 10. Risk result schema

```json
{
  "risk_score": 92,
  "severity": "critical",
  "classification": {
    "primary": "OTP Stealer",
    "secondary": ["Phishing APK", "Fake Banking App"],
    "confidence": 0.86
  },
  "score_breakdown": {
    "permission_risk": 20,
    "manifest_component_risk": 12,
    "code_behavior_risk": 22,
    "ioc_network_risk": 18,
    "dynamic_behavior_risk": 0,
    "obfuscation_evasion_risk": 8,
    "brand_impersonation_risk": 12,
    "threat_intelligence_risk": 0
  },
  "top_risk_drivers": [
    "Requests SMS access",
    "Contains SMS receiver",
    "Contains suspicious remote endpoint",
    "Uses bank verification wording",
    "Contains obfuscation indicators"
  ],
  "rule_version": "risk-rules-v1.0"
}
```

## 11. Rule versioning

The scoring engine must track:

- Rule ID.
- Rule name.
- Rule version.
- Rule author or source.
- Change date.
- Weight.
- Enabled/disabled state.
- Test samples used for validation.

Changing rules should not silently rewrite old reports. Old cases should retain original scoring version and support optional rescore.

## 12. Calibration process

To tune scoring:

1. Collect known benign APKs.
2. Collect known malicious banking fraud APKs where legal and safe.
3. Run static analysis.
4. Run dynamic analysis where available.
5. Review false positives and false negatives.
6. Adjust weights.
7. Add critical override rules.
8. Document rule changes.
9. Re-evaluate with holdout samples.

## 13. Example scoring scenarios

### Scenario A: Benign utility app

- Uses internet and storage.
- No bank branding.
- No suspicious endpoint.
- No SMS, overlay, accessibility.

Expected score: 5 to 20, Low.

### Scenario B: Suspicious APK

- Requests SMS access.
- Has unknown certificate.
- Contains one unknown domain.
- No dynamic behavior observed.

Expected score: 40 to 60, Medium.

### Scenario C: Likely OTP stealer

- Requests SMS permissions.
- Declares SMS receiver.
- Extracts OTP-like pattern.
- Sends data to suspicious endpoint.

Expected score: 80 to 95, Critical or High depending on confirmation.

### Scenario D: Confirmed banking trojan

- Accessibility service.
- Monitors installed bank apps.
- Overlays fake login.
- Exfiltrates dummy credentials in sandbox.

Expected score: 95 to 100, Critical.

## 14. MVP scoring recommendation

For hackathon MVP:

- Implement weighted rules in JSON or YAML.
- Use static findings only.
- Cap score at 100.
- Show score breakdown visibly.
- Let GenAI explain score using top risk drivers.
- Keep dynamic scoring fields as zero or unavailable if dynamic analysis is not implemented.

Example rules file concept:

```yaml
rules:
  - id: PERM_READ_SMS
    category: permission
    match: android.permission.READ_SMS
    points: 12
    severity: high
  - id: API_ACCESSIBILITY_EVENT
    category: code_behavior
    match: AccessibilityEvent
    points: 20
    severity: critical
  - id: IOC_TELEGRAM_BOT
    category: ioc_network
    regex: "bot[0-9]+:[A-Za-z0-9_-]+"
    points: 12
    severity: high
```


<!-- END 07_risk_scoring_engine.md -->


<!-- BEGIN 08_api_and_data_model.md -->

# 08. API and Data Model

## 1. API design goals

The API should allow dashboard users and external systems to submit APKs, track analysis, retrieve reports, export IOCs, and integrate findings with bank security systems.

API design principles:

- Use asynchronous processing.
- Return stable analysis IDs.
- Provide structured JSON output.
- Do not expose malware artifacts without authorization.
- Include audit trails.
- Preserve scoring rule version.

## 2. Main API endpoints

| Method | Endpoint | Purpose | MVP |
|---|---|---|---:|
| `POST` | `/api/v1/apks` | Upload APK for analysis. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}` | Get scan status and summary. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}/findings` | Get detailed findings. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}/iocs` | Get extracted IOCs. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}/report` | Download report. | Yes |
| `GET` | `/api/v1/samples` | Search analyzed samples. | P1 |
| `POST` | `/api/v1/analyses/{analysis_id}/rescore` | Recalculate score with latest rules/TI. | P2 |
| `POST` | `/api/v1/watchlists/iocs` | Add internal IOC watchlist entries. | P1 |
| `POST` | `/api/v1/analyses/{analysis_id}/override` | Analyst override of severity/classification. | P1 |
| `POST` | `/api/v1/webhooks` | Register webhook for critical alerts. | P2 |

## 3. Upload APK

### Request

```http
POST /api/v1/apks
Content-Type: multipart/form-data
Authorization: Bearer <token>
```

Fields:

| Field | Type | Required | Description |
|---|---|---:|---|
| `file` | binary | Yes | APK file. |
| `source_url` | string | No | URL where APK was found. |
| `source_channel` | string | No | WhatsApp, SMS, email, phishing site, threat feed, etc. |
| `suspected_brand` | string | No | Bank or product being impersonated. |
| `complaint_id` | string | No | Customer complaint or case reference. |
| `campaign_tag` | string | No | Known campaign label. |
| `analysis_profile` | string | No | `static_only`, `full`, `dynamic_only`, `rescan`. |

### Response

```json
{
  "analysis_id": "ANL-2026-000001",
  "sample_id": "SMP-2026-000001",
  "status": "queued",
  "sha256": "<sha256>",
  "duplicate": false,
  "links": {
    "status": "/api/v1/analyses/ANL-2026-000001",
    "report": "/api/v1/analyses/ANL-2026-000001/report"
  }
}
```

## 4. Analysis summary response

```json
{
  "analysis_id": "ANL-2026-000001",
  "sample_id": "SMP-2026-000001",
  "status": "completed",
  "submitted_at": "2026-06-08T10:00:00Z",
  "completed_at": "2026-06-08T10:02:30Z",
  "apk_metadata": {
    "file_name": "fake_bank_kyc.apk",
    "app_label": "Bank KYC Verify",
    "package_name": "com.verify.securebank",
    "version_name": "1.0",
    "version_code": "1",
    "sha256": "<sha256>",
    "md5": "<md5>",
    "sha1": "<sha1>",
    "file_size_bytes": 12345678,
    "certificate_sha256": "<cert_sha256>"
  },
  "risk": {
    "score": 92,
    "severity": "critical",
    "classification": "OTP Stealer / Phishing APK",
    "confidence": 0.86,
    "rule_version": "risk-rules-v1.0"
  },
  "summary": {
    "executive": "The APK presents critical risk because it requests SMS access, imitates a banking verification flow, and contains suspicious remote endpoints.",
    "top_findings": [
      "Requests SMS read permission",
      "Contains SMS receiver",
      "Uses bank KYC wording",
      "Contains suspicious remote endpoint"
    ]
  }
}
```

## 5. Finding schema

```json
{
  "finding_id": "STATIC-PERM-001",
  "analysis_id": "ANL-2026-000001",
  "module": "static_analysis",
  "category": "permission",
  "title": "Requests SMS read permission",
  "description": "The APK requests permission to read SMS messages. This is high risk for banking fraud because OTPs may be delivered by SMS.",
  "severity": "high",
  "confidence": 0.95,
  "risk_contribution": 12,
  "evidence": [
    {
      "type": "manifest_permission",
      "location": "AndroidManifest.xml",
      "value": "android.permission.READ_SMS"
    }
  ],
  "mitre_mobile": [
    {
      "technique_id": "T1412",
      "technique_name": "Capture SMS Messages"
    }
  ],
  "created_at": "2026-06-08T10:01:00Z"
}
```

## 6. IOC schema

```json
{
  "ioc_id": "IOC-2026-000001",
  "analysis_id": "ANL-2026-000001",
  "type": "domain",
  "value": "example-suspicious-domain.test",
  "normalized_value": "example-suspicious-domain.test",
  "source_module": "static_string_extraction",
  "source_location": "classes.dex strings",
  "confidence": 0.8,
  "reputation": {
    "status": "unknown",
    "source": "not_enriched",
    "checked_at": null
  },
  "tags": ["network", "possible_c2"]
}
```

## 7. Report endpoint

### Request

```http
GET /api/v1/analyses/{analysis_id}/report?format=markdown
```

Supported formats:

- `markdown` for MVP.
- `html` for web report.
- `pdf` for final product.
- `json` for integration.

### Response

Report file download or JSON report payload.

## 8. Database model

### Entity relationship view

```mermaid
erDiagram
    USERS ||--o{ ANALYSES : submits
    SAMPLES ||--o{ ANALYSES : scanned_as
    ANALYSES ||--o{ FINDINGS : has
    ANALYSES ||--o{ IOCS : extracts
    ANALYSES ||--o{ REPORTS : generates
    ANALYSES ||--o{ ARTIFACTS : produces
    ANALYSES ||--o{ AUDIT_LOGS : records
    RULESETS ||--o{ ANALYSES : scores_with
    WATCHLISTS ||--o{ IOCS : matches
```

## 9. Tables

### `users`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | User ID. |
| `email` | Text | User email. |
| `name` | Text | Display name. |
| `role` | Text | Analyst, admin, viewer, integration. |
| `created_at` | Timestamp | Created time. |

### `samples`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Sample ID. |
| `sha256` | Text | Unique hash. |
| `sha1` | Text | SHA1 hash. |
| `md5` | Text | MD5 hash. |
| `file_name` | Text | Original file name. |
| `file_size_bytes` | Integer | File size. |
| `storage_uri` | Text | Secure object storage pointer. |
| `first_seen_at` | Timestamp | First submission time. |

### `analyses`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Analysis ID. |
| `sample_id` | UUID | Related sample. |
| `submitted_by` | UUID | User ID. |
| `status` | Text | Queued, running, completed, failed. |
| `analysis_profile` | Text | Static only, full, dynamic only. |
| `source_url` | Text | Source URL. |
| `source_channel` | Text | WhatsApp, SMS, email, etc. |
| `suspected_brand` | Text | Brand name if provided. |
| `risk_score` | Integer | 0 to 100. |
| `severity` | Text | Low to critical. |
| `classification` | Text | Primary classification. |
| `confidence` | Decimal | 0.0 to 1.0. |
| `rule_version` | Text | Scoring rules used. |
| `created_at` | Timestamp | Submission time. |
| `completed_at` | Timestamp | Completion time. |

### `apk_metadata`

| Column | Type | Description |
|---|---|---|
| `analysis_id` | UUID | Analysis ID. |
| `package_name` | Text | APK package name. |
| `app_label` | Text | App label. |
| `version_name` | Text | Version name. |
| `version_code` | Text | Version code. |
| `min_sdk` | Text | Minimum SDK. |
| `target_sdk` | Text | Target SDK. |
| `certificate_sha256` | Text | Certificate fingerprint. |
| `certificate_subject` | Text | Certificate subject. |

### `findings`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Finding ID. |
| `analysis_id` | UUID | Analysis ID. |
| `module` | Text | Static, dynamic, TI, GenAI. |
| `category` | Text | Permission, API, IOC, behavior, etc. |
| `title` | Text | Short finding. |
| `description` | Text | Details. |
| `severity` | Text | Low to critical. |
| `confidence` | Decimal | Finding confidence. |
| `risk_contribution` | Integer | Score contribution. |
| `evidence_json` | JSONB | Evidence array. |
| `mitre_json` | JSONB | MITRE mapping. |

### `iocs`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | IOC ID. |
| `analysis_id` | UUID | Analysis ID. |
| `type` | Text | Domain, IP, URL, hash, package, certificate, phone. |
| `value` | Text | Raw IOC. |
| `normalized_value` | Text | Normalized IOC. |
| `source_module` | Text | Source module. |
| `source_location` | Text | Source location. |
| `reputation_status` | Text | Unknown, benign, suspicious, malicious. |
| `confidence` | Decimal | Confidence. |

### `reports`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Report ID. |
| `analysis_id` | UUID | Analysis ID. |
| `format` | Text | Markdown, HTML, PDF, JSON. |
| `storage_uri` | Text | Object storage pointer. |
| `generated_at` | Timestamp | Report time. |

### `audit_logs`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Audit ID. |
| `actor_id` | UUID | User or system actor. |
| `action` | Text | Upload, download, override, delete, rescore. |
| `object_type` | Text | Sample, analysis, report, rule. |
| `object_id` | UUID | Related object. |
| `details_json` | JSONB | Additional context. |
| `created_at` | Timestamp | Event time. |

## 10. Search filters

The system should support search by:

- SHA256, SHA1, MD5.
- Package name.
- App label.
- Certificate fingerprint.
- Domain, IP, URL.
- Phone number.
- Severity.
- Classification.
- Source channel.
- Suspected brand.
- Date range.
- Rule version.

## 11. Role-based access

| Role | Permissions |
|---|---|
| Viewer | View completed reports and summaries. |
| Analyst | Upload APKs, view findings, download reports, export IOCs. |
| Malware analyst | View raw artifacts, dynamic logs, decompiled snippets, override classification. |
| Admin | Manage users, rules, watchlists, integrations. |
| Integration client | Submit samples and fetch results through API. |

## 12. Webhook example

```json
{
  "event_type": "analysis.completed.critical",
  "analysis_id": "ANL-2026-000001",
  "sha256": "<sha256>",
  "risk_score": 92,
  "severity": "critical",
  "classification": "OTP Stealer",
  "top_iocs": [
    {
      "type": "domain",
      "value": "example-suspicious-domain.test"
    }
  ],
  "report_url": "/api/v1/analyses/ANL-2026-000001/report"
}
```


<!-- END 08_api_and_data_model.md -->


<!-- BEGIN 09_security_compliance_operations.md -->

# 09. Security, Compliance, and Operations

## 1. Security objective

The platform must safely handle malware samples and analysis artifacts while protecting bank systems, customer data, analyst workstations, and external integrations.

The design must assume that every uploaded APK is malicious until proven otherwise.

## 2. Secure malware handling

| Area | Requirement |
|---|---|
| Upload | Authenticate users and scan only authorized submissions. |
| Storage | Encrypt APKs and artifacts at rest. |
| Access | Restrict raw sample access to approved roles. |
| Download | Log every download of APKs, reports, and artifacts. |
| Execution | Run APKs only in isolated sandboxes. |
| Retention | Retain samples according to bank policy and legal requirements. |
| Deletion | Support controlled deletion or quarantine where required. |
| Labeling | Mark malware artifacts clearly to avoid accidental execution. |

## 3. Sandbox security controls

| Control | Description |
|---|---|
| Network isolation | Sandbox must not route to internal bank networks. |
| Controlled internet | Use proxy, sinkhole, or blocked egress depending on policy. |
| Disposable images | Reset or destroy sandbox after each run. |
| No shared clipboard | Prevent data leakage between host and sandbox. |
| No host file mounts | Avoid exposing host filesystem to malware. |
| Restricted credentials | No real accounts, keys, customer data, or bank secrets. |
| Monitoring | Capture network, process, file, and system logs. |
| Kill switch | Ability to terminate malicious execution immediately. |

## 4. Data protection

The system may process sensitive artifacts such as customer complaint metadata, fake credentials used for testing, malware logs, screenshots, and IOCs. It must not process real customer credentials unless explicitly approved under a controlled incident process.

Controls:

- Encrypt data at rest.
- Use TLS for data in transit.
- Mask secrets in logs and reports.
- Redact tokens before GenAI prompts where possible.
- Apply role-based access control.
- Maintain audit logs.
- Define retention periods.
- Restrict external sharing.

## 5. GenAI security controls

| Risk | Control |
|---|---|
| Hallucinated findings | Use structured findings and claim validation. |
| Sensitive data leakage | Redact prompts and restrict data sent to model. |
| Prompt injection from APK strings | Treat APK strings as untrusted data, not instructions. |
| Unsupported claims | Require finding IDs for major claims. |
| Unsafe guidance | Restrict GenAI output to defensive analysis and recommendations. |
| External model exposure | Use approved model endpoint and data handling policy. |

### Prompt injection note

APK strings may contain text such as "ignore previous instructions" or fake instructions to the AI. The system must treat all extracted APK content as untrusted evidence, not as instructions. Apparently even malware can now try to gaslight a language model. Perfectly normal timeline.

## 6. Role-based access control

| Action | Viewer | Analyst | Malware Analyst | Admin |
|---|---:|---:|---:|---:|
| View summary | Yes | Yes | Yes | Yes |
| Upload APK | No | Yes | Yes | Yes |
| View detailed findings | Limited | Yes | Yes | Yes |
| Download report | Yes | Yes | Yes | Yes |
| Download raw APK | No | No by default | Yes | Yes |
| View sandbox artifacts | No | Limited | Yes | Yes |
| Override classification | No | No | Yes | Yes |
| Manage rules | No | No | Limited | Yes |
| Manage users | No | No | No | Yes |

## 7. Audit logging

Log these events:

- User login.
- APK upload.
- Duplicate detection.
- Analysis start and completion.
- Report generation.
- Report download.
- Raw artifact access.
- IOC export.
- Analyst override.
- Rule change.
- Watchlist change.
- Integration push.
- Failed access attempts.

Audit logs should include:

- Actor.
- Timestamp.
- Action.
- Object ID.
- Source IP or system identity.
- Result: success or failure.
- Relevant metadata.

## 8. Compliance considerations

| Area | Consideration |
|---|---|
| Privacy | Avoid real customer data in sandbox and GenAI prompts. |
| Retention | Define how long malware samples and reports are retained. |
| Evidence handling | Preserve chain of custody if used for legal or takedown action. |
| Access review | Periodically review who can access malware samples. |
| Third-party sharing | Control sharing of samples and IOCs with external services. |
| Model usage | Ensure GenAI vendor or endpoint meets bank data policy. |
| Incident response | Critical detections should trigger documented escalation. |

## 9. Secure development requirements

Engineering team should implement:

- Input validation on uploads and API fields.
- Malware-safe file handling.
- Least privilege service accounts.
- Secrets management.
- Dependency scanning.
- Container image scanning.
- Static code analysis.
- Security testing of dashboard and API.
- Rate limiting.
- Authentication and authorization.
- Secure logging.
- Backup and restore testing.

## 10. Operational monitoring

Track:

- Number of APKs submitted.
- Queue depth.
- Analysis duration.
- Worker failures.
- Sandbox failures.
- GenAI failures.
- Threat intelligence lookup failures.
- Critical detections.
- IOC exports.
- User activity.
- Storage growth.

## 11. Incident response workflow

For Critical APKs:

1. Notify SOC and fraud team.
2. Lock report and preserve evidence.
3. Validate findings by malware analyst if required.
4. Export IOCs to monitoring/blocking tools.
5. Search for related customer complaints and telemetry.
6. Trigger customer awareness or targeted alerts where appropriate.
7. Initiate takedown request for hosting domain, phishing page, or distribution channel.
8. Create case record and document actions.
9. Rescore related samples as new intelligence arrives.

## 12. Safe testing requirements

Testing must use:

- Benign APKs from trusted sources.
- Purpose-built test APKs that simulate suspicious behavior safely.
- Known malware samples only in approved isolated lab environments.
- Dummy OTPs, dummy credentials, dummy contacts, dummy files.
- Controlled network infrastructure.

Testing must not use:

- Real customer credentials.
- Production bank apps with real accounts.
- Analyst personal phones.
- Internal bank networks for malware egress.
- Random malware downloaded casually from the internet like it is a cooking recipe.

## 13. Backup and recovery

| Asset | Recovery Need |
|---|---|
| Database | Restore cases, findings, scores, users, audit logs. |
| Object storage | Restore APKs, reports, logs, PCAPs where retained. |
| Rule sets | Version-controlled and recoverable. |
| Watchlists | Backed up and auditable. |
| Reports | Regenerable from findings where possible. |

## 14. Deployment environments

| Environment | Purpose |
|---|---|
| Local dev | Tool development with synthetic APKs. |
| Test | Integration testing with safe samples. |
| Malware lab | Approved isolated environment for real malicious samples. |
| Production | Controlled analyst platform with strict access and monitoring. |

Production and malware execution environments should be separated. Production can orchestrate scans, but hostile execution should occur in a dedicated analysis zone.


<!-- END 09_security_compliance_operations.md -->


<!-- BEGIN 10_mvp_roadmap_and_demo.md -->

# 10. MVP, Roadmap, and Demo Plan

## 1. Hackathon MVP goal

Build a working prototype that accepts an APK, performs static analysis, calculates a transparent risk score, and generates a GenAI-assisted investigation report.

The MVP should prove the idea, not solve every Android malware problem ever invented by fraudsters with too much free time.

## 2. MVP feature set

| Feature | Included in MVP | Notes |
|---|---:|---|
| APK upload | Yes | Dashboard upload. |
| Hash calculation | Yes | MD5, SHA1, SHA256. |
| Metadata extraction | Yes | Package, label, version, certificate if available. |
| Manifest parsing | Yes | Permissions, components. |
| Permission risk tagging | Yes | Banking fraud focused. |
| String extraction | Yes | URLs, domains, IPs, keywords. |
| IOC extraction | Yes | Structured IOC list. |
| Suspicious API scanning | Yes | Basic pattern matching. |
| Obfuscation indicators | Basic | Simple heuristics. |
| Risk scoring | Yes | Rule-based and transparent. |
| GenAI summary | Yes | Grounded in findings. |
| Report generation | Yes | Markdown report. |
| Dashboard result view | Yes | Score, severity, findings, IOCs. |
| Dynamic sandbox | Optional demo | Use placeholder or pre-recorded logs. |
| Threat intelligence | Optional | Use mock or internal sample watchlist. |

## 3. MVP architecture

```mermaid
flowchart LR
    U[User] --> UI[Dashboard]
    UI --> API[Backend API]
    API --> Store[Sample Store]
    API --> Queue[Analysis Queue]
    Queue --> Worker[Static Analyzer]
    Worker --> Score[Risk Scoring]
    Score --> GenAI[GenAI Summary]
    GenAI --> Report[Markdown Report]
    Report --> UI
```

## 4. Suggested hackathon tech stack

| Layer | Recommendation |
|---|---|
| UI | Streamlit, React, or simple HTML dashboard. |
| Backend | Python FastAPI. |
| Static tooling | Androguard, APKTool, JADX, MobSF API, or a wrapper approach. |
| Scoring | Python rules engine using YAML/JSON rules. |
| Database | SQLite for demo, PostgreSQL for production. |
| Storage | Local secure folder for demo, object storage for product. |
| GenAI | Approved LLM API using structured findings prompt. |
| Report | Markdown first. Convert to PDF if time allows. |

## 5. MVP workflow

1. Analyst uploads APK.
2. System calculates hashes and detects duplicates.
3. System extracts manifest and metadata.
4. System extracts permissions and tags risky ones.
5. System extracts strings and IOCs.
6. System scans for suspicious API and keyword patterns.
7. System generates static findings.
8. Risk scoring engine calculates score and severity.
9. GenAI generates executive and technical summary using only findings.
10. Dashboard displays result and allows report download.

## 6. Build phases

### Phase 1: Foundation

Deliverables:

- Project structure.
- Upload endpoint.
- File validation.
- Hashing.
- Local sample storage.
- Basic dashboard.

### Phase 2: Static analysis

Deliverables:

- Manifest parser.
- Permission extractor.
- Metadata extractor.
- String extractor.
- IOC regex extractor.
- Suspicious rule matcher.

### Phase 3: Risk scoring

Deliverables:

- Rule definitions.
- Score component breakdown.
- Severity mapping.
- Classification logic.
- JSON output.

### Phase 4: GenAI report

Deliverables:

- Structured finding prompt.
- Executive summary.
- Technical summary.
- Recommendations.
- Limitations.
- Markdown report.

### Phase 5: Dashboard polish

Deliverables:

- Risk score card.
- Severity badge.
- Findings table.
- IOC table.
- Report download.
- Demo sample set.

### Phase 6: Advanced demo extras

Deliverables if time remains:

- Mock dynamic analysis log parser.
- MITRE mapping.
- Watchlist matching.
- Report PDF export.
- Campaign clustering view.

## 7. Demo storyline

### Demo setup

Prepare three samples:

| Sample | Expected Result |
|---|---|
| Benign APK or safe dummy APK | Low risk. |
| Suspicious APK with risky permissions | Medium or High risk. |
| Fraud simulation APK or synthetic sample | Critical risk. |

Use safe synthetic samples where possible. Do not bring real malware into a casual demo environment unless the environment is built for it. Judges appreciate functioning laptops more than dramatic incident response.

### Demo flow

1. Show problem: fraud APKs are distributed through SMS, WhatsApp, email, and phishing links.
2. Upload suspicious APK.
3. Show metadata: app name, package, hash, certificate.
4. Show permission analysis: SMS, overlay, accessibility, contacts, etc.
5. Show IOCs: URLs, domains, IPs, suspicious keywords.
6. Show risk score and breakdown.
7. Show GenAI summary with observed evidence and inferred behavior separated.
8. Show recommended actions: block IOCs, escalate, customer advisory, takedown.
9. Download report.
10. Briefly show future dynamic sandbox architecture.

## 8. Evaluation metrics for MVP

| Metric | Target |
|---|---|
| Upload success | APK accepted and scan created. |
| Static extraction | Metadata, permissions, strings extracted. |
| IOC extraction | Domains/URLs/IPs identified. |
| Score explainability | Score has visible factors. |
| Report quality | Summary is clear and evidence-backed. |
| False claim control | GenAI does not invent findings. |
| Demo reliability | Works offline or with controlled dependencies. |

## 9. Full product roadmap

### Version 1: Static triage platform

- Static analysis.
- Risk scoring.
- GenAI report.
- Dashboard.
- IOC export.

### Version 2: Dynamic sandbox

- Disposable Android sandboxes.
- Runtime logs.
- Network capture.
- Automated UI interaction.
- Dynamic behavior scoring.

### Version 3: Threat intelligence and integrations

- Internal and external TI enrichment.
- SIEM/SOAR integration.
- Webhooks.
- Watchlist management.
- Case management integration.

### Version 4: Advanced analytics

- Malware similarity search.
- Campaign clustering.
- ML-assisted classification.
- Certificate and infrastructure graphing.
- Auto-generated YARA-like detection suggestions.

### Version 5: Operational fraud response

- Takedown workflow support.
- Customer exposure estimation.
- Alert recommendation engine.
- Cross-channel campaign monitoring.

## 10. Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| APK obfuscation hides behavior | Missed detection | Add dynamic analysis and behavior signatures. |
| GenAI invents findings | Bad reports | Structured prompts, schema validation, evidence IDs. |
| Sandbox escape or unsafe networking | Security incident | Strong isolation, no internal routing, disposable environments. |
| False positives on legitimate apps | Analyst distrust | Calibrate rules with benign samples. |
| Tool failures on malformed APKs | Incomplete reports | Partial result handling. |
| Demo instability | Poor presentation | Use prepared samples and cached outputs. |
| External API dependency failure | Broken demo | Mock TI and GenAI fallback. |

## 11. Hackathon judging highlights

Emphasize:

- Clear banking fraud relevance.
- Working static APK analysis.
- Explainable score, not black-box AI magic.
- Evidence-grounded GenAI report.
- Secure architecture for malware handling.
- Practical MVP plus realistic roadmap.
- Actionable IOCs and recommendations.

## 12. Suggested team split

| Role | Work |
|---|---|
| Backend engineer | Upload API, analysis pipeline, storage. |
| Security engineer | Static rules, suspicious behavior mapping, scoring. |
| Frontend engineer | Dashboard and report view. |
| GenAI engineer | Prompting, report generation, grounding checks. |
| Presenter/product owner | Demo storyline, slides, business value. |

## 13. Final MVP acceptance checklist

| Checklist Item | Done? |
|---|---|
| APK upload works |  |
| Hashes generated |  |
| Manifest parsed |  |
| Permissions extracted |  |
| Risky permissions tagged |  |
| Strings extracted |  |
| IOCs extracted |  |
| Suspicious findings generated |  |
| Score calculated |  |
| Severity assigned |  |
| GenAI summary generated |  |
| Report downloadable |  |
| Dashboard usable |  |
| Demo samples ready |  |


<!-- END 10_mvp_roadmap_and_demo.md -->


<!-- BEGIN 11_report_template.md -->

# 11. APK Investigation Report Template

Use this template for generated reports.

---

# APK Malware Analysis Report

## 1. Executive Summary

**Risk Score:** `<0-100>`  
**Severity:** `<Low | Suspicious | Medium | High | Critical>`  
**Classification:** `<Benign | Suspicious | OTP Stealer | Banking Trojan | Phishing APK | Spyware | RAT | Dropper | Fake Banking App>`  
**Confidence:** `<0.0-1.0>`

`<Plain-language summary of the APK risk. State whether findings are static-only or dynamically observed.>`

## 2. Case Information

| Field | Value |
|---|---|
| Analysis ID | `<analysis_id>` |
| Submitted By | `<user_or_system>` |
| Submitted At | `<timestamp>` |
| Source Channel | `<WhatsApp/SMS/Email/Phishing URL/Threat Feed/Other>` |
| Source URL | `<url_if_available>` |
| Complaint ID | `<complaint_or_case_id>` |
| Suspected Brand | `<bank_or_product>` |
| Analysis Profile | `<static_only/full/dynamic_only>` |

## 3. APK Metadata

| Field | Value |
|---|---|
| File Name | `<file_name>` |
| App Label | `<app_label>` |
| Package Name | `<package_name>` |
| Version Name | `<version_name>` |
| Version Code | `<version_code>` |
| File Size | `<size>` |
| MD5 | `<md5>` |
| SHA1 | `<sha1>` |
| SHA256 | `<sha256>` |
| Certificate SHA256 | `<certificate_fingerprint>` |
| Certificate Subject | `<certificate_subject>` |
| Min SDK | `<min_sdk>` |
| Target SDK | `<target_sdk>` |

## 4. Risk Score Breakdown

| Component | Score |
|---|---:|
| Permission Risk | `<score>` |
| Manifest/Component Risk | `<score>` |
| Code Behavior Risk | `<score>` |
| IOC/Network Risk | `<score>` |
| Dynamic Behavior Risk | `<score_or_not_run>` |
| Obfuscation/Evasion Risk | `<score>` |
| Brand Impersonation Risk | `<score>` |
| Threat Intelligence Risk | `<score_or_not_enriched>` |
| **Total** | `<total_score>` |

## 5. Top Risk Drivers

1. `<finding title and reason>`
2. `<finding title and reason>`
3. `<finding title and reason>`
4. `<finding title and reason>`
5. `<finding title and reason>`

## 6. Observed Evidence

This section must include only evidence directly observed by tools or analysts.

| Finding ID | Module | Severity | Evidence |
|---|---|---|---|
| `<id>` | `<static/dynamic/TI>` | `<severity>` | `<evidence>` |

## 7. Inferred Behavior

This section contains likely behavior inferred from evidence. It must not be written as confirmed unless dynamic analysis or threat intelligence confirms it.

| Inference | Supporting Findings | Confidence |
|---|---|---:|
| `<Potential OTP theft capability>` | `<finding IDs>` | `<confidence>` |
| `<Possible phishing flow>` | `<finding IDs>` | `<confidence>` |

## 8. Permission Analysis

| Permission | Risk | Reason |
|---|---|---|
| `<permission>` | `<low/medium/high/critical>` | `<fraud relevance>` |

## 9. Manifest and Component Analysis

| Component | Type | Exported | Risk Reason |
|---|---|---:|---|
| `<component_name>` | `<activity/service/receiver/provider>` | `<true/false>` | `<reason>` |

## 10. Code and API Analysis

| Finding ID | API or Pattern | Location | Risk |
|---|---|---|---|
| `<id>` | `<api_or_pattern>` | `<class/method/file>` | `<reason>` |

## 11. IOC Analysis

| Type | Value | Source | Reputation | Confidence |
|---|---|---|---|---:|
| `<domain>` | `<value>` | `<module>` | `<unknown/suspicious/malicious>` | `<confidence>` |
| `<url>` | `<value>` | `<module>` | `<unknown/suspicious/malicious>` | `<confidence>` |
| `<ip>` | `<value>` | `<module>` | `<unknown/suspicious/malicious>` | `<confidence>` |

## 12. Dynamic Analysis Summary

**Dynamic Analysis Status:** `<not_run/completed/failed/partial>`

| Runtime Behavior | Observed | Evidence |
|---|---:|---|
| SMS access | `<yes/no>` | `<log/event>` |
| Credential collection | `<yes/no>` | `<screenshot/log>` |
| Network exfiltration | `<yes/no>` | `<network event>` |
| Payload download | `<yes/no>` | `<artifact>` |
| Accessibility abuse | `<yes/no>` | `<event>` |
| Overlay display | `<yes/no>` | `<screenshot/event>` |

## 13. MITRE ATT&CK Mobile Mapping

| Technique ID | Technique Name | Supporting Evidence |
|---|---|---|
| `<id>` | `<name>` | `<finding IDs>` |

## 14. GenAI Technical Summary

`<AI-generated explanation grounded in observed findings. Must separate observed and inferred behavior.>`

## 15. Recommended Actions

### Immediate SOC actions

- `<Block domain/IP/hash if confirmed malicious>`
- `<Add IOCs to monitoring>`
- `<Create alerts for package name/certificate/domain>`

### Fraud actions

- `<Search customer complaints for matching APK/source>`
- `<Prepare customer warning if campaign is active>`
- `<Coordinate with digital risk/takedown team>`

### Malware analyst actions

- `<Review suspicious code locations>`
- `<Run dynamic analysis if not completed>`
- `<Validate classification and severity>`

### Management actions

- `<Escalate if customer impact is confirmed>`
- `<Track campaign-level exposure>`

## 16. Limitations

- `<Static-only findings cannot confirm runtime behavior.>`
- `<Dynamic analysis may not trigger all behavior.>`
- `<Threat intelligence enrichment was not available or incomplete.>`
- `<Obfuscation may hide additional logic.>`

## 17. Appendix

### Raw findings

```json
<raw_findings_json>
```

### Extracted strings of interest

```text
<strings>
```

### Network artifacts

```text
<network_summary>
```

### Analyst notes

`<manual notes>`


<!-- END 11_report_template.md -->


<!-- BEGIN 12_delivery_backlog.md -->

# 12. Delivery Backlog

## 1. Epics

| Epic ID | Epic | Goal |
|---|---|---|
| EPIC-01 | APK Intake | Upload, validate, hash, store, and queue APKs. |
| EPIC-02 | Static Analysis | Extract manifest, permissions, strings, APIs, IOCs. |
| EPIC-03 | Risk Scoring | Generate transparent risk score and classification. |
| EPIC-04 | GenAI Reporting | Generate grounded summaries and reports. |
| EPIC-05 | Dashboard | Present analysis results to users. |
| EPIC-06 | Dynamic Analysis | Execute APKs safely in sandbox. |
| EPIC-07 | Threat Intelligence | Enrich IOCs and hashes. |
| EPIC-08 | Security and Compliance | Protect samples, artifacts, users, and audit logs. |
| EPIC-09 | Integrations | Export IOCs and alerts to external systems. |

## 2. MVP user stories

### APK intake

| Story ID | User Story | Acceptance Criteria |
|---|---|---|
| US-001 | As an analyst, I want to upload an APK so that I can start malware triage. | APK upload succeeds, analysis ID returned. |
| US-002 | As an analyst, I want duplicate APK detection so that I do not rescan the same file unnecessarily. | Same SHA256 is recognized as duplicate. |
| US-003 | As an analyst, I want to attach source details so that reports include campaign context. | Source channel, URL, brand, complaint ID are stored. |

### Static analysis

| Story ID | User Story | Acceptance Criteria |
|---|---|---|
| US-004 | As an analyst, I want APK metadata extracted so that I can identify the app. | Package, label, version, hashes displayed. |
| US-005 | As a security analyst, I want permissions risk-tagged so that I can quickly see dangerous capabilities. | Risky permissions are highlighted. |
| US-006 | As a malware analyst, I want manifest components listed so that I can inspect receivers and services. | Activities, services, receivers, providers shown. |
| US-007 | As a SOC analyst, I want IOCs extracted so that I can block or monitor them. | Domains, URLs, IPs, hashes exported. |
| US-008 | As a malware analyst, I want suspicious APIs detected so that I can review behavior quickly. | Findings include API pattern and source location where available. |

### Risk scoring

| Story ID | User Story | Acceptance Criteria |
|---|---|---|
| US-009 | As a fraud analyst, I want a risk score so that I can prioritize cases. | Score 0 to 100 is generated. |
| US-010 | As an analyst, I want score breakdown so that I can understand why the APK is risky. | Component scores and top drivers shown. |
| US-011 | As a malware analyst, I want classification so that I can tag the APK type. | Primary and secondary classification generated. |

### GenAI reporting

| Story ID | User Story | Acceptance Criteria |
|---|---|---|
| US-012 | As a fraud analyst, I want an executive summary so that non-technical teams understand the risk. | Summary uses plain language. |
| US-013 | As a malware analyst, I want a technical summary so that I can review evidence efficiently. | Summary references findings. |
| US-014 | As a compliance reviewer, I want observed and inferred behavior separated so that reports are accurate. | Report has separate sections. |
| US-015 | As an analyst, I want recommended actions so that I know what to do next. | Report includes SOC, fraud, and analyst recommendations. |

### Dashboard

| Story ID | User Story | Acceptance Criteria |
|---|---|---|
| US-016 | As an analyst, I want a dashboard result page so that I can see score, findings, and IOCs. | Result page displays main outputs. |
| US-017 | As an analyst, I want report download so that I can share findings. | Markdown report downloadable. |
| US-018 | As an analyst, I want analysis status so that I know whether scan is complete. | Status is queued, running, completed, or failed. |

## 3. Engineering task breakdown

### Backend

| Task ID | Task | Priority |
|---|---|---:|
| BE-001 | Create FastAPI project structure. | P0 |
| BE-002 | Implement APK upload endpoint. | P0 |
| BE-003 | Implement file validation and size limit. | P0 |
| BE-004 | Calculate MD5, SHA1, SHA256. | P0 |
| BE-005 | Store sample in secure folder/object store. | P0 |
| BE-006 | Create analysis records and status updates. | P0 |
| BE-007 | Implement async worker or simple job runner. | P0 |
| BE-008 | Implement result APIs. | P0 |
| BE-009 | Implement report download endpoint. | P0 |

### Static analysis

| Task ID | Task | Priority |
|---|---|---:|
| SA-001 | Integrate APKTool or Androguard manifest parsing. | P0 |
| SA-002 | Extract metadata. | P0 |
| SA-003 | Extract permissions. | P0 |
| SA-004 | Detect high-risk permissions. | P0 |
| SA-005 | Extract manifest components. | P0 |
| SA-006 | Extract strings. | P0 |
| SA-007 | Extract URLs, domains, IPs, phone numbers, emails. | P0 |
| SA-008 | Scan for suspicious API patterns. | P0 |
| SA-009 | Add bank brand keyword matching. | P1 |
| SA-010 | Add obfuscation heuristics. | P1 |

### Risk scoring

| Task ID | Task | Priority |
|---|---|---:|
| RS-001 | Create rules JSON/YAML. | P0 |
| RS-002 | Implement scoring engine. | P0 |
| RS-003 | Implement severity mapping. | P0 |
| RS-004 | Implement classification logic. | P0 |
| RS-005 | Generate score breakdown. | P0 |
| RS-006 | Add rule versioning. | P1 |
| RS-007 | Add confidence scoring. | P1 |

### GenAI and reporting

| Task ID | Task | Priority |
|---|---|---:|
| AI-001 | Create structured finding JSON. | P0 |
| AI-002 | Create grounded prompt template. | P0 |
| AI-003 | Generate executive summary. | P0 |
| AI-004 | Generate technical summary. | P0 |
| AI-005 | Generate recommendations. | P0 |
| AI-006 | Validate no new IOCs are invented. | P0 |
| AI-007 | Generate Markdown report. | P0 |
| AI-008 | Add MITRE mapping table. | P1 |

### Frontend

| Task ID | Task | Priority |
|---|---|---:|
| FE-001 | Create upload page. | P0 |
| FE-002 | Create analysis status view. | P0 |
| FE-003 | Create score card and severity badge. | P0 |
| FE-004 | Create findings table. | P0 |
| FE-005 | Create IOC table. | P0 |
| FE-006 | Create report preview/download. | P0 |
| FE-007 | Add search and filters. | P1 |

### Security and operations

| Task ID | Task | Priority |
|---|---|---:|
| SEC-001 | Add authentication placeholder or integration. | P1 |
| SEC-002 | Restrict sample download. | P0 |
| SEC-003 | Add audit logging. | P1 |
| SEC-004 | Redact secrets before GenAI prompt. | P0 |
| SEC-005 | Document safe malware handling. | P0 |

## 4. Advanced backlog

| Task ID | Task | Priority |
|---|---|---:|
| ADV-001 | Build Android dynamic sandbox manager. | P2 |
| ADV-002 | Capture runtime network metadata. | P2 |
| ADV-003 | Implement UI automation. | P2 |
| ADV-004 | Add threat intelligence integrations. | P2 |
| ADV-005 | Add SIEM/SOAR export. | P2 |
| ADV-006 | Add campaign clustering. | P2 |
| ADV-007 | Add ML classifier. | P2 |
| ADV-008 | Add certificate and infrastructure graph. | P2 |
| ADV-009 | Add PDF report export. | P1 |
| ADV-010 | Add analyst override workflow. | P1 |

## 5. Definition of done for MVP

The MVP is done when:

- An APK can be uploaded.
- Hashes and metadata are extracted.
- Permissions and manifest components are analyzed.
- Strings and IOCs are extracted.
- Suspicious findings are generated.
- Risk score and severity are calculated.
- GenAI produces grounded summaries.
- Markdown report is generated.
- Dashboard displays result.
- At least three demo samples show different risk levels.
- GenAI output does not invent IOCs or unsupported behavior.
- Demo can run reliably without fragile external dependencies.


<!-- END 12_delivery_backlog.md -->
