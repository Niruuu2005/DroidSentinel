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
