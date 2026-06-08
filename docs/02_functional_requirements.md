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
