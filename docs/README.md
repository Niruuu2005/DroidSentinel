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
