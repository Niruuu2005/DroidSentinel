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
