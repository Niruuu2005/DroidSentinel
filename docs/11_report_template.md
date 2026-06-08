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
