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
