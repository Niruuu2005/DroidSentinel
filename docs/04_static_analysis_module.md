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
