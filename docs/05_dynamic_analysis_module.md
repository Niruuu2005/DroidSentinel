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
