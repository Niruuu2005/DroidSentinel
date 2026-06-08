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
