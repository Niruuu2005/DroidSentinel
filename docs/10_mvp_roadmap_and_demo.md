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
