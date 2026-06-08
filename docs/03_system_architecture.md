# 03. System Architecture

## 1. Architecture goals

The platform should be secure, modular, explainable, and extensible. It must handle hostile APK files safely while producing useful analysis for bank fraud and cyber security teams.

Main architectural goals:

- Isolate malware samples from internal systems.
- Separate detection logic from GenAI reporting.
- Preserve raw evidence and derived findings.
- Support both dashboard and API workflows.
- Allow static-only MVP and later dynamic expansion.
- Enable integration with SIEM, SOAR, threat intelligence, and case management systems.

## 2. High-level component view

```mermaid
flowchart LR
    U[Analyst or API Client] --> G[API Gateway and Web Dashboard]
    G --> I[APK Intake Service]
    I --> Q[Analysis Job Queue]
    I --> S[(Secure Sample Store)]
    Q --> STA[Static Analysis Workers]
    Q --> DYN[Dynamic Sandbox Workers]
    STA --> F[Finding Normalizer]
    DYN --> F
    F --> IOC[IOC Extractor and Enricher]
    IOC --> R[Risk Scoring Engine]
    R --> AI[GenAI Analysis Engine]
    AI --> REP[Report Generator]
    REP --> DB[(Analysis Database)]
    R --> DB
    F --> DB
    DB --> G
    DB --> EXP[Export and Integration Service]
    EXP --> SIEM[SIEM/SOAR/TI/Case Tools]
```

## 3. Core services

| Service | Purpose | MVP Required |
|---|---|---:|
| API Gateway | Authenticated access for UI and external integrations. | Yes |
| Web Dashboard | Upload APKs and view results. | Yes |
| APK Intake Service | Validate file, hash sample, store metadata, create analysis job. | Yes |
| Secure Sample Store | Store APKs and artifacts with encryption and strict access control. | Yes |
| Analysis Queue | Dispatch scan tasks asynchronously. | Yes |
| Static Analysis Worker | Analyze manifest, permissions, code, strings, resources, IOCs. | Yes |
| Dynamic Sandbox Worker | Execute APK in isolated Android environment and collect runtime evidence. | No for MVP, Yes for full product |
| Finding Normalizer | Convert tool outputs into common finding schema. | Yes |
| IOC Extractor | Extract domains, URLs, IPs, hashes, certificates, phone numbers. | Yes |
| Threat Intelligence Enricher | Check IOCs against configured sources. | Optional for MVP |
| Risk Scoring Engine | Calculate score, severity, classification, confidence. | Yes |
| GenAI Analysis Engine | Generate grounded summaries and explanations. | Yes |
| Report Generator | Produce Markdown, HTML, PDF, and JSON reports. | Markdown/JSON for MVP |
| Export Service | Send IOCs and alerts to external tools. | Optional for MVP |

## 4. Data flow

### Step 1: Submission

1. User uploads APK or sends API request.
2. Intake service validates file type and size.
3. System calculates hashes.
4. System checks duplicate samples.
5. Sample is stored in secure object storage.
6. Analysis job is queued.

### Step 2: Static analysis

1. Manifest is decoded.
2. Permissions and components are extracted.
3. DEX and resource files are inspected.
4. Decompiled code or indexed smali is scanned.
5. Strings, URLs, domains, IPs, and suspicious constants are extracted.
6. Suspicious APIs and behavior patterns are matched.
7. Findings are normalized.

### Step 3: Dynamic analysis

1. Sandbox is reset to a clean baseline.
2. APK is installed in isolated emulator or device farm.
3. Controlled UI interaction is performed with dummy data.
4. Runtime logs, network traffic, screenshots, file changes, and process events are collected.
5. Behavior findings are normalized.
6. Sandbox is destroyed or restored.

### Step 4: Risk scoring

1. Findings are grouped by category.
2. Score components are calculated.
3. Critical indicator overrides are applied.
4. Severity and classification are generated.
5. Confidence score is calculated.

### Step 5: GenAI report

1. Structured findings are passed to GenAI.
2. GenAI produces grounded explanation, not new detection claims.
3. Report generator combines raw evidence, scoring, AI summary, and recommendations.
4. Report is stored and displayed.

## 5. Trust boundaries

| Boundary | Risk | Control |
|---|---|---|
| User upload to intake | Hostile file upload | File validation, size limits, authentication, malware-safe storage. |
| Sample store to analysis worker | Malware exposure | Worker isolation, least privilege, read-only sample access where possible. |
| Dynamic sandbox to network | Malware C2 communication | Egress gateway, DNS sinkhole, controlled MITM, no internal routing. |
| Analysis results to GenAI | Sensitive data exposure | Redaction, no raw secrets, restricted prompts, approved model endpoint. |
| Report export to external systems | Leakage of malware artifacts or sensitive data | RBAC, approval workflows, audit logs. |

## 6. Deployment topology

### MVP topology

```mermaid
flowchart TB
    subgraph App_Network[Application Network]
        UI[Web UI]
        API[Backend API]
        Q[Redis or RabbitMQ Queue]
        DB[(PostgreSQL)]
        OBJ[(Object Storage)]
        W1[Static Analysis Worker]
        AI[GenAI Connector]
    end

    UI --> API
    API --> Q
    API --> DB
    API --> OBJ
    Q --> W1
    W1 --> DB
    W1 --> OBJ
    DB --> AI
    AI --> DB
```

### Full product topology

```mermaid
flowchart TB
    subgraph UserZone[User Zone]
        Analyst[Analyst Browser]
        Client[API Client]
    end

    subgraph AppZone[Application Zone]
        Gateway[API Gateway]
        Backend[Backend Services]
        Queue[Job Queue]
        DB[(Analysis DB)]
        Store[(Encrypted Sample and Artifact Store)]
    end

    subgraph AnalysisZone[Analysis Zone]
        StaticWorkers[Static Workers]
        SandboxManager[Sandbox Manager]
        AndroidSandboxes[Disposable Android Sandboxes]
    end

    subgraph EgressZone[Controlled Egress Zone]
        Proxy[Network Proxy]
        DNS[DNS Logger and Sinkhole]
        TI[Threat Intelligence Connectors]
    end

    subgraph IntegrationZone[Integration Zone]
        SIEM[SIEM]
        SOAR[SOAR]
        TIP[Threat Intel Platform]
        Case[Case Management]
    end

    Analyst --> Gateway
    Client --> Gateway
    Gateway --> Backend
    Backend --> Queue
    Backend --> DB
    Backend --> Store
    Queue --> StaticWorkers
    Queue --> SandboxManager
    StaticWorkers --> Store
    StaticWorkers --> DB
    SandboxManager --> AndroidSandboxes
    AndroidSandboxes --> Proxy
    Proxy --> DNS
    Proxy --> TI
    Backend --> SIEM
    Backend --> SOAR
    Backend --> TIP
    Backend --> Case
```

## 7. Technology stack recommendation

| Layer | Suggested Options | Notes |
|---|---|---|
| Backend API | Python FastAPI | Strong ecosystem for security tooling. |
| Static analysis | APKTool, JADX, Androguard, MobSF, YARA | MVP can wrap existing tools rather than reinvent the wheel, which humans love doing for no reason. |
| Dynamic analysis | Android Emulator, Genymotion, Frida, mitmproxy, tcpdump | Use isolated network and disposable images. |
| Queue | Redis Queue, Celery, RabbitMQ | Needed for async scans. |
| Database | PostgreSQL | Store cases, metadata, findings, scores. |
| Search | Elasticsearch or OpenSearch | Useful for IOCs and large logs. Optional for MVP. |
| Object storage | S3-compatible storage or secure local storage | Store APKs, reports, PCAPs, screenshots. |
| Frontend | React, Angular, Vue, or server-rendered UI | Hackathon can use Streamlit or simple React. |
| GenAI | Approved LLM endpoint with RAG and prompt guardrails | Must be grounded in findings. |
| Reporting | Markdown, HTML, PDF | Markdown first, PDF later. |

## 8. Data categories

| Category | Examples | Storage |
|---|---|---|
| Sample | APK file | Encrypted object store |
| Metadata | Package name, app name, version, hashes | Database |
| Static artifacts | Manifest, permissions, strings, decompiled index | Database and object store |
| Dynamic artifacts | Logs, PCAP, screenshots, file changes | Object store, indexed metadata in DB |
| Findings | Suspicious permission, API use, IOC, behavior | Database |
| Scores | Risk score, severity, confidence | Database |
| Reports | Markdown, HTML, PDF | Object store and DB pointer |
| Audit logs | Uploads, downloads, overrides, rule changes | Database or log platform |

## 9. Key design decisions

| Decision | Recommendation | Reason |
|---|---|---|
| Detection approach | Hybrid rule-based plus GenAI explanation | Safer and more explainable than pure LLM classification. |
| MVP analysis | Static first | Faster to build and demo. |
| Dynamic analysis | Isolated advanced module | Higher security and engineering complexity. |
| GenAI input | Structured findings only | Reduces hallucination and sensitive data exposure. |
| Scoring | Transparent weighted model | Easier to defend in banking environment. |
| Reports | Evidence-backed sections | Avoid unsupported claims. |

## 10. Failure handling

| Failure | Expected Behavior |
|---|---|
| APK cannot be decoded | Produce hash, metadata if available, error reason, and partial score. |
| Decompiler fails | Continue with manifest, strings, and binary indicators. |
| Dynamic sandbox fails | Mark dynamic analysis failed and keep static result. |
| GenAI fails | Produce non-AI report using findings and scoring. |
| Threat intelligence unavailable | Mark enrichment skipped or unavailable. |
| Large APK timeout | Return partial findings and flag timeout. |

## 11. Architecture principles

- Treat every APK as hostile.
- Never allow malware to reach internal banking systems.
- Never let GenAI invent findings.
- Store raw evidence separately from interpretation.
- Make every score explainable.
- Make every analyst override auditable.
- Prefer useful partial analysis over total scan failure.
