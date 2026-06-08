# 08. API and Data Model

## 1. API design goals

The API should allow dashboard users and external systems to submit APKs, track analysis, retrieve reports, export IOCs, and integrate findings with bank security systems.

API design principles:

- Use asynchronous processing.
- Return stable analysis IDs.
- Provide structured JSON output.
- Do not expose malware artifacts without authorization.
- Include audit trails.
- Preserve scoring rule version.

## 2. Main API endpoints

| Method | Endpoint | Purpose | MVP |
|---|---|---|---:|
| `POST` | `/api/v1/apks` | Upload APK for analysis. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}` | Get scan status and summary. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}/findings` | Get detailed findings. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}/iocs` | Get extracted IOCs. | Yes |
| `GET` | `/api/v1/analyses/{analysis_id}/report` | Download report. | Yes |
| `GET` | `/api/v1/samples` | Search analyzed samples. | P1 |
| `POST` | `/api/v1/analyses/{analysis_id}/rescore` | Recalculate score with latest rules/TI. | P2 |
| `POST` | `/api/v1/watchlists/iocs` | Add internal IOC watchlist entries. | P1 |
| `POST` | `/api/v1/analyses/{analysis_id}/override` | Analyst override of severity/classification. | P1 |
| `POST` | `/api/v1/webhooks` | Register webhook for critical alerts. | P2 |

## 3. Upload APK

### Request

```http
POST /api/v1/apks
Content-Type: multipart/form-data
Authorization: Bearer <token>
```

Fields:

| Field | Type | Required | Description |
|---|---|---:|---|
| `file` | binary | Yes | APK file. |
| `source_url` | string | No | URL where APK was found. |
| `source_channel` | string | No | WhatsApp, SMS, email, phishing site, threat feed, etc. |
| `suspected_brand` | string | No | Bank or product being impersonated. |
| `complaint_id` | string | No | Customer complaint or case reference. |
| `campaign_tag` | string | No | Known campaign label. |
| `analysis_profile` | string | No | `static_only`, `full`, `dynamic_only`, `rescan`. |

### Response

```json
{
  "analysis_id": "ANL-2026-000001",
  "sample_id": "SMP-2026-000001",
  "status": "queued",
  "sha256": "<sha256>",
  "duplicate": false,
  "links": {
    "status": "/api/v1/analyses/ANL-2026-000001",
    "report": "/api/v1/analyses/ANL-2026-000001/report"
  }
}
```

## 4. Analysis summary response

```json
{
  "analysis_id": "ANL-2026-000001",
  "sample_id": "SMP-2026-000001",
  "status": "completed",
  "submitted_at": "2026-06-08T10:00:00Z",
  "completed_at": "2026-06-08T10:02:30Z",
  "apk_metadata": {
    "file_name": "fake_bank_kyc.apk",
    "app_label": "Bank KYC Verify",
    "package_name": "com.verify.securebank",
    "version_name": "1.0",
    "version_code": "1",
    "sha256": "<sha256>",
    "md5": "<md5>",
    "sha1": "<sha1>",
    "file_size_bytes": 12345678,
    "certificate_sha256": "<cert_sha256>"
  },
  "risk": {
    "score": 92,
    "severity": "critical",
    "classification": "OTP Stealer / Phishing APK",
    "confidence": 0.86,
    "rule_version": "risk-rules-v1.0"
  },
  "summary": {
    "executive": "The APK presents critical risk because it requests SMS access, imitates a banking verification flow, and contains suspicious remote endpoints.",
    "top_findings": [
      "Requests SMS read permission",
      "Contains SMS receiver",
      "Uses bank KYC wording",
      "Contains suspicious remote endpoint"
    ]
  }
}
```

## 5. Finding schema

```json
{
  "finding_id": "STATIC-PERM-001",
  "analysis_id": "ANL-2026-000001",
  "module": "static_analysis",
  "category": "permission",
  "title": "Requests SMS read permission",
  "description": "The APK requests permission to read SMS messages. This is high risk for banking fraud because OTPs may be delivered by SMS.",
  "severity": "high",
  "confidence": 0.95,
  "risk_contribution": 12,
  "evidence": [
    {
      "type": "manifest_permission",
      "location": "AndroidManifest.xml",
      "value": "android.permission.READ_SMS"
    }
  ],
  "mitre_mobile": [
    {
      "technique_id": "T1412",
      "technique_name": "Capture SMS Messages"
    }
  ],
  "created_at": "2026-06-08T10:01:00Z"
}
```

## 6. IOC schema

```json
{
  "ioc_id": "IOC-2026-000001",
  "analysis_id": "ANL-2026-000001",
  "type": "domain",
  "value": "example-suspicious-domain.test",
  "normalized_value": "example-suspicious-domain.test",
  "source_module": "static_string_extraction",
  "source_location": "classes.dex strings",
  "confidence": 0.8,
  "reputation": {
    "status": "unknown",
    "source": "not_enriched",
    "checked_at": null
  },
  "tags": ["network", "possible_c2"]
}
```

## 7. Report endpoint

### Request

```http
GET /api/v1/analyses/{analysis_id}/report?format=markdown
```

Supported formats:

- `markdown` for MVP.
- `html` for web report.
- `pdf` for final product.
- `json` for integration.

### Response

Report file download or JSON report payload.

## 8. Database model

### Entity relationship view

```mermaid
erDiagram
    USERS ||--o{ ANALYSES : submits
    SAMPLES ||--o{ ANALYSES : scanned_as
    ANALYSES ||--o{ FINDINGS : has
    ANALYSES ||--o{ IOCS : extracts
    ANALYSES ||--o{ REPORTS : generates
    ANALYSES ||--o{ ARTIFACTS : produces
    ANALYSES ||--o{ AUDIT_LOGS : records
    RULESETS ||--o{ ANALYSES : scores_with
    WATCHLISTS ||--o{ IOCS : matches
```

## 9. Tables

### `users`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | User ID. |
| `email` | Text | User email. |
| `name` | Text | Display name. |
| `role` | Text | Analyst, admin, viewer, integration. |
| `created_at` | Timestamp | Created time. |

### `samples`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Sample ID. |
| `sha256` | Text | Unique hash. |
| `sha1` | Text | SHA1 hash. |
| `md5` | Text | MD5 hash. |
| `file_name` | Text | Original file name. |
| `file_size_bytes` | Integer | File size. |
| `storage_uri` | Text | Secure object storage pointer. |
| `first_seen_at` | Timestamp | First submission time. |

### `analyses`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Analysis ID. |
| `sample_id` | UUID | Related sample. |
| `submitted_by` | UUID | User ID. |
| `status` | Text | Queued, running, completed, failed. |
| `analysis_profile` | Text | Static only, full, dynamic only. |
| `source_url` | Text | Source URL. |
| `source_channel` | Text | WhatsApp, SMS, email, etc. |
| `suspected_brand` | Text | Brand name if provided. |
| `risk_score` | Integer | 0 to 100. |
| `severity` | Text | Low to critical. |
| `classification` | Text | Primary classification. |
| `confidence` | Decimal | 0.0 to 1.0. |
| `rule_version` | Text | Scoring rules used. |
| `created_at` | Timestamp | Submission time. |
| `completed_at` | Timestamp | Completion time. |

### `apk_metadata`

| Column | Type | Description |
|---|---|---|
| `analysis_id` | UUID | Analysis ID. |
| `package_name` | Text | APK package name. |
| `app_label` | Text | App label. |
| `version_name` | Text | Version name. |
| `version_code` | Text | Version code. |
| `min_sdk` | Text | Minimum SDK. |
| `target_sdk` | Text | Target SDK. |
| `certificate_sha256` | Text | Certificate fingerprint. |
| `certificate_subject` | Text | Certificate subject. |

### `findings`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Finding ID. |
| `analysis_id` | UUID | Analysis ID. |
| `module` | Text | Static, dynamic, TI, GenAI. |
| `category` | Text | Permission, API, IOC, behavior, etc. |
| `title` | Text | Short finding. |
| `description` | Text | Details. |
| `severity` | Text | Low to critical. |
| `confidence` | Decimal | Finding confidence. |
| `risk_contribution` | Integer | Score contribution. |
| `evidence_json` | JSONB | Evidence array. |
| `mitre_json` | JSONB | MITRE mapping. |

### `iocs`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | IOC ID. |
| `analysis_id` | UUID | Analysis ID. |
| `type` | Text | Domain, IP, URL, hash, package, certificate, phone. |
| `value` | Text | Raw IOC. |
| `normalized_value` | Text | Normalized IOC. |
| `source_module` | Text | Source module. |
| `source_location` | Text | Source location. |
| `reputation_status` | Text | Unknown, benign, suspicious, malicious. |
| `confidence` | Decimal | Confidence. |

### `reports`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Report ID. |
| `analysis_id` | UUID | Analysis ID. |
| `format` | Text | Markdown, HTML, PDF, JSON. |
| `storage_uri` | Text | Object storage pointer. |
| `generated_at` | Timestamp | Report time. |

### `audit_logs`

| Column | Type | Description |
|---|---|---|
| `id` | UUID | Audit ID. |
| `actor_id` | UUID | User or system actor. |
| `action` | Text | Upload, download, override, delete, rescore. |
| `object_type` | Text | Sample, analysis, report, rule. |
| `object_id` | UUID | Related object. |
| `details_json` | JSONB | Additional context. |
| `created_at` | Timestamp | Event time. |

## 10. Search filters

The system should support search by:

- SHA256, SHA1, MD5.
- Package name.
- App label.
- Certificate fingerprint.
- Domain, IP, URL.
- Phone number.
- Severity.
- Classification.
- Source channel.
- Suspected brand.
- Date range.
- Rule version.

## 11. Role-based access

| Role | Permissions |
|---|---|
| Viewer | View completed reports and summaries. |
| Analyst | Upload APKs, view findings, download reports, export IOCs. |
| Malware analyst | View raw artifacts, dynamic logs, decompiled snippets, override classification. |
| Admin | Manage users, rules, watchlists, integrations. |
| Integration client | Submit samples and fetch results through API. |

## 12. Webhook example

```json
{
  "event_type": "analysis.completed.critical",
  "analysis_id": "ANL-2026-000001",
  "sha256": "<sha256>",
  "risk_score": 92,
  "severity": "critical",
  "classification": "OTP Stealer",
  "top_iocs": [
    {
      "type": "domain",
      "value": "example-suspicious-domain.test"
    }
  ],
  "report_url": "/api/v1/analyses/ANL-2026-000001/report"
}
```
