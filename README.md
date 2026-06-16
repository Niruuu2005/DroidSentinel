# 🛡️ DroidSentinel

> **Bank-Grade Fraud APK Triage System — From Suspicious App to Analyst Decision in Under 60 Seconds**

[![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green?logo=fastapi)](https://fastapi.tiangolo.com)
[![Gemini](https://img.shields.io/badge/Gemini-1.5_Flash-orange?logo=google)](https://ai.google.dev)
[![License](https://img.shields.io/badge/License-MIT-purple)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-105%20passing-brightgreen)](#testing)

---

## 💡 Why DroidSentinel?

Every day, banking customers receive fraudulent APKs via WhatsApp, SMS, and phishing links — fake Bank of India apps that steal OTPs, counterfeit UPI wallets that harvest credentials, and overlay phishing apps that mimic login screens. Bank SOC and fraud teams today lack a fast, explainable tool that can take a suspicious APK reported by a customer or detected in the wild, and **answer three questions in under a minute:**

1. **Is this APK targeting our bank's customers?**
2. **What specific fraud technique does it use?**
3. **What should the fraud team do right now?**

DroidSentinel answers all three — with explainable evidence, not black-box scores.

---

## 🎯 What Makes DroidSentinel Unique

> **Bank-Specific Fraud Ontology × Explainable Risk Engine × Evidence-Grounded GenAI Reporting**

Unlike generic malware scanners, DroidSentinel is purpose-built for the **banking fraud investigation workflow**:

| Capability | Generic Scanner | DroidSentinel |
|------------|:-:|:-:|
| Classifies fraud _intent_ (OTP theft, overlay phish, UPI fraud) | ❌ | ✅ |
| Maps findings to bank SOC _actions_ (block, escalate, hunt) | ❌ | ✅ |
| Explains _why_ a score was assigned (traceable to rules) | ❌ | ✅ |
| Detects impersonation of 30+ Indian bank & fintech brands | ❌ | ✅ |
| Generates executive + technical reports for non-technical fraud teams | ❌ | ✅ |
| Answers "what should we do?" with grounded GenAI recommendations | ❌ | ✅ |

---

## 🏦 Three Core Banking Fraud Scenarios

DroidSentinel is laser-focused on the three most damaging APK fraud patterns targeting Indian banking customers:

### 1. 🔴 Fake Banking App Detection
A customer reports receiving a "Bank of India KYC Update" APK via WhatsApp. DroidSentinel:
- Detects BOI/HDFC/ICICI brand impersonation keywords in DEX strings
- Identifies overlay phishing components (`SYSTEM_ALERT_WINDOW`, exported activities)
- Flags credential-harvesting APIs and C2 communication channels
- **Verdict:** `Banking Trojan` → Severity `Critical` → **Immediate block & customer alert**

### 2. 🟠 OTP-Stealing Trojan Detection
A fraud alert triggers on a customer account. The SOC traces it to an installed APK. DroidSentinel:
- Detects SMS interception permissions (`READ_SMS`, `RECEIVE_SMS`)
- Finds `sendTextMessage` API and SMS broadcast receivers
- Identifies Telegram bot C2 channels for OTP exfiltration
- **Verdict:** `OTP Interceptor` → Severity `High` → **Escalate to cyber cell, preserve evidence**

### 3. 🟡 UPI / KYC Impersonation App Triage
A bulk phishing campaign distributes fake BHIM/UPI apps. DroidSentinel:
- Matches PayTM/PhonePe/BHIM/UPI brand keywords
- Detects accessibility abuse for gesture injection on payment screens
- Extracts hardcoded C2 URLs and IP infrastructure
- **Verdict:** `Overlay Phishing App` → Severity `High` → **Block domains, notify CERT-In**

---

## 🔄 End-to-End Workflow: APK Arrives → Decision Produced

```
 ┌───────────────────────────────────────────────────────────────────────┐
 │  1. APK INTAKE        Customer report / phishing link / SOC triage   │
 │     ↓                                                                │
 │  2. UPLOAD             Analyst drops APK → DroidSentinel dashboard    │
 │     ↓                                                                │
 │  3. EXTRACTION         Manifest parsed · DEX strings scanned · IOCs  │
 │     ↓                 extracted · Certificate validated               │
 │  4. FRAUD SCORING      6-category explainable risk engine (0–100)    │
 │     ↓                 Permissions · Components · Code/APIs · IOCs ·  │
 │                        Obfuscation · Brand Impersonation              │
 │  5. CLASSIFICATION     Banking Trojan / OTP Interceptor / Overlay    │
 │     ↓                 Phishing / Spyware / Benign                    │
 │  6. AI REPORTING       Gemini generates grounded executive summary,  │
 │     ↓                 technical narrative, and SOC action list        │
 │  7. DECISION           Analyst gets: severity badge, fraud intent,   │
 │                        evidence trail, and recommended actions        │
 └───────────────────────────────────────────────────────────────────────┘
```

---

## 📊 Explainable Risk Scoring

Every score is **traceable to specific rules and evidence** — no black boxes:

| Category | Cap | What It Measures (Banking Context) |
|----------|:---:|------|
| Permissions | 20 | SMS interception, overlay attacks, accessibility abuse, recording |
| Components | 15 | SMS receivers, boot persistence, accessibility services |
| Code/APIs | 25 | OTP dispatch, credential harvesting, dynamic code loading |
| Network IOCs | 20 | C2 servers, Telegram bot exfil channels, hardcoded IPs |
| Obfuscation | 10 | Encrypted payloads, code hiding techniques |
| Impersonation | 10 | BOI, HDFC, ICICI, PayTM, UPI, BHIM + 30 more brands |
| **Total** | **100** | **Critical ≥75 · High ≥50 · Medium ≥25 · Low ≥1 · Clean = 0** |

Each fired rule links back to its evidence (the permission name, the API string in DEX, the matched brand keyword) so analysts can verify findings independently.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                  DroidSentinel Fraud Triage System               │
├───────────────┬─────────────────────────────────────────────────┤
│  Streamlit    │  FastAPI Backend (Python 3.11+)                  │
│  Dashboard    │  ┌──────────┐ ┌──────────┐ ┌─────────────────┐  │
│               │  │ Manifest │ │   DEX    │ │ Fraud Scoring   │  │
│  APK Intake   │  │  Parser  │ │ Analyzer │ │ Engine          │  │
│  Live Status  │  │Androguard│ │IOC Regex │ │ 6 Categories    │  │
│  Risk Gauge   │  │XML Fallbk│ │API Match │ │ Bank Ontology   │  │
│  IOC Tables   │  └──────────┘ └──────────┘ └─────────────────┘  │
│  SOC Report   │  ┌──────────────────────────────────────────┐    │
│               │  │   Gemini 1.5 Flash — Grounded Reporting  │    │
│               │  │  Executive | Technical | SOC Actions      │    │
│               │  └──────────────────────────────────────────┘    │
│               │  ┌──────────────────────────────────────────┐    │
│               │  │   Dynamic Sandbox (Iteration 2)           │    │
│               │  │  ADB + Logcat + PCAP + Frida + AVD        │    │
│               │  └──────────────────────────────────────────┘    │
├───────────────┴─────────────────────────────────────────────────┤
│                  SQLite / PostgreSQL (SQLAlchemy)                │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- `pip install -r src/requirements.txt`
- (Optional) Google Gemini API Key for AI-powered reporting
- (Optional) ADB + Android emulator for dynamic analysis

### 1. Install Dependencies
```bash
pip install -r src/requirements.txt
```

### 2. Configure Environment
```bash
cp .env.example .env
# Edit .env: set GEMINI_API_KEY for AI-powered analyst reports
```

### 3. Start the API Server
```bash
uvicorn src.main:app --reload --port 8000
```

### 4. Launch the Dashboard
```bash
streamlit run dashboard.py
```

### 5. Triage a Suspicious APK
Go to `http://localhost:8501` → **Upload & Triage** → Drop an APK from a customer complaint.

Or via API:
```bash
curl -X POST http://localhost:8000/api/v1/apks \
  -F "file=@suspicious_boi_update.apk" \
  -F "suspected_brand=BOI" \
  -F "source_channel=WhatsApp"
```

**Within 60 seconds**, get: fraud classification, severity badge, evidence breakdown, and actionable SOC recommendations.

---

## 🗂️ Project Structure

```
DroidSentinel/
├── src/
│   ├── main.py                    # FastAPI app + fraud triage pipeline
│   ├── models.py                  # SQLAlchemy models (static + dynamic)
│   ├── schemas.py                 # Pydantic request/response schemas
│   ├── config.py                  # Environment configuration
│   ├── database.py                # SQLAlchemy engine + session
│   ├── init_db.py                 # Table creation + seed data
│   ├── static_analysis/
│   │   ├── manifest_parser.py     # Androguard + XML fallback manifest parser
│   │   ├── dex_analyzer.py        # DEX string extraction + IOC/API scanning
│   │   ├── scoring_engine.py      # Explainable fraud risk calculator
│   │   └── scoring_rules.yaml     # 40+ detection rules, bank fraud ontology
│   ├── dynamic_analysis/
│   │   ├── adb_interface.py       # ADB dual-path (real + mock)
│   │   ├── logcat_parser.py       # Logcat daemon + 10-rule parser
│   │   ├── pcap_analyzer.py       # PCAP network traffic analysis
│   │   ├── frida_hooks.py         # Frida JS hooks + event parser
│   │   └── sandbox_orchestrator.py# Full sandbox pipeline controller
│   ├── genai/
│   │   ├── gemini_analyst.py      # Grounded Gemini prompt templates
│   │   └── report_compiler.py     # Markdown SOC report assembler
│   ├── utils/
│   │   ├── logging.py             # Structured logging
│   │   └── exceptions.py          # API error handlers
│   └── tests/                     # 105 unit + integration + E2E tests
├── dashboard.py                   # Streamlit fraud triage UI
├── docs/                          # Architecture docs (6 modules)
└── src/requirements.txt           # Python dependencies
```

---

## 🧪 Testing

```bash
# Run the full 105-test suite
python -m pytest src/tests/ -v

# Key test scenarios
python -m pytest src/tests/test_sprint45_e2e.py -v   # E2E: Banking Trojan → Critical
python -m pytest src/tests/test_scoring_engine.py -v  # All 6 scoring categories
python -m pytest src/tests/test_dex_analyzer.py -v    # DEX + IOC + brand detection
```

**E2E validation covers:**
- Banking Trojan APK → correctly classified as `Critical`, fraud intent `Banking Trojan`
- Benign utility APK → correctly classified as `Clean`, no false positives
- OTP interceptor APK → correctly identified with SMS exfiltration evidence

---

## 🗺️ Roadmap

- [x] **Iteration 1** — Static Fraud Triage Platform (Current)
  - Manifest + DEX analysis, explainable scoring, AI reporting, dashboard
- [🔄] **Iteration 2** — Dynamic Sandbox Integration
  - ADB controller, Logcat parser, PCAP analyzer, Frida hook engine
  - Runtime behavior capture: actual SMS sends, overlay triggers, C2 connections
- [ ] **Iteration 3** — Threat Intelligence & Compliance
  - VirusTotal / AbuseIPDB enrichment, STIX-2 IOC export, SIEM webhooks
  - CERT-In reporting templates, OAuth2/RBAC, audit logging

---

## 🛡️ Security Notes

- APK samples stored in `secure_samples/` — **never committed to git**
- AI summaries use strict grounding rules — no hallucinated findings
- All static analysis is passive — no APK execution on host
- Dynamic analysis runs inside isolated Android emulators only

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

> Built for banking fraud defenders. When DroidSentinel catches a trojan, a customer's savings stay safe. ⭐
