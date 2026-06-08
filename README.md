<parameter name="CodeContent"># 🔐 DroidSentinel

> **AI-Powered Android Malware Triage & Risk Scoring Platform for Banking Fraud Detection**

[![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green?logo=fastapi)](https://fastapi.tiangolo.com)
[![Gemini](https://img.shields.io/badge/Gemini-1.5_Flash-orange?logo=google)](https://ai.google.dev)
[![License](https://img.shields.io/badge/License-MIT-purple)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-105%20passing-brightgreen)](#testing)

---

DroidSentinel is a **production-grade, explainable AI APK analysis platform** built for banking cyber-security teams. It performs deep static analysis of Android APKs — extracting manifests, DEX bytecode, certificates, and network IOCs — scores them against a fine-tuned risk engine, generates AI-grounded analyst reports via Google Gemini, and visualises everything in a real-time Streamlit dashboard.

Built to detect **banking trojans, OTP interceptors, overlay phishing apps, and spyware** targeting Indian and international financial users.

---

## 🎯 What It Detects

| Category | Indicators |
|----------|-----------|
| 🔴 **SMS Trojans** | READ_SMS, RECEIVE_SMS, sendTextMessage API, OTP intercept receivers |
| 🟠 **Overlay Phishing** | SYSTEM_ALERT_WINDOW, TYPE_APPLICATION_OVERLAY, exported activities |
| 🟠 **Accessibility Abuse** | BIND_ACCESSIBILITY_SERVICE, dispatchGesture, onAccessibilityEvent |
| 🟡 **Dynamic Loaders** | DexClassLoader, PathClassLoader, Runtime.exec |
| 🟡 **Persistence** | Boot receivers, notification listener services |
| 🌐 **Network IOCs** | C2 URLs, hardcoded IPs, Telegram bot tokens, email addresses |
| 🏦 **Brand Impersonation** | SBI, HDFC, ICICI, PayTM, UPI, BHIM, PhonePe, and 30+ more |
| 🔐 **Code Obfuscation** | High Shannon-entropy strings, single-letter class namespaces |
| 📡 **Runtime Exfil** | Frida-intercepted IMEI, phone number, clipboard, contact dumps |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    DroidSentinel Platform                       │
├───────────────┬─────────────────────────────────────────────────┤
│  Streamlit    │  FastAPI Backend (Python 3.11+)                  │
│  Dashboard    │  ┌──────────┐ ┌──────────┐ ┌─────────────────┐  │
│               │  │ Manifest │ │   DEX    │ │ Scoring Engine  │  │
│  Upload APK   │  │  Parser  │ │ Analyzer │ │ (YAML Rules)    │  │
│  Live Status  │  │Androguard│ │IOC Regex │ │ 6 Categories    │  │
│  Risk Gauge   │  │XML Fallbk│ │Frida Hook│ │ 0-100 Score     │  │
│  IOC Tables   │  └──────────┘ └──────────┘ └─────────────────┘  │
│  MD Report    │  ┌──────────────────────────────────────────┐    │
│               │  │     Gemini 1.5 Flash AI Report Generator │    │
│               │  │  Executive | Technical | Recommendations │    │
│               │  └──────────────────────────────────────────┘    │
│               │  ┌──────────────────────────────────────────┐    │
│               │  │    Dynamic Sandbox (Iteration 2)          │    │
│               │  │  ADB + Logcat + PCAP + Frida + AVD       │    │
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
- (Optional) Google Gemini API Key for AI reports
- (Optional) ADB + Android emulator for dynamic analysis

### 1. Install Dependencies
```bash
pip install -r src/requirements.txt
```

### 2. Configure Environment
```bash
cp .env.example .env
# Edit .env: set GEMINI_API_KEY if you have one
```

### 3. Start the API Server
```bash
uvicorn src.main:app --reload --port 8000
```

### 4. Launch the Dashboard
```bash
streamlit run dashboard.py
```

### 5. Upload an APK
Go to `http://localhost:8501` → Upload & Analyze → drop an APK.

Or via curl:
```bash
curl -X POST http://localhost:8000/api/v1/apks \
  -F "file=@your_app.apk" \
  -F "suspected_brand=SBI" \
  -F "source_channel=WhatsApp"
```

---

## 📊 Risk Score Formula

| Category | Cap | Signals |
|----------|-----|---------|
| Permissions | 20 | READ_SMS, BIND_ACCESSIBILITY, SYSTEM_ALERT_WINDOW… |
| Components | 15 | SMS receivers, boot receivers, accessibility services |
| Code/APIs | 25 | sendTextMessage, DexClassLoader, Runtime.exec… |
| Network IOCs | 20 | C2 URLs, hardcoded IPs, Telegram bot tokens |
| Obfuscation | 10 | Shannon entropy, short class names |
| Impersonation | 10 | Bank brand keyword matches |
| **Total** | **100** | **Critical ≥75 · High ≥50 · Medium ≥25 · Low ≥1** |

---

## 🗂️ Project Structure

```
DroidSentinel/
├── src/
│   ├── main.py                    # FastAPI app + full pipeline orchestration
│   ├── models.py                  # SQLAlchemy models (static + dynamic)
│   ├── schemas.py                 # Pydantic request/response schemas
│   ├── config.py                  # Environment configuration
│   ├── database.py                # SQLAlchemy engine + session
│   ├── init_db.py                 # Table creation + seed data
│   ├── static_analysis/
│   │   ├── manifest_parser.py     # Androguard + XML fallback manifest parser
│   │   ├── dex_analyzer.py        # DEX string extraction + IOC/API scanning
│   │   ├── scoring_engine.py      # Risk calculator with category caps
│   │   └── scoring_rules.yaml     # 40 detection rules, severity bands
│   ├── dynamic_analysis/
│   │   ├── adb_interface.py       # ADB dual-path (real + mock)
│   │   ├── logcat_parser.py       # Logcat daemon + 10-rule parser
│   │   ├── pcap_analyzer.py       # PCAP network traffic analysis
│   │   ├── frida_hooks.py         # Frida JS hooks + event parser
│   │   └── sandbox_orchestrator.py# Full sandbox pipeline controller
│   ├── genai/
│   │   ├── gemini_analyst.py      # Grounded Gemini prompt templates
│   │   └── report_compiler.py     # Markdown report assembler
│   ├── utils/
│   │   ├── logging.py             # Structured logging
│   │   └── exceptions.py          # API error handlers
│   └── tests/                     # 105 unit + integration + E2E tests
├── dashboard.py                   # Streamlit UI (upload + results + report)
├── docs/                          # Architecture docs (6 modules)
└── src/requirements.txt           # Python dependencies
```

---

## 🧪 Testing

```bash
# Run the full 105-test suite
python -m pytest src/tests/ -v

# Run specific sprint tests
python -m pytest src/tests/test_sprint45_e2e.py -v   # End-to-end pipeline
python -m pytest src/tests/test_scoring_engine.py -v  # Scoring engine
python -m pytest src/tests/test_dex_analyzer.py -v    # DEX analysis
```

**Test coverage spans:**
- Sprints 1–12: Core API, DB, upload validation
- Sprints 13–22: Manifest parser (permissions + components)
- Sprints 23–29: DEX string extraction + IOC + API scanning
- Sprints 30–38: Scoring engine (all 6 categories + caps)
- Sprints 39–42: AI report generation + Markdown compiler
- Sprint 45: Full E2E — Banking Trojan (Critical) vs Benign (Clean)

---

## 🗺️ Roadmap

- [x] **Iteration 1** — Static Analysis Triage Platform (Sprints 1–45)
- [🔄] **Iteration 2** — Dynamic Sandbox Integration (Sprints 46–90)
  - ADB controller, Logcat parser, PCAP analyzer, Frida hook engine
  - Sandbox orchestrator, dynamic risk scoring, timeline reports
- [ ] **Iteration 3** — Threat Intelligence & Compliance (Sprints 91–130)
  - VirusTotal / AbuseIPDB integration, STIX-2 export, SIEM webhooks
  - OAuth2/RBAC, audit logging, PDF reports, Docker packaging

---

## 🛡️ Security Notes

- APK samples are stored in `secure_samples/` — **never committed to git** (see `.gitignore`)
- AI summaries use strict grounding rules — no hallucinated findings
- All analysis is purely static/passive — no APK execution on host system
- Dynamic analysis runs inside isolated Android emulators only

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

> Built with ❤️ for banking fraud defenders. If DroidSentinel helps catch a trojan, give it a ⭐
