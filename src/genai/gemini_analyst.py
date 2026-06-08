"""
Gemini AI Analysis Module — Sprint 39-41
Sends structured static analysis findings to Google Gemini for:
  - Executive summary generation (Sprint 41)
  - Technical detail narrative (Sprint 41)
  - Actionable recommendations (Sprint 41)

Uses strict grounding rules to prevent hallucinated findings (Sprint 40).
"""

import os
import json
from typing import Dict, Any, List, Optional
from src.utils.logging import logger

# ─── Gemini API client (graceful fallback when key not configured) ────────────

try:
    import google.generativeai as genai
    _GEMINI_AVAILABLE = True
except ImportError:
    _GEMINI_AVAILABLE = False
    logger.warning("google-generativeai package not installed. AI summaries will be stubs.")

_API_KEY = os.environ.get("GEMINI_API_KEY", "")
_MODEL_NAME = "gemini-1.5-flash"

if _GEMINI_AVAILABLE and _API_KEY:
    genai.configure(api_key=_API_KEY)
    _gemini_model = genai.GenerativeModel(_MODEL_NAME)
    logger.info(f"Gemini AI model initialised: {_MODEL_NAME}")
else:
    _gemini_model = None
    logger.warning("Gemini AI model NOT configured. Reports will use stub text.")


# ─── Sprint 40: Grounded prompt templates ────────────────────────────────────

_SYSTEM_PREAMBLE = """
You are a mobile application security analyst specialising in Android banking malware.
You are provided with STRUCTURED MACHINE-GENERATED FINDINGS from a static analysis pipeline.

STRICT RULES:
1. Base ALL statements ONLY on the provided JSON findings. Do not invent, infer, or add details not present.
2. Do NOT name specific malware families unless their name appears verbatim in the findings.
3. Do NOT claim an app is definitively malicious — use probabilistic language ("suggests", "indicates", "may").
4. Use plain English. Avoid jargon unless already present in the findings.
5. Keep each section concise:
   - Executive Summary: ≤ 120 words.
   - Technical Narrative: ≤ 250 words, bulleted.
   - Recommendations: ≤ 150 words, numbered action list.
"""

_EXECUTIVE_PROMPT = """
{preamble}

### APK Findings JSON:
```json
{findings_json}
```

Write an EXECUTIVE SUMMARY (≤ 120 words) suitable for a fraud investigator with no technical background.
Describe what the app appears to do, the overall risk level, and the most concerning indicators.
"""

_TECHNICAL_PROMPT = """
{preamble}

### APK Findings JSON:
```json
{findings_json}
```

Write a TECHNICAL NARRATIVE (≤ 250 words) suitable for a cybersecurity analyst.
Use bullet points to describe:
- Suspicious manifest permissions and components
- Dangerous API usage found in DEX bytecode
- Network IOCs (URLs, IPs, Telegram C2) discovered
- Obfuscation and impersonation indicators
- Confidence and risk score justification
"""

_RECOMMENDATIONS_PROMPT = """
{preamble}

### APK Findings JSON:
```json
{findings_json}
```

Write a numbered RECOMMENDATIONS list (≤ 150 words) for the fraud/cyber team.
Focus on:
- Immediate actions (block, report, escalate)
- Indicators to hunt across the customer base
- Evidence preservation steps
"""


def _build_findings_payload(
    risk_result: Dict[str, Any],
    manifest_result: Dict[str, Any],
    dex_result: Dict[str, Any],
    package_name: str,
    app_label: str,
) -> Dict[str, Any]:
    """Build a compact, grounded findings JSON for the Gemini prompt."""
    return {
        "app": {
            "package_name": package_name,
            "app_label": app_label,
        },
        "risk": {
            "total_score": risk_result.get("total_score"),
            "severity": risk_result.get("severity"),
            "classification": risk_result.get("classification"),
            "confidence": risk_result.get("confidence"),
            "category_scores": risk_result.get("category_scores", {}),
        },
        "permissions": [
            {"name": p["name"], "risk": p["risk_level"]}
            for p in manifest_result.get("permissions", [])
            if p.get("risk_level") in ("critical", "high")
        ],
        "components": [
            c for c in manifest_result.get("components", [])
            if c.get("is_sms_receiver") or c.get("is_boot_receiver") or
               c.get("is_accessibility_service") or c.get("is_exported")
        ],
        "sensitive_apis": dex_result.get("sensitive_apis", []),
        "iocs": dex_result.get("iocs", {}),
        "bank_impersonation": dex_result.get("bank_impersonation", []),
        "obfuscation_score": dex_result.get("obfuscation", {}).get("score", 0),
        "high_entropy_strings": dex_result.get("obfuscation", {}).get("high_entropy_string_count", 0),
        "fired_rules": risk_result.get("fired_rules", []),
    }


def _call_gemini(prompt: str) -> str:
    """Call Gemini API and return the text response. Falls back to stub on error."""
    if _gemini_model is None:
        return "[AI summary unavailable — GEMINI_API_KEY not configured]"
    try:
        response = _gemini_model.generate_content(prompt)
        return response.text.strip()
    except Exception as e:
        logger.error(f"Gemini API call failed: {e}")
        return f"[AI summary generation failed: {e}]"


# ─── Sprint 41: Report generators ────────────────────────────────────────────

def generate_executive_summary(findings: Dict[str, Any]) -> str:
    """Generate a non-technical executive summary via Gemini (Sprint 41)."""
    prompt = _EXECUTIVE_PROMPT.format(
        preamble=_SYSTEM_PREAMBLE,
        findings_json=json.dumps(findings, indent=2)
    )
    return _call_gemini(prompt)


def generate_technical_narrative(findings: Dict[str, Any]) -> str:
    """Generate a detailed technical narrative via Gemini (Sprint 41)."""
    prompt = _TECHNICAL_PROMPT.format(
        preamble=_SYSTEM_PREAMBLE,
        findings_json=json.dumps(findings, indent=2)
    )
    return _call_gemini(prompt)


def generate_recommendations(findings: Dict[str, Any]) -> str:
    """Generate an actionable recommendations list via Gemini (Sprint 41)."""
    prompt = _RECOMMENDATIONS_PROMPT.format(
        preamble=_SYSTEM_PREAMBLE,
        findings_json=json.dumps(findings, indent=2)
    )
    return _call_gemini(prompt)


def run_ai_analysis(
    risk_result: Dict[str, Any],
    manifest_result: Dict[str, Any],
    dex_result: Dict[str, Any],
    package_name: str = "unknown",
    app_label: str = "Unknown App",
) -> Dict[str, str]:
    """
    Sprint 39-41: Master AI analysis runner.
    Builds grounded prompt payload and generates all three report sections.
    Returns dict with executive, technical, and recommendations keys.
    """
    logger.info(f"Starting AI analysis for: {package_name}")

    findings = _build_findings_payload(
        risk_result, manifest_result, dex_result, package_name, app_label
    )

    executive    = generate_executive_summary(findings)
    technical    = generate_technical_narrative(findings)
    recommendations = generate_recommendations(findings)

    logger.info(f"AI analysis complete for: {package_name}")
    return {
        "executive": executive,
        "technical": technical,
        "recommendations": recommendations,
        "findings_payload": findings,
    }
