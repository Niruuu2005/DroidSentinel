"""
Markdown Report Compiler — Sprint 42
Assembles static analysis evidence and Gemini AI fraud analysis into a
structured SOC investigation report for bank fraud/cyber teams.
"""

import datetime
from typing import Dict, Any, List, Optional


def _severity_badge(severity: str) -> str:
    badges = {
        "Critical":  "🔴 CRITICAL",
        "High":      "🟠 HIGH",
        "Medium":    "🟡 MEDIUM",
        "Low":       "🟢 LOW",
        "Clean":     "✅ CLEAN",
    }
    return badges.get(severity, f"❓ {severity}")


def _risk_bar(score: float, cap: float, label: str) -> str:
    filled = int((score / cap) * 10) if cap else 0
    bar = "█" * filled + "░" * (10 - filled)
    return f"  {label:<18} [{bar}] {score:.1f}/{cap}"


def compile_report(
    manifest_result: Dict[str, Any],
    dex_result: Dict[str, Any],
    risk_result: Dict[str, Any],
    ai_result: Dict[str, Any],
    analysis_id: str,
    sample_sha256: str,
    file_name: str,
) -> str:
    """
    Sprint 42: Compile full Markdown analysis report.
    Combines manifest metadata, DEX findings, risk scores, and Gemini AI summaries.
    """

    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    pkg  = manifest_result.get("package_name", "unknown")
    app  = manifest_result.get("app_label", "Unknown App")
    sev  = risk_result.get("severity", "Unknown")
    score = risk_result.get("total_score", 0)
    cls  = risk_result.get("classification", "Unknown")
    conf = risk_result.get("confidence", 0.0)
    cat  = risk_result.get("category_scores", {})

    lines: List[str] = []

    # ── Header ────────────────────────────────────────────────────────────────────────
    lines += [
        f"# 🛡️ Banking Fraud APK Triage Report",
        f"",
        f"> **Generated:** {now}  ",
        f"> **Analysis ID:** `{analysis_id}`  ",
        f"> **File:** `{file_name}`  ",
        f"> **SHA-256:** `{sample_sha256}`",
        f"",
        f"---",
        f"",
    ]

    # ── Fraud Verdict Card ───────────────────────────────────────────────────────────
    # Map classification to SOC action
    soc_actions = {
        "Banking Trojan": "⚠️ IMMEDIATE: Block distribution, alert affected customers, escalate to cyber cell",
        "OTP Interceptor": "⚠️ IMMEDIATE: Disable OTP-based auth for affected accounts, notify customers",
        "Overlay Phishing App": "⚠️ IMMEDIATE: Block C2 domains, issue customer advisory",
        "UPI/KYC Fraud App": "⚠️ IMMEDIATE: Block UPI handles, alert payment gateway, notify NPCI",
        "UPI Impersonation App": "🔴 URGENT: Brand abuse takedown, UPI ecosystem alert, customer advisory",
        "SMS Exfiltrator": "🔴 URGENT: Hunt for compromised accounts, block exfil channels",
        "Spyware": "🔴 URGENT: Assess customer data exposure, report to CERT-In",
        "Fake Banking App": "🔴 URGENT: Takedown request, customer advisory, escalate to cyber cell",
        "Dropper / Loader": "🟠 ESCALATE: Dynamic analysis required, quarantine sample",
        "Banking Impersonation App": "🟠 ESCALATE: Brand abuse takedown, customer advisory",
        "Suspicious / Unclassified": "🟡 REVIEW: Analyst manual inspection required",
        "Benign": "✅ No action required",
    }
    recommended_action = soc_actions.get(cls, "🟡 REVIEW: Analyst manual inspection required")

    lines += [
        f"## ⚠️ Fraud Verdict",
        f"",
        f"| Field | Value |",
        f"|-------|-------|",
        f"| **App Name** | {app} |",
        f"| **Package** | `{pkg}` |",
        f"| **Fraud Risk Score** | **{score}/100** |",
        f"| **Severity** | {_severity_badge(sev)} |",
        f"| **Fraud Classification** | {cls} |",
        f"| **Confidence** | {conf:.0%} |",
        f"| **Recommended SOC Action** | {recommended_action} |",
        f"",
        f"### Evidence-Based Score Breakdown",
        f"```",
        _risk_bar(cat.get("permissions",   0), 20, "OTP/SMS Risk"),
        _risk_bar(cat.get("components",    0), 15, "Persistence"),
        _risk_bar(cat.get("code",          0), 25, "Fraud APIs"),
        _risk_bar(cat.get("network",       0), 20, "C2 Channels"),
        _risk_bar(cat.get("obfuscation",   0), 10, "Evasion"),
        _risk_bar(cat.get("impersonation", 0), 10, "Brand Spoof"),
        f"```",
        f"",
        f"---",
        f"",
    ]

    # ── App Metadata ────────────────────────────────────────────────────────
    lines += [
        f"## 📱 App Metadata",
        f"",
        f"| Field | Value |",
        f"|-------|-------|",
        f"| Version | `{manifest_result.get('version_name', 'N/A')}` (Code: {manifest_result.get('version_code', 'N/A')}) |",
        f"| Min SDK | {manifest_result.get('min_sdk', 'N/A')} |",
        f"| Target SDK | {manifest_result.get('target_sdk', 'N/A')} |",
        f"| Cert SHA-256 | `{manifest_result.get('certificate_sha256', 'N/A')}` |",
        f"| Cert Subject | {manifest_result.get('certificate_subject', 'N/A')} |",
        f"",
        f"---",
        f"",
    ]

    # ── Permissions ─────────────────────────────────────────────────────────
    perms = manifest_result.get("permissions", [])
    risky_perms = [p for p in perms if p.get("risk_level") in ("critical", "high", "medium")]
    if risky_perms:
        lines += [f"## 🔒 Dangerous Permissions — Fraud Capability ({len(risky_perms)})", f""]
        for p in sorted(risky_perms, key=lambda x: ["critical","high","medium","low"].index(x.get("risk_level","low"))):
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡"}.get(p["risk_level"], "⚪")
            lines.append(f"- {icon} `{p['name']}` — **{p['risk_level'].upper()}**")
        lines += [f"", f"---", f""]

    # ── Components ──────────────────────────────────────────────────────────
    components = manifest_result.get("components", [])
    risky_comps = [
        c for c in components
        if c.get("is_sms_receiver") or c.get("is_boot_receiver") or
           c.get("is_accessibility_service") or c.get("is_exported")
    ]
    if risky_comps:
        lines += [f"## 📦 Persistence & Attack Components ({len(risky_comps)})", f""]
        for c in risky_comps:
            flags = []
            if c.get("is_sms_receiver"):         flags.append("📨 SMS Interceptor")
            if c.get("is_boot_receiver"):         flags.append("🔄 Boot Persistence")
            if c.get("is_accessibility_service"): flags.append("♿ Accessibility Abuse")
            if c.get("is_exported"):              flags.append("🌐 Exposed to Exploitation")
            tag = " | ".join(flags) if flags else "Exported (no permission)"
            lines.append(f"- `{c['name']}` ({c['type']}) — {tag}")
        lines += [f"", f"---", f""]

    # ── DEX / Code Findings ─────────────────────────────────────────────────
    apis = dex_result.get("sensitive_apis", [])
    if apis:
        lines += [f"## ⚙️ Fraud-Relevant APIs in DEX ({len(apis)})", f""]
        for api in apis:
            lines.append(f"- `{api}`")
        lines += [f"", f"---", f""]

    # ── Network IOCs ────────────────────────────────────────────────────────
    iocs = dex_result.get("iocs", {})
    ioc_lines = []
    for url in iocs.get("urls", []):
        ioc_lines.append(f"- 🌐 C2/Exfil URL: `{url}`")
    for ip in iocs.get("ips", []):
        ioc_lines.append(f"- 📡 Suspicious IP: `{ip}`")
    for bot in iocs.get("telegram_bots", []):
        ioc_lines.append(f"- 📲 Telegram C2: `{bot}`")
    for email in iocs.get("emails", []):
        ioc_lines.append(f"- 📧 Exfil Email: `{email}`")
    if ioc_lines:
        lines += [f"## 🕵️ C2 & Exfiltration Infrastructure ({len(ioc_lines)})", f""]
        lines += ioc_lines
        lines += [f"", f"---", f""]

    # ── Bank Impersonation ───────────────────────────────────────────────────
    bank_hits = dex_result.get("bank_impersonation", [])
    if bank_hits:
        lines += [
            f"## 🏦 Targeted Bank/Fintech Brands",
            f"",
            f"This APK impersonates or references the following financial brands: " + ", ".join(f"`{b}`" for b in bank_hits),
            f"",
            f"**Fraud implication:** Customers of these institutions are the likely targets.",
            f"",
            f"---",
            f"",
        ]

    # ── Obfuscation ─────────────────────────────────────────────────────────
    obf = dex_result.get("obfuscation", {})
    obf_score = obf.get("score", 0)
    if obf_score > 0:
        lines += [
            f"## 🔐 Obfuscation Indicators",
            f"",
            f"- Obfuscation Score: **{obf_score}/100**",
            f"- High-Entropy Strings: {obf.get('high_entropy_string_count', 0)}",
            f"- Short Class Names: {obf.get('short_class_name_count', 0)}",
            f"",
            f"---",
            f"",
        ]

    # ── AI-Powered Fraud Analysis ──────────────────────────────────────────────────
    lines += [
        f"## 🤖 AI-Powered Fraud Investigation (Gemini)",
        f"",
        f"### Executive Summary (for Fraud Managers)",
        f"",
        ai_result.get("executive", "_Not available_"),
        f"",
        f"### Technical Fraud Analysis (for SOC Analysts)",
        f"",
        ai_result.get("technical", "_Not available_"),
        f"",
        f"### SOC Action List",
        f"",
        ai_result.get("recommendations", "_Not available_"),
        f"",
        f"---",
        f"",
    ]

    # ── Fired Rules ─────────────────────────────────────────────────────────
    fired = risk_result.get("fired_rules", [])
    if fired:
        lines += [
            f"## 📏 Fired Fraud Detection Rules ({len(fired)})",
            f"",
        ]
        for rule in fired:
            lines.append(f"- `{rule}`")
        lines += [f""]

    lines += [
        f"---",
        f"*Report generated by DroidSentinel — Banking Fraud APK Triage System. "
        f"AI summaries are evidence-grounded; always verify findings with your SOC team before taking action.*",
    ]

    return "\n".join(lines)
