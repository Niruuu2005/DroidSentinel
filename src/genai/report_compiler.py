"""
Markdown Report Compiler — Sprint 42
Assembles static analysis evidence and Gemini AI summaries into a
structured Markdown report suitable for analyst review and export.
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

    # ── Header ──────────────────────────────────────────────────────────────
    lines += [
        f"# 📋 APK Static Analysis Report",
        f"",
        f"> **Generated:** {now}  ",
        f"> **Analysis ID:** `{analysis_id}`  ",
        f"> **File:** `{file_name}`  ",
        f"> **SHA-256:** `{sample_sha256}`",
        f"",
        f"---",
        f"",
    ]

    # ── Risk Summary Card ───────────────────────────────────────────────────
    lines += [
        f"## ⚠️ Risk Summary",
        f"",
        f"| Field | Value |",
        f"|-------|-------|",
        f"| **App Name** | {app} |",
        f"| **Package** | `{pkg}` |",
        f"| **Risk Score** | **{score}/100** |",
        f"| **Severity** | {_severity_badge(sev)} |",
        f"| **Classification** | {cls} |",
        f"| **Confidence** | {conf:.0%} |",
        f"",
        f"### Score Breakdown",
        f"```",
        _risk_bar(cat.get("permissions",   0), 20, "Permissions"),
        _risk_bar(cat.get("components",    0), 15, "Components"),
        _risk_bar(cat.get("code",          0), 25, "Code/APIs"),
        _risk_bar(cat.get("network",       0), 20, "Network IOCs"),
        _risk_bar(cat.get("obfuscation",   0), 10, "Obfuscation"),
        _risk_bar(cat.get("impersonation", 0), 10, "Impersonation"),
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
        lines += [f"## 🔒 Risky Permissions ({len(risky_perms)})", f""]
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
        lines += [f"## 📦 Risky Components ({len(risky_comps)})", f""]
        for c in risky_comps:
            flags = []
            if c.get("is_sms_receiver"):         flags.append("📨 SMS Receiver")
            if c.get("is_boot_receiver"):         flags.append("🔄 Boot Receiver")
            if c.get("is_accessibility_service"): flags.append("♿ Accessibility Service")
            if c.get("is_exported"):              flags.append("🌐 Exported")
            tag = " | ".join(flags) if flags else "Exported (no permission)"
            lines.append(f"- `{c['name']}` ({c['type']}) — {tag}")
        lines += [f"", f"---", f""]

    # ── DEX / Code Findings ─────────────────────────────────────────────────
    apis = dex_result.get("sensitive_apis", [])
    if apis:
        lines += [f"## ⚙️ Sensitive APIs in DEX ({len(apis)})", f""]
        for api in apis:
            lines.append(f"- `{api}`")
        lines += [f"", f"---", f""]

    # ── Network IOCs ────────────────────────────────────────────────────────
    iocs = dex_result.get("iocs", {})
    ioc_lines = []
    for url in iocs.get("urls", []):
        ioc_lines.append(f"- 🌐 URL: `{url}`")
    for ip in iocs.get("ips", []):
        ioc_lines.append(f"- 📡 IP: `{ip}`")
    for bot in iocs.get("telegram_bots", []):
        ioc_lines.append(f"- 📲 Telegram: `{bot}`")
    for email in iocs.get("emails", []):
        ioc_lines.append(f"- 📧 Email: `{email}`")
    if ioc_lines:
        lines += [f"## 🕵️ Network IOCs ({len(ioc_lines)})", f""]
        lines += ioc_lines
        lines += [f"", f"---", f""]

    # ── Bank Impersonation ───────────────────────────────────────────────────
    bank_hits = dex_result.get("bank_impersonation", [])
    if bank_hits:
        lines += [
            f"## 🏦 Bank/Fintech Brand Impersonation",
            f"",
            f"Matched brands: " + ", ".join(f"`{b}`" for b in bank_hits),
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

    # ── AI Summaries ────────────────────────────────────────────────────────
    lines += [
        f"## 🤖 AI-Assisted Analysis",
        f"",
        f"### Executive Summary",
        f"",
        ai_result.get("executive", "_Not available_"),
        f"",
        f"### Technical Narrative",
        f"",
        ai_result.get("technical", "_Not available_"),
        f"",
        f"### Recommendations",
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
            f"## 📏 Fired Detection Rules ({len(fired)})",
            f"",
        ]
        for rule in fired:
            lines.append(f"- `{rule}`")
        lines += [f""]

    lines += [
        f"---",
        f"*Report generated by BOI Cybersecurity APK Analysis Platform. "
        f"AI summaries are machine-assisted; always verify findings manually.*",
    ]

    return "\n".join(lines)
