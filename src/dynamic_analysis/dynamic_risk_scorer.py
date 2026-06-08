"""
Dynamic Risk Scorer — Sprints 80-81
Integrates dynamic analysis findings into the risk scoring pipeline.

- Sprint 80: Computes a dynamic risk score (0-40) from behavioral findings
- Sprint 81: Applies critical severity overrides on OTP/credential exfiltration

Dynamic score categories:
  - SMS intercept / OTP exfil   (cap 20)
  - Accessibility / overlay     (cap 15)
  - Network / Frida C2          (cap 20)
  - Subprocess / DEX drop       (cap 10)
  - Identity extraction         (cap 10)
  Total dynamic contribution    (cap 40, added on top of static score)
"""

from typing import List, Dict, Any
from src.utils.logging import logger

# Category contribution caps
DYNAMIC_CAPS = {
    "sms_intercept":     20,
    "exfil":             20,
    "overlay":           15,
    "accessibility":     15,
    "c2":                20,
    "dex_drop":          10,
    "subprocess":        10,
    "identity":          10,
    "notification":       6,
    "clipboard":          6,
    "device_admin":       8,
    "sandbox_evasion":    5,
    "privilege_escalation": 8,
}

# Sprint 81: Critical overrides — these findings immediately force Critical severity
CRITICAL_OVERRIDE_CATEGORIES = {"sms_intercept", "exfil", "c2"}
CRITICAL_OVERRIDE_TITLES_PARTIAL = [
    "OTP", "credential", "exfiltrat", "Telegram Bot C2",
    "sendTextMessage", "IMEI", "identity extract",
]


class DynamicRiskScorer:
    """
    Sprint 80-81: Computes dynamic risk delta from normalized behavioral findings.
    """

    @staticmethod
    def compute(findings: List[Dict[str, Any]], static_score: int = 0) -> Dict[str, Any]:
        """
        Compute dynamic risk contribution from behavioral findings and
        merge with existing static score.

        Returns:
          dynamic_category_scores  - dict of category → raw score (before cap)
          dynamic_capped_scores    - dict of category → capped score
          dynamic_total            - sum of capped dynamic scores (max 40)
          combined_total           - static_score + dynamic_total (max 100)
          severity_override        - True if a critical override triggered
          override_reason          - description of the override trigger
          classification           - updated classification if overridden
        """
        category_raw: Dict[str, int] = {}
        override_triggered = False
        override_reason = ""

        for finding in findings:
            category = finding.get("category", "unknown")
            risk = finding.get("risk_contribution", 0)
            severity = finding.get("severity", "Medium")
            title = finding.get("title", "")

            category_raw[category] = category_raw.get(category, 0) + risk

            # Sprint 81: Check for critical override conditions
            if not override_triggered:
                if category in CRITICAL_OVERRIDE_CATEGORIES and severity == "Critical":
                    override_triggered = True
                    override_reason = f"Critical dynamic finding: {title}"
                elif any(kw.lower() in title.lower() for kw in CRITICAL_OVERRIDE_TITLES_PARTIAL):
                    override_triggered = True
                    override_reason = f"OTP/credential exfiltration detected: {title}"

        # Apply per-category caps
        capped: Dict[str, int] = {}
        for cat, raw in category_raw.items():
            cap = DYNAMIC_CAPS.get(cat, 5)
            capped[cat] = min(raw, cap)

        dynamic_total = min(sum(capped.values()), 40)
        combined_total = min(static_score + dynamic_total, 100)

        # If override triggered, force score to at least 85
        if override_triggered and combined_total < 85:
            combined_total = 85
            logger.warning(f"Dynamic critical override applied: {override_reason}")

        # Re-derive severity from combined score
        if combined_total >= 75:
            severity = "Critical"
            classification = "Banking Trojan / Active Threat"
        elif combined_total >= 50:
            severity = "High"
            classification = "Suspicious — Dynamic Behaviors Confirmed"
        elif combined_total >= 25:
            severity = "Medium"
            classification = "Suspicious — Monitor Required"
        elif combined_total > 0:
            severity = "Low"
            classification = "Low Risk"
        else:
            severity = "Clean"
            classification = "Benign"

        if override_triggered:
            classification = "Banking Trojan / OTP Exfiltrator — CONFIRMED"

        result = {
            "dynamic_category_scores": category_raw,
            "dynamic_capped_scores": capped,
            "dynamic_total": dynamic_total,
            "static_score": static_score,
            "combined_total": combined_total,
            "severity": severity,
            "classification": classification,
            "severity_override": override_triggered,
            "override_reason": override_reason,
            "findings_count": len(findings),
        }

        logger.info(
            f"DynamicRiskScorer: static={static_score} + dynamic={dynamic_total} "
            f"= combined={combined_total} severity={severity} override={override_triggered}"
        )
        return result
