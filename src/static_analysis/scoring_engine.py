"""
Fraud Risk Scoring Engine — Sprints 30-38
Loads YAML rules, aggregates per-category fraud scores with caps, computes total
risk score 0-100, maps to severity band, and assigns a banking fraud classification
tag based on the strongest signal combination.
"""

import os
import yaml
import math
from typing import Dict, Any, List, Optional, Tuple
from src.utils.logging import logger

# ─── Rule Loader (Sprint 31) ─────────────────────────────────────────────────

_RULES_FILE = os.path.join(os.path.dirname(__file__), "scoring_rules.yaml")

_RULES_CACHE: Optional[Dict[str, Any]] = None


def _load_rules() -> Dict[str, Any]:
    global _RULES_CACHE
    if _RULES_CACHE is None:
        with open(_RULES_FILE, "r", encoding="utf-8") as f:
            _RULES_CACHE = yaml.safe_load(f)
        logger.debug(f"Loaded {len(_RULES_CACHE['rules'])} scoring rules from {_RULES_FILE}")
    return _RULES_CACHE


def get_rule(name: str) -> Optional[Dict[str, Any]]:
    rules = _load_rules()
    for rule in rules["rules"]:
        if rule["name"] == name:
            return rule
    return None


# ─── Category Score Calculators (Sprints 32-36) ──────────────────────────────

class RiskCalculator:
    """Aggregates fraud evidence from each analysis module into an explainable total risk score."""

    def __init__(self):
        config = _load_rules()
        self.rules_by_name: Dict[str, Dict] = {r["name"]: r for r in config["rules"]}
        self.caps: Dict[str, int] = config["category_caps"]
        self.severity_bands: List[Dict] = config["severity_bands"]

    # Sprint 32 — Permission component (cap 20)
    def score_permissions(self, permissions: List[Dict[str, Any]]) -> Tuple[float, List[str]]:
        """
        Score from manifest permission list.
        Each permission maps via risk_level → weight from matching rule.
        """
        matched_rules: List[str] = []
        raw_score = 0.0

        # Risk-level weight mapping
        risk_weights = {"critical": 10, "high": 6, "medium": 3, "low": 1}

        # Permission → rule name mapping
        perm_rule_map = {
            "android.permission.READ_SMS":                        "perm_read_sms",
            "android.permission.RECEIVE_SMS":                     "perm_receive_sms",
            "android.permission.BIND_ACCESSIBILITY_SERVICE":      "perm_bind_accessibility",
            "android.permission.SEND_SMS":                        "perm_send_sms",
            "android.permission.SYSTEM_ALERT_WINDOW":             "perm_system_alert_window",
            "android.permission.RECORD_AUDIO":                    "perm_record_audio",
            "android.permission.CAMERA":                          "perm_camera",
            "android.permission.REQUEST_INSTALL_PACKAGES":        "perm_request_install_packages",
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": "perm_notification_listener",
            "android.permission.READ_CONTACTS":                   "perm_read_contacts",
            "android.permission.CALL_PHONE":                      "perm_call_phone",
            "android.permission.READ_PHONE_STATE":                "perm_read_phone_state",
            "android.permission.ACCESS_FINE_LOCATION":            "perm_fine_location",
            "android.permission.QUERY_ALL_PACKAGES":              "perm_query_all_packages",
            "android.permission.WRITE_EXTERNAL_STORAGE":          "perm_write_storage",
        }

        seen_rules = set()
        for perm in permissions:
            perm_name = perm.get("name", "")
            rule_name = perm_rule_map.get(perm_name)
            if rule_name and rule_name not in seen_rules:
                rule = self.rules_by_name.get(rule_name)
                if rule:
                    raw_score += rule["weight"]
                    matched_rules.append(rule_name)
                    seen_rules.add(rule_name)

        capped = min(raw_score, self.caps["permissions"])
        logger.debug(f"Permission score: {raw_score} → capped {capped}")
        return capped, matched_rules

    # Sprint 33 — Component component (cap 15)
    def score_components(self, components: List[Dict[str, Any]]) -> Tuple[float, List[str]]:
        matched_rules: List[str] = []
        raw_score = 0.0

        has_exported_activity = False
        has_exported_service = False
        has_exported_receiver = False

        for comp in components:
            comp_type = comp.get("type", "")
            is_exported = comp.get("is_exported", False)

            # SMS receiver (Sprint 22 detection)
            if comp.get("is_sms_receiver"):
                raw_score += self.rules_by_name["comp_sms_receiver"]["weight"]
                matched_rules.append("comp_sms_receiver")

            # Boot receiver (persistence)
            if comp.get("is_boot_receiver"):
                raw_score += self.rules_by_name["comp_boot_receiver"]["weight"]
                matched_rules.append("comp_boot_receiver")

            # Accessibility service
            if comp.get("is_accessibility_service"):
                raw_score += self.rules_by_name["comp_accessibility_service"]["weight"]
                matched_rules.append("comp_accessibility_service")

            # Exported components (flag once per type to avoid inflating)
            if is_exported:
                if comp_type == "activity" and not has_exported_activity:
                    raw_score += self.rules_by_name["comp_exported_activity"]["weight"]
                    matched_rules.append("comp_exported_activity")
                    has_exported_activity = True
                elif comp_type == "service" and not has_exported_service:
                    raw_score += self.rules_by_name["comp_exported_service"]["weight"]
                    matched_rules.append("comp_exported_service")
                    has_exported_service = True
                elif comp_type == "receiver" and not has_exported_receiver:
                    raw_score += self.rules_by_name["comp_exported_receiver"]["weight"]
                    matched_rules.append("comp_exported_receiver")
                    has_exported_receiver = True

        capped = min(raw_score, self.caps["components"])
        logger.debug(f"Component score: {raw_score} → capped {capped}")
        return capped, matched_rules

    # Sprint 34 — Code/API behavior (cap 25)
    def score_code(self, dex_result: Dict[str, Any]) -> Tuple[float, List[str]]:
        sensitive_apis: List[str] = dex_result.get("sensitive_apis", [])
        matched_rules: List[str] = []
        raw_score = 0.0

        api_rule_map = {
            "sendTextMessage":             "code_send_sms_api",
            "AccessibilityService":        "code_accessibility_api",
            "onAccessibilityEvent":        "code_accessibility_api",
            "DexClassLoader":              "code_dex_classloader",
            "PathClassLoader":             "code_dex_classloader",
            "ClipboardManager":            "code_clipboard_harvest",
            "DevicePolicyManager":         "code_device_admin",
            "Runtime.exec":                "code_runtime_exec",
            "ProcessBuilder":              "code_runtime_exec",
            "MediaRecorder":               "code_camera_record",
            "ContactsContract":            "code_contact_exfil",
            "TYPE_SYSTEM_ALERT":           "code_overlay_api",
            "TYPE_APPLICATION_OVERLAY":    "code_overlay_api",
            "getInstalledPackages":        "code_package_enum",
        }

        seen_rules = set()
        for api in sensitive_apis:
            rule_name = api_rule_map.get(api)
            if rule_name and rule_name not in seen_rules:
                rule = self.rules_by_name.get(rule_name)
                if rule:
                    raw_score += rule["weight"]
                    matched_rules.append(rule_name)
                    seen_rules.add(rule_name)

        capped = min(raw_score, self.caps["code"])
        logger.debug(f"Code score: {raw_score} → capped {capped}")
        return capped, matched_rules

    # Sprint 35 — Network IOC (cap 20)
    def score_network(self, dex_result: Dict[str, Any]) -> Tuple[float, List[str]]:
        iocs = dex_result.get("iocs", {})
        matched_rules: List[str] = []
        raw_score = 0.0

        if iocs.get("urls"):
            raw_score += self.rules_by_name["net_c2_url"]["weight"]
            matched_rules.append("net_c2_url")

        if iocs.get("ips"):
            raw_score += self.rules_by_name["net_suspicious_ip"]["weight"]
            matched_rules.append("net_suspicious_ip")

        if iocs.get("telegram_bots"):
            raw_score += self.rules_by_name["net_telegram_c2"]["weight"]
            matched_rules.append("net_telegram_c2")

        if iocs.get("emails"):
            raw_score += self.rules_by_name["net_suspicious_email"]["weight"]
            matched_rules.append("net_suspicious_email")

        if iocs.get("domains"):
            raw_score += self.rules_by_name["net_suspicious_domain"]["weight"]
            matched_rules.append("net_suspicious_domain")

        capped = min(raw_score, self.caps["network"])
        logger.debug(f"Network score: {raw_score} → capped {capped}")
        return capped, matched_rules

    # Sprint 36 — Obfuscation + Impersonation (cap 10 + 10)
    def score_obfuscation(self, dex_result: Dict[str, Any]) -> Tuple[float, List[str]]:
        obf = dex_result.get("obfuscation", {})
        matched_rules: List[str] = []
        raw_score = 0.0

        if obf.get("high_entropy_string_count", 0) >= 1:
            raw_score += self.rules_by_name["obf_high_entropy"]["weight"]
            matched_rules.append("obf_high_entropy")

        if obf.get("short_class_name_count", 0) >= 5:
            raw_score += self.rules_by_name["obf_short_classnames"]["weight"]
            matched_rules.append("obf_short_classnames")

        capped = min(raw_score, self.caps["obfuscation"])
        return capped, matched_rules

    def score_impersonation(self, dex_result: Dict[str, Any]) -> Tuple[float, List[str]]:
        bank_hits = dex_result.get("bank_impersonation", [])
        matched_rules: List[str] = []
        raw_score = 0.0

        if bank_hits:
            raw_score += self.rules_by_name["imp_bank_brand"]["weight"]
            matched_rules.append("imp_bank_brand")

        capped = min(raw_score, self.caps["impersonation"])
        return capped, matched_rules

    # Sprint 37 — Aggregate, severity band, classification ────────────────────

    def compute(
        self,
        manifest_result: Dict[str, Any],
        dex_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Master scoring method. Combines all category scores into a total
        risk score 0-100, maps to severity band, and assigns a classification tag.
        """
        perm_score, perm_rules   = self.score_permissions(manifest_result.get("permissions", []))
        comp_score, comp_rules   = self.score_components(manifest_result.get("components", []))
        code_score, code_rules   = self.score_code(dex_result)
        net_score,  net_rules    = self.score_network(dex_result)
        obf_score,  obf_rules    = self.score_obfuscation(dex_result)
        imp_score,  imp_rules    = self.score_impersonation(dex_result)

        total_score = perm_score + comp_score + code_score + net_score + obf_score + imp_score
        total_score = round(min(total_score, 100.0), 1)

        severity = self._severity_band(total_score)
        classification = self._classify(total_score, dex_result, manifest_result)

        all_fired_rules = (
            perm_rules + comp_rules + code_rules + net_rules + obf_rules + imp_rules
        )

        # Sprint 38 — Confidence score
        confidence = self._confidence(all_fired_rules, manifest_result, dex_result)

        return {
            "total_score": total_score,
            "severity": severity["label"],
            "severity_color": severity["color"],
            "classification": classification,
            "confidence": confidence,
            "category_scores": {
                "permissions": round(perm_score, 1),
                "components":  round(comp_score, 1),
                "code":        round(code_score, 1),
                "network":     round(net_score, 1),
                "obfuscation": round(obf_score, 1),
                "impersonation": round(imp_score, 1),
            },
            "fired_rules": all_fired_rules,
        }

    def _severity_band(self, score: float) -> Dict[str, str]:
        for band in self.severity_bands:
            if band["min"] <= score <= band["max"]:
                return band
        return {"label": "Unknown", "color": "#888888"}

    def _classify(
        self,
        score: float,
        dex_result: Dict[str, Any],
        manifest_result: Dict[str, Any],
    ) -> str:
        """
        Heuristic classification tag based on strongest signal combination.
        """
        bank_hits = dex_result.get("bank_impersonation", [])
        telegram  = dex_result.get("iocs", {}).get("telegram_bots", [])
        apis      = set(dex_result.get("sensitive_apis", []))
        perms     = {p["name"] for p in manifest_result.get("permissions", [])}

        sms_trojan = (
            "android.permission.READ_SMS" in perms or
            "android.permission.RECEIVE_SMS" in perms or
            "sendTextMessage" in apis
        )
        overlay = (
            "android.permission.SYSTEM_ALERT_WINDOW" in perms or
            "TYPE_SYSTEM_ALERT" in apis or
            "TYPE_APPLICATION_OVERLAY" in apis
        )
        spyware = (
            "android.permission.RECORD_AUDIO" in perms and
            "android.permission.CAMERA" in perms
        )

        # UPI / KYC impersonation (Scenario 3)
        upi_keywords = {"upi", "bhim", "phonepe", "gpay", "googlepay", "paytm", "bharatpe"}
        has_upi_impersonation = bool(upi_keywords & {b.lower() for b in bank_hits})

        if bank_hits and sms_trojan and overlay:
            return "Banking Trojan"
        if bank_hits and sms_trojan:
            return "OTP Interceptor"
        if bank_hits and overlay:
            return "Overlay Phishing App"
        if has_upi_impersonation and (sms_trojan or overlay):
            return "UPI/KYC Fraud App"
        if has_upi_impersonation:
            return "UPI Impersonation App"
        if sms_trojan and telegram:
            return "SMS Exfiltrator"
        if spyware:
            return "Spyware"
        if "DexClassLoader" in apis:
            return "Dropper / Loader"
        if bank_hits and score >= 40:
            return "Fake Banking App"
        if bank_hits:
            return "Banking Impersonation App"
        if score >= 50:
            return "Suspicious / Unclassified"
        return "Benign"

    # Sprint 38 — Confidence scoring
    def _confidence(
        self,
        fired_rules: List[str],
        manifest_result: Dict[str, Any],
        dex_result: Dict[str, Any],
    ) -> float:
        """
        Confidence = weighted combination of how many independent evidence
        source categories fired (0.0 - 1.0).
        """
        sources = {
            "manifest":     bool(manifest_result.get("permissions") or manifest_result.get("components")),
            "dex_ioc":      bool(dex_result.get("iocs", {}).get("urls") or dex_result.get("iocs", {}).get("ips")),
            "dex_api":      bool(dex_result.get("sensitive_apis")),
            "impersonation": bool(dex_result.get("bank_impersonation")),
            "obfuscation":  bool(dex_result.get("obfuscation", {}).get("high_entropy_string_count", 0)),
            "telegram":     bool(dex_result.get("iocs", {}).get("telegram_bots")),
        }

        source_weights = {
            "manifest": 0.15,
            "dex_ioc": 0.25,
            "dex_api": 0.25,
            "impersonation": 0.15,
            "obfuscation": 0.10,
            "telegram": 0.10,
        }

        confidence = sum(source_weights[k] for k, v in sources.items() if v)
        return round(confidence, 2)
