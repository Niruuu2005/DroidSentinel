"""
Tests for Risk Scoring Engine — Sprints 30-38
Validates rule loading, category calculators, aggregation, severity band mapping,
classification tags, and confidence scoring using synthetic manifest/DEX payloads.
"""

import pytest
from src.static_analysis.scoring_engine import RiskCalculator, _load_rules, get_rule


# ─── Sprint 31: Rule loader ───────────────────────────────────────────────────

class TestRuleLoader:
    def test_rules_load_successfully(self):
        rules = _load_rules()
        assert "rules" in rules
        assert "severity_bands" in rules
        assert "category_caps" in rules
        assert len(rules["rules"]) >= 10

    def test_get_rule_by_name(self):
        rule = get_rule("perm_read_sms")
        assert rule is not None
        assert rule["category"] == "permissions"
        assert rule["weight"] > 0

    def test_get_nonexistent_rule_returns_none(self):
        assert get_rule("nonexistent_rule_xyz") is None

    def test_category_caps_all_present(self):
        rules = _load_rules()
        caps = rules["category_caps"]
        for cat in ["permissions", "components", "code", "network", "obfuscation", "impersonation"]:
            assert cat in caps


# ─── Sprint 32: Permission scoring ───────────────────────────────────────────

class TestPermissionScoring:
    def setup_method(self):
        self.calc = RiskCalculator()

    def test_critical_permissions_score_high(self):
        perms = [
            {"name": "android.permission.READ_SMS",              "risk_level": "critical"},
            {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "risk_level": "critical"},
        ]
        score, rules = self.calc.score_permissions(perms)
        assert score > 0
        assert "perm_read_sms" in rules
        assert "perm_bind_accessibility" in rules

    def test_permissions_capped_at_20(self):
        # Load all high-risk permissions at once
        perms = [
            {"name": "android.permission.READ_SMS",              "risk_level": "critical"},
            {"name": "android.permission.RECEIVE_SMS",           "risk_level": "critical"},
            {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "risk_level": "critical"},
            {"name": "android.permission.SEND_SMS",              "risk_level": "high"},
            {"name": "android.permission.SYSTEM_ALERT_WINDOW",   "risk_level": "high"},
            {"name": "android.permission.RECORD_AUDIO",          "risk_level": "high"},
            {"name": "android.permission.CAMERA",                "risk_level": "high"},
            {"name": "android.permission.REQUEST_INSTALL_PACKAGES", "risk_level": "high"},
            {"name": "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "risk_level": "high"},
        ]
        score, _ = self.calc.score_permissions(perms)
        assert score <= 20

    def test_empty_permissions_score_zero(self):
        score, rules = self.calc.score_permissions([])
        assert score == 0.0
        assert rules == []

    def test_low_risk_permissions_score_low(self):
        perms = [{"name": "android.permission.WRITE_EXTERNAL_STORAGE", "risk_level": "medium"}]
        score, rules = self.calc.score_permissions(perms)
        assert 0 < score < 10


# ─── Sprint 33: Component scoring ────────────────────────────────────────────

class TestComponentScoring:
    def setup_method(self):
        self.calc = RiskCalculator()

    def test_sms_receiver_component_scores(self):
        comps = [{"type": "receiver", "name": "SmsRecv", "is_exported": True,
                  "is_sms_receiver": True, "is_boot_receiver": False, "is_accessibility_service": False}]
        score, rules = self.calc.score_components(comps)
        assert "comp_sms_receiver" in rules
        assert score > 0

    def test_boot_receiver_component_scores(self):
        comps = [{"type": "receiver", "name": "BootRecv", "is_exported": True,
                  "is_sms_receiver": False, "is_boot_receiver": True, "is_accessibility_service": False}]
        score, rules = self.calc.score_components(comps)
        assert "comp_boot_receiver" in rules

    def test_accessibility_service_scores(self):
        comps = [{"type": "service", "name": "A11yService", "is_exported": False,
                  "is_sms_receiver": False, "is_boot_receiver": False, "is_accessibility_service": True}]
        score, rules = self.calc.score_components(comps)
        assert "comp_accessibility_service" in rules
        assert score >= 10

    def test_components_capped_at_15(self):
        comps = [
            {"type": "receiver", "name": "R", "is_exported": True,
             "is_sms_receiver": True, "is_boot_receiver": True, "is_accessibility_service": False},
            {"type": "service",  "name": "S", "is_exported": True,
             "is_sms_receiver": False, "is_boot_receiver": False, "is_accessibility_service": True},
            {"type": "activity", "name": "A", "is_exported": True,
             "is_sms_receiver": False, "is_boot_receiver": False, "is_accessibility_service": False},
        ]
        score, _ = self.calc.score_components(comps)
        assert score <= 15

    def test_clean_app_no_risky_components(self):
        comps = [{"type": "activity", "name": "Main", "is_exported": False,
                  "is_sms_receiver": False, "is_boot_receiver": False, "is_accessibility_service": False}]
        score, rules = self.calc.score_components(comps)
        assert score == 0.0


# ─── Sprint 34: Code/API scoring ─────────────────────────────────────────────

class TestCodeScoring:
    def setup_method(self):
        self.calc = RiskCalculator()

    def _dex(self, apis=None, **kwargs):
        return {"sensitive_apis": apis or [], "iocs": {}, "bank_impersonation": [], "obfuscation": {}, **kwargs}

    def test_sms_api_scores(self):
        score, rules = self.calc.score_code(self._dex(["sendTextMessage", "SmsManager"]))
        assert "code_send_sms_api" in rules
        assert score > 0

    def test_dex_classloader_scores(self):
        score, rules = self.calc.score_code(self._dex(["DexClassLoader"]))
        assert "code_dex_classloader" in rules

    def test_runtime_exec_scores(self):
        score, rules = self.calc.score_code(self._dex(["Runtime.exec"]))
        assert "code_runtime_exec" in rules

    def test_code_capped_at_25(self):
        all_apis = [
            "sendTextMessage", "AccessibilityService", "DexClassLoader",
            "ClipboardManager", "DevicePolicyManager", "Runtime.exec",
            "MediaRecorder", "ContactsContract", "TYPE_SYSTEM_ALERT",
            "getInstalledPackages"
        ]
        score, _ = self.calc.score_code(self._dex(all_apis))
        assert score <= 25

    def test_clean_code_zero_score(self):
        score, rules = self.calc.score_code(self._dex([]))
        assert score == 0.0
        assert rules == []


# ─── Sprint 35: Network IOC scoring ──────────────────────────────────────────

class TestNetworkScoring:
    def setup_method(self):
        self.calc = RiskCalculator()

    def _dex_with_iocs(self, **iocs):
        return {
            "sensitive_apis": [],
            "iocs": {"urls": [], "ips": [], "emails": [], "telegram_bots": [], "domains": [], **iocs},
            "bank_impersonation": [],
            "obfuscation": {}
        }

    def test_url_scores(self):
        score, rules = self.calc.score_network(self._dex_with_iocs(urls=["https://evil.ru/gate"]))
        assert "net_c2_url" in rules
        assert score > 0

    def test_telegram_scores(self):
        score, rules = self.calc.score_network(self._dex_with_iocs(telegram_bots=["bot123:token"]))
        assert "net_telegram_c2" in rules

    def test_network_capped_at_20(self):
        score, _ = self.calc.score_network(self._dex_with_iocs(
            urls=["https://c2.evil.com"],
            ips=["45.11.22.33"],
            telegram_bots=["bot123:token"],
            emails=["x@evil.com"],
            domains=["evil.xyz"]
        ))
        assert score <= 20

    def test_no_iocs_zero_score(self):
        score, rules = self.calc.score_network(self._dex_with_iocs())
        assert score == 0.0


# ─── Sprint 36: Obfuscation + Impersonation scoring ─────────────────────────

class TestObfuscationAndImpersonationScoring:
    def setup_method(self):
        self.calc = RiskCalculator()

    def _dex(self, obf=None, imp=None):
        return {
            "sensitive_apis": [],
            "iocs": {},
            "bank_impersonation": imp or [],
            "obfuscation": obf or {}
        }

    def test_high_entropy_obfuscation_scores(self):
        score, rules = self.calc.score_obfuscation(
            self._dex(obf={"high_entropy_string_count": 5, "short_class_name_count": 10})
        )
        assert "obf_high_entropy" in rules
        assert score > 0

    def test_obfuscation_capped_at_10(self):
        score, _ = self.calc.score_obfuscation(
            self._dex(obf={"high_entropy_string_count": 100, "short_class_name_count": 1000})
        )
        assert score <= 10

    def test_bank_impersonation_scores(self):
        score, rules = self.calc.score_impersonation(self._dex(imp=["boi", "upi"]))
        assert "imp_bank_brand" in rules
        assert score > 0

    def test_no_impersonation_zero_score(self):
        score, rules = self.calc.score_impersonation(self._dex(imp=[]))
        assert score == 0.0


# ─── Sprint 37: Aggregation, severity band, classification ───────────────────

class TestAggregationAndSeverity:
    def setup_method(self):
        self.calc = RiskCalculator()

    def _make_banking_trojan_inputs(self):
        manifest = {
            "permissions": [
                {"name": "android.permission.READ_SMS",              "risk_level": "critical"},
                {"name": "android.permission.RECEIVE_SMS",           "risk_level": "critical"},
                {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "risk_level": "critical"},
                {"name": "android.permission.SYSTEM_ALERT_WINDOW",   "risk_level": "high"},
                {"name": "android.permission.REQUEST_INSTALL_PACKAGES", "risk_level": "high"},
            ],
            "components": [
                {"type": "receiver", "name": "SmsBroadcast", "is_exported": True,
                 "is_sms_receiver": True, "is_boot_receiver": True, "is_accessibility_service": False},
                {"type": "service",  "name": "A11yService",  "is_exported": False,
                 "is_sms_receiver": False, "is_boot_receiver": False, "is_accessibility_service": True},
            ]
        }
        dex = {
            "sensitive_apis": ["sendTextMessage", "AccessibilityService", "DexClassLoader", "TYPE_SYSTEM_ALERT"],
            "iocs": {
                "urls":          ["https://panel.fraud.ru/gate.php"],
                "ips":           ["185.220.101.45"],
                "telegram_bots": ["bot9876543210:AAFakeLongBotTokenStringHere12345"],
                "emails":        ["attacker@protonmail.com"],
                "domains":       ["fraud.ru"]
            },
            "bank_impersonation": ["boi", "upi"],
            "obfuscation": {"high_entropy_string_count": 12, "short_class_name_count": 45, "score": 75.0}
        }
        return manifest, dex

    def test_banking_trojan_scores_critical(self):
        manifest, dex = self._make_banking_trojan_inputs()
        result = self.calc.compute(manifest, dex)
        assert result["total_score"] >= 75
        assert result["severity"] == "Critical"

    def test_banking_trojan_classification(self):
        manifest, dex = self._make_banking_trojan_inputs()
        result = self.calc.compute(manifest, dex)
        assert "Banking" in result["classification"] or "Trojan" in result["classification"]

    def test_clean_app_scores_clean(self):
        manifest = {"permissions": [], "components": []}
        dex = {"sensitive_apis": [], "iocs": {}, "bank_impersonation": [], "obfuscation": {}}
        result = self.calc.compute(manifest, dex)
        assert result["total_score"] == 0.0
        assert result["severity"] == "Clean"
        assert result["classification"] == "Benign"

    def test_total_score_never_exceeds_100(self):
        manifest, dex = self._make_banking_trojan_inputs()
        result = self.calc.compute(manifest, dex)
        assert result["total_score"] <= 100.0

    def test_result_has_all_required_keys(self):
        result = self.calc.compute({"permissions": [], "components": []},
                                   {"sensitive_apis": [], "iocs": {}, "bank_impersonation": [], "obfuscation": {}})
        for key in ["total_score", "severity", "severity_color", "classification",
                    "confidence", "category_scores", "fired_rules"]:
            assert key in result

    def test_category_scores_all_present(self):
        result = self.calc.compute({"permissions": [], "components": []},
                                   {"sensitive_apis": [], "iocs": {}, "bank_impersonation": [], "obfuscation": {}})
        for cat in ["permissions", "components", "code", "network", "obfuscation", "impersonation"]:
            assert cat in result["category_scores"]


# ─── Sprint 38: Confidence scoring ───────────────────────────────────────────

class TestConfidenceScoring:
    def setup_method(self):
        self.calc = RiskCalculator()

    def test_zero_evidence_zero_confidence(self):
        fired = []
        conf = self.calc._confidence(
            fired,
            {"permissions": [], "components": []},
            {"sensitive_apis": [], "iocs": {}, "bank_impersonation": [], "obfuscation": {}}
        )
        assert conf == 0.0

    def test_many_evidence_sources_high_confidence(self):
        fired = ["net_c2_url", "net_telegram_c2", "code_accessibility_api", "imp_bank_brand"]
        conf = self.calc._confidence(
            fired,
            {"permissions": [{"name": "android.permission.READ_SMS"}], "components": []},
            {
                "sensitive_apis": ["AccessibilityService"],
                "iocs": {"urls": ["https://c2.evil.com"], "telegram_bots": ["bot123:tok"], "ips": [], "emails": [], "domains": []},
                "bank_impersonation": ["boi"],
                "obfuscation": {"high_entropy_string_count": 3}
            }
        )
        assert conf > 0.5

    def test_confidence_is_between_0_and_1(self):
        conf = self.calc._confidence([], {}, {})
        assert 0.0 <= conf <= 1.0
