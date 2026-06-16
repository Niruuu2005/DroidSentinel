"""
Sprint 90: Iteration 2 Verification Tests
Validates the complete dynamic sandbox pipeline using mock mode (no real AVD).

Tests every component:
  - ADB interface (mock mode)
  - Logcat parser (all 10 detection rules)
  - PCAP analyzer (suspicious detection, exfil flagging, Telegram C2)
  - Frida hook definitions (valid JS syntax presence) + event parser
  - Sandbox simulator (all simulation methods)
  - Behavioral detectors (overlay, DEX drop, subprocess, sandbox evasion)
  - Dynamic risk scorer (scoring + critical override)
  - Full sandbox orchestrator end-to-end (mock run)
  - Dynamic finding normalizer (all source types)
"""

import os
import pytest
from unittest.mock import patch

from src.dynamic_analysis.adb_interface import ADBInterface, MockADBResponses
from src.dynamic_analysis.logcat_parser import LogcatParser, LogcatDaemon
from src.dynamic_analysis.pcap_analyzer import PCAPAnalyzer, MOCK_PCAP_RECORDS
from src.dynamic_analysis.frida_hooks import (
    FridaEventParser, FRIDA_HOOKS, MOCK_FRIDA_EVENTS, COMBINED_HOOK
)
from src.dynamic_analysis.sandbox_simulator import SandboxSimulator, DANGEROUS_PERMISSIONS
from src.dynamic_analysis.behavioral_detectors import (
    detect_overlay_events, detect_dex_drops,
    detect_subprocess_execution, detect_sandbox_evasion,
    DynamicFindingNormalizer
)
from src.dynamic_analysis.dynamic_risk_scorer import DynamicRiskScorer
from src.dynamic_analysis.sandbox_orchestrator import SandboxOrchestrator


# ─── Fixtures ────────────────────────────────────────────────────────────────

MOCK_LOGCAT_LINES = MockADBResponses.LOGCAT_SAMPLE.splitlines()
MOCK_PACKAGE = "com.fraud.boi.fake"
MOCK_ANALYSIS_ID = "test-dynamic-90"


@pytest.fixture(scope="module")
def mock_adb():
    return ADBInterface(serial="emulator-5554", force_mock=True)


@pytest.fixture(scope="module")
def tmp_workspace(tmp_path_factory):
    return str(tmp_path_factory.mktemp("sandbox_workspace"))


# ═══════════════════════════════════════════════════════════════════════════════
# ADB Interface Tests (Sprints 47-51)
# ═══════════════════════════════════════════════════════════════════════════════

class TestADBInterface:
    def test_mock_mode_enabled(self, mock_adb):
        assert mock_adb.mock is True

    def test_list_devices_returns_emulator(self, mock_adb):
        devices = mock_adb.list_devices()
        assert "emulator-5554" in devices

    def test_start_emulator_mock(self, mock_adb):
        assert mock_adb.start_emulator("Pixel_5_API_33") is True

    def test_stop_emulator_mock(self, mock_adb):
        assert mock_adb.stop_emulator() is True

    def test_restore_snapshot_mock(self, mock_adb):
        assert mock_adb.restore_snapshot("clean_state") is True

    def test_install_apk_mock(self, mock_adb):
        assert mock_adb.install_apk("fake.apk") is True

    def test_uninstall_package_mock(self, mock_adb):
        assert mock_adb.uninstall_package(MOCK_PACKAGE) is True

    def test_list_packages_mock(self, mock_adb):
        pkgs = mock_adb.list_packages()
        assert isinstance(pkgs, list)
        assert len(pkgs) > 0

    def test_check_package_installed_found(self, mock_adb):
        # All mock packages are returned
        pkgs = mock_adb.list_packages()
        assert mock_adb.check_package_installed(pkgs[0]) is True

    def test_resolve_main_activity(self, mock_adb):
        activity = mock_adb.resolve_main_activity(MOCK_PACKAGE)
        assert MOCK_PACKAGE in activity
        assert "MainActivity" in activity

    def test_launch_activity_mock(self, mock_adb):
        assert mock_adb.launch_activity(f"{MOCK_PACKAGE}/.MainActivity") is True

    def test_send_mock_sms(self, mock_adb):
        assert mock_adb.send_mock_sms("+919000000000", "OTP: 123456") is True

    def test_grant_permission_mock(self, mock_adb):
        assert mock_adb.grant_permission(MOCK_PACKAGE, "android.permission.READ_SMS") is True

    def test_grant_all_permissions(self, mock_adb):
        results = mock_adb.grant_all_permissions(MOCK_PACKAGE, DANGEROUS_PERMISSIONS[:3])
        assert all(results.values())

    def test_capture_screenshot_mock(self, mock_adb, tmp_workspace):
        path = os.path.join(tmp_workspace, "test_screenshot.png")
        assert mock_adb.capture_screenshot(path) is True
        assert os.path.exists(path)

    def test_get_device_fingerprint_mock(self, mock_adb):
        fp = mock_adb.get_device_fingerprint()
        assert "generic" in fp.lower() or "emulator" in fp.lower()


# ═══════════════════════════════════════════════════════════════════════════════
# Logcat Parser Tests (Sprints 52-53)
# ═══════════════════════════════════════════════════════════════════════════════

class TestLogcatParser:
    def test_parse_valid_logcat_line(self):
        line = "06-08 10:00:01.123  1234  1235 I ActivityManager: App launched"
        parsed = LogcatParser.parse_line(line)
        assert parsed is not None
        assert parsed["tag"] == "ActivityManager"
        assert parsed["level"] == "I"

    def test_parse_invalid_line_returns_none(self):
        assert LogcatParser.parse_line("garbage line") is None

    def test_scan_detects_sms_send(self):
        lines = ["06-08 10:00:02.456  123  124 D SmsManager: sendTextMessage called to=+917000000000 msg=OTP:834521"]
        events = LogcatParser.scan_lines(lines)
        categories = [e["category"] for e in events]
        assert "sms_intercept" in categories

    def test_scan_detects_accessibility_event(self):
        lines = ["06-08 10:00:03.789  123  124 E AccessibilityService: onAccessibilityEvent TYPE_VIEW_CLICKED"]
        events = LogcatParser.scan_lines(lines)
        categories = [e["category"] for e in events]
        assert "accessibility" in categories

    def test_scan_detects_overlay(self):
        lines = ["06-08 10:00:04.012  123  124 W ActivityManager: App overlay TYPE_APPLICATION_OVERLAY detected"]
        events = LogcatParser.scan_lines(lines)
        categories = [e["category"] for e in events]
        assert "overlay" in categories

    def test_scan_detects_dex_classloader(self):
        lines = ["06-08 10:00:05.111  123  124 I Runtime: DexClassLoader loading /data/data/com.target.app/files/update.dex"]
        events = LogcatParser.scan_lines(lines)
        categories = [e["category"] for e in events]
        assert "dex_drop" in categories

    def test_scan_detects_clipboard(self):
        lines = ["06-08 10:00:07.333  123  124 I ClipboardManager: setPrimaryClip called text=OTP834521"]
        events = LogcatParser.scan_lines(lines)
        categories = [e["category"] for e in events]
        assert "exfil" in categories

    def test_scan_full_mock_log(self):
        events = LogcatParser.scan_lines(MOCK_LOGCAT_LINES)
        assert len(events) >= 4

    def test_scan_event_has_required_fields(self):
        events = LogcatParser.scan_lines(MOCK_LOGCAT_LINES)
        for ev in events:
            assert "category" in ev
            assert "severity" in ev
            assert "risk_contribution" in ev
            assert "raw_evidence" in ev

    def test_each_event_has_positive_risk(self):
        events = LogcatParser.scan_lines(MOCK_LOGCAT_LINES)
        for ev in events:
            assert ev["risk_contribution"] > 0

    def test_logcat_daemon_mock_drain(self, mock_adb):
        daemon = LogcatDaemon(mock_adb)
        daemon.start()
        import time; time.sleep(0.5)
        daemon.stop()
        lines = daemon.drain()
        assert isinstance(lines, list)


# ═══════════════════════════════════════════════════════════════════════════════
# PCAP Analyzer Tests (Sprints 54-59)
# ═══════════════════════════════════════════════════════════════════════════════

class TestPCAPAnalyzer:
    @pytest.fixture(autouse=True)
    def analyzer(self):
        self.pcap = PCAPAnalyzer(use_mock=True, enable_geolocation=False)
        self.result = self.pcap.analyze()

    def test_returns_connections(self):
        assert self.result["total_connections"] >= 3

    def test_detects_suspicious_connections(self):
        assert self.result["suspicious_connections"] >= 2

    def test_detects_cleartext_exfil(self):
        assert self.result["cleartext_exfil_connections"] >= 1

    def test_detects_telegram_c2(self):
        assert self.result["telegram_c2_connections"] >= 1

    def test_dns_queries_present(self):
        assert len(self.result["dns_queries"]) >= 1

    def test_unique_ips_present(self):
        assert len(self.result["unique_dst_ips"]) >= 2

    def test_suspicious_details_have_host(self):
        for conn in self.result["suspicious_details"]:
            assert conn.get("hostname") or conn.get("dst_ip")

    def test_exfil_details_have_payload(self):
        for conn in self.result["exfil_details"]:
            assert conn.get("payload_snippet")

    def test_fraudops_detected(self):
        hosts = [c.get("hostname","") for c in self.result["connections"]]
        assert any("fraudops" in h for h in hosts)

    def test_telegram_detected(self):
        hosts = [c.get("hostname","") for c in self.result["connections"]]
        assert any("telegram" in h for h in hosts)


# ═══════════════════════════════════════════════════════════════════════════════
# Frida Hooks Tests (Sprints 60-65)
# ═══════════════════════════════════════════════════════════════════════════════

class TestFridaHooks:
    def test_all_hook_categories_present(self):
        for cat in ["sms", "accessibility", "notification", "exfil", "identity"]:
            assert cat in FRIDA_HOOKS

    def test_sms_hook_contains_sendTextMessage(self):
        assert "sendTextMessage" in FRIDA_HOOKS["sms"]

    def test_accessibility_hook_contains_dispatchGesture(self):
        assert "dispatchGesture" in FRIDA_HOOKS["accessibility"]

    def test_identity_hook_contains_getImei(self):
        assert "getImei" in FRIDA_HOOKS["identity"]

    def test_exfil_hook_contains_clipboard(self):
        assert "ClipboardManager" in FRIDA_HOOKS["exfil"]

    def test_combined_hook_contains_all_categories(self):
        for keyword in ["sendTextMessage", "dispatchGesture", "ClipboardManager", "getImei"]:
            assert keyword in COMBINED_HOOK

    def test_mock_events_parsed(self):
        events = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        assert len(events) == len(MOCK_FRIDA_EVENTS)

    def test_parsed_events_have_risk_contribution(self):
        events = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        for ev in events:
            assert ev["risk_contribution"] > 0

    def test_sms_hook_is_critical(self):
        events = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        sms_events = [e for e in events if e["hook_name"] == "sendTextMessage"]
        assert all(e["severity"] == "Critical" for e in sms_events)

    def test_identity_hook_detected(self):
        events = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        hooks = [e["hook_name"] for e in events]
        assert "TelephonyManager.getImei" in hooks

    def test_save_hook_scripts(self, tmp_workspace):
        FridaEventParser.save_hook_scripts(tmp_workspace)
        for cat in FRIDA_HOOKS:
            assert os.path.exists(os.path.join(tmp_workspace, f"hook_{cat}.js"))


# ═══════════════════════════════════════════════════════════════════════════════
# Sandbox Simulator Tests (Sprints 66-74)
# ═══════════════════════════════════════════════════════════════════════════════

class TestSandboxSimulator:
    @pytest.fixture(autouse=True)
    def setup(self, mock_adb, tmp_workspace):
        self.sim = SandboxSimulator(mock_adb, tmp_workspace, MOCK_PACKAGE)

    def test_inject_test_sms_returns_records(self):
        records = self.sim.inject_test_sms(count=2)
        assert len(records) == 2
        for r in records:
            assert len(r["otp"]) == 6

    def test_seed_contacts_mock(self):
        assert self.sim.seed_contacts() is True

    def test_seed_filesystem_mock(self):
        assert self.sim.seed_filesystem() is True

    def test_grant_all_permissions(self):
        results = self.sim.grant_all_dangerous_permissions()
        assert all(results.values())

    def test_deny_all_permissions(self):
        results = self.sim.deny_all_permissions()
        assert all(results.values())

    def test_login_form_interaction_mock(self):
        assert self.sim.interact_with_login_form() is True

    def test_enter_otp_mock(self):
        assert self.sim.enter_otp("834521") is True

    def test_capture_screenshot_mock(self, tmp_workspace):
        path = self.sim.capture_screenshot("test_frame")
        assert path is not None
        assert os.path.exists(path)

    def test_periodic_screenshots_return_list(self):
        paths = self.sim.run_periodic_screenshots(duration_seconds=2, interval=0.5)
        assert isinstance(paths, list)
        assert len(paths) >= 1

    def test_build_timeline_structure(self):
        timeline = self.sim.build_screenshot_timeline()
        assert "screenshot_count" in timeline
        assert "screenshots" in timeline
        assert "timeline_dir" in timeline

    def test_monkey_interactions_return_count(self):
        count = self.sim.run_monkey_interactions(duration_seconds=2, interval=0.4)
        assert count >= 1


# ═══════════════════════════════════════════════════════════════════════════════
# Behavioral Detectors Tests (Sprints 75-78)
# ═══════════════════════════════════════════════════════════════════════════════

class TestBehavioralDetectors:
    def test_overlay_detector_fires(self):
        lines = ["App overlay TYPE_APPLICATION_OVERLAY detected in window session"]
        events = detect_overlay_events(lines)
        assert len(events) >= 1
        assert events[0]["category"] == "overlay"

    def test_overlay_detector_empty_on_clean(self):
        lines = ["Normal app activity logged"]
        events = detect_overlay_events(lines)
        assert len(events) == 0

    def test_dex_drop_detector_fires(self):
        lines = ["DexClassLoader loading /data/data/com.target.app/files/stage2.dex"]
        events = detect_dex_drops(lines)
        assert len(events) >= 1
        assert events[0]["category"] == "dex_drop"

    def test_dex_drop_deduplication(self):
        lines = [
            "DexClassLoader loading /data/data/com.target.app/files/stage2.dex",
            "DexClassLoader loading /data/data/com.target.app/files/stage2.dex",
        ]
        events = detect_dex_drops(lines)
        assert len(events) == 1  # deduplicated

    def test_subprocess_detector_fires(self):
        lines = ["executing shell command: /system/bin/sh -c 'pm install malware.apk'"]
        events = detect_subprocess_execution(lines)
        assert len(events) >= 1
        assert events[0]["category"] == "subprocess"

    def test_subprocess_root_attempt_is_critical(self):
        lines = ["su root pm install payload.apk"]
        events = detect_subprocess_execution(lines)
        assert any(e["severity"] == "Critical" for e in events)

    def test_sandbox_evasion_detector_fires(self):
        lines = ["Detected: isEmulator returns true, skipping payload"]
        events = detect_sandbox_evasion(lines)
        assert len(events) >= 1
        assert events[0]["category"] == "sandbox_evasion"

    def test_fingerprint_evasion_detection(self):
        fp = "generic/sdk_gphone64_x86_64/emulator64_x86_64:12/test-keys"
        events = detect_sandbox_evasion([], device_fingerprint=fp)
        assert len(events) >= 1

    def test_all_detectors_on_mock_logcat(self):
        overlay = detect_overlay_events(MOCK_LOGCAT_LINES)
        dex = detect_dex_drops(MOCK_LOGCAT_LINES)
        sub = detect_subprocess_execution(MOCK_LOGCAT_LINES)
        evasion = detect_sandbox_evasion(MOCK_LOGCAT_LINES)
        total = len(overlay) + len(dex) + len(sub) + len(evasion)
        assert total >= 2  # mock logcat has overlay and DEX events


# ═══════════════════════════════════════════════════════════════════════════════
# Dynamic Risk Scorer Tests (Sprints 80-81)
# ═══════════════════════════════════════════════════════════════════════════════

class TestDynamicRiskScorer:
    @pytest.fixture(autouse=True)
    def banking_trojan_findings(self):
        self.findings = [
            {"category": "sms_intercept", "risk_contribution": 20, "severity": "Critical",
             "title": "SMS API Intercepted — OTP exfiltration"},
            {"category": "c2", "risk_contribution": 20, "severity": "Critical",
             "title": "Telegram Bot C2 Communication Detected"},
            {"category": "accessibility", "risk_contribution": 15, "severity": "High",
             "title": "Accessibility Gesture Dispatched"},
            {"category": "overlay", "risk_contribution": 12, "severity": "High",
             "title": "System Overlay Window Detected"},
            {"category": "identity", "risk_contribution": 10, "severity": "High",
             "title": "Device IMEI Extracted at Runtime"},
        ]

    def test_dynamic_total_nonzero(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=0)
        assert result["dynamic_total"] > 0

    def test_dynamic_total_max_40(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=0)
        assert result["dynamic_total"] <= 40

    def test_combined_score_includes_static(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=50)
        assert result["combined_total"] > 50

    def test_combined_score_never_exceeds_100(self):
        result = DynamicRiskScorer.compute(self.findings * 10, static_score=100)
        assert result["combined_total"] <= 100

    def test_critical_override_triggered(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=30)
        assert result["severity_override"] is True

    def test_override_forces_score_85_plus(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=30)
        assert result["combined_total"] >= 85

    def test_override_sets_critical_severity(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=30)
        assert result["severity"] == "Critical"

    def test_no_override_for_benign(self):
        benign = [{"category": "clipboard", "risk_contribution": 2, "severity": "Low",
                   "title": "Clipboard read on startup"}]
        result = DynamicRiskScorer.compute(benign, static_score=5)
        assert result["severity_override"] is False

    def test_clean_app_stays_clean(self):
        result = DynamicRiskScorer.compute([], static_score=0)
        assert result["severity"] == "Clean"
        assert result["combined_total"] == 0

    def test_result_has_all_required_keys(self):
        result = DynamicRiskScorer.compute(self.findings, static_score=50)
        for key in ["dynamic_total", "combined_total", "severity", "classification",
                    "severity_override", "dynamic_capped_scores"]:
            assert key in result


# ═══════════════════════════════════════════════════════════════════════════════
# Dynamic Finding Normalizer Tests (Sprint 79)
# ═══════════════════════════════════════════════════════════════════════════════

class TestDynamicFindingNormalizer:
    def test_from_logcat_events(self):
        events = LogcatParser.scan_lines(MOCK_LOGCAT_LINES)
        findings = DynamicFindingNormalizer.from_logcat_events(events)
        assert len(findings) >= 1
        assert all("category" in f for f in findings)

    def test_from_frida_events(self):
        frida = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        findings = DynamicFindingNormalizer.from_frida_events(frida)
        assert len(findings) == len(MOCK_FRIDA_EVENTS)
        assert all("title" in f for f in findings)

    def test_from_pcap_result(self):
        pcap = PCAPAnalyzer(use_mock=True).analyze()
        findings = DynamicFindingNormalizer.from_pcap_result(pcap)
        assert len(findings) >= 2
        categories = [f["category"] for f in findings]
        assert "c2" in categories or "exfil" in categories

    def test_aggregate_all_deduplicates(self):
        logcat_events = LogcatParser.scan_lines(MOCK_LOGCAT_LINES)
        frida_events = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        pcap_result = PCAPAnalyzer(use_mock=True).analyze()
        all_findings = DynamicFindingNormalizer.aggregate_all(
            logcat_events=logcat_events,
            frida_events=frida_events,
            pcap_result=pcap_result,
            logcat_lines=MOCK_LOGCAT_LINES,
            device_fingerprint="generic/emulator:test-keys"
        )
        # Check no duplicate (category, title) pairs
        seen = set()
        for f in all_findings:
            key = (f.get("category",""), f.get("title","")[:60])
            assert key not in seen, f"Duplicate finding: {key}"
            seen.add(key)

    def test_aggregate_sorted_by_risk(self):
        logcat_events = LogcatParser.scan_lines(MOCK_LOGCAT_LINES)
        frida_events = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        pcap_result = PCAPAnalyzer(use_mock=True).analyze()
        all_findings = DynamicFindingNormalizer.aggregate_all(
            logcat_events, frida_events, pcap_result, MOCK_LOGCAT_LINES
        )
        risks = [f.get("risk_contribution", 0) for f in all_findings]
        assert risks == sorted(risks, reverse=True)


# ═══════════════════════════════════════════════════════════════════════════════
# Full Sandbox Orchestrator E2E Tests (Sprint 90)
# ═══════════════════════════════════════════════════════════════════════════════

class TestSandboxOrchestratorE2E:
    """Full pipeline mock run — no real AVD, no DB (db=None skips persistence)."""

    @classmethod
    def setup_class(cls):
        cls.orch = SandboxOrchestrator(
            analysis_id=MOCK_ANALYSIS_ID,
            apk_path="fake_trojan.apk",
            package_name=MOCK_PACKAGE,
            static_risk_score=65,   # Simulate already High from static
            avd_mode="mock",
            sandbox_profile="permissive",
            run_duration=5,         # Very short for test speed
            db=None
        )
        cls.result = cls.orch.run()

    def test_run_completes_with_status_completed(self):
        assert self.result.get("status") == "completed"

    def test_dynamic_findings_returned(self):
        assert isinstance(self.result.get("dynamic_findings"), list)
        assert len(self.result["dynamic_findings"]) >= 5

    def test_dynamic_score_returned(self):
        score = self.result.get("dynamic_score", {})
        assert "dynamic_total" in score
        assert "combined_total" in score
        assert "severity" in score

    def test_combined_score_exceeds_static(self):
        score = self.result.get("dynamic_score", {})
        assert score["combined_total"] >= 65  # at least static score

    def test_critical_override_for_trojan(self):
        score = self.result.get("dynamic_score", {})
        # Banking trojan with exfil findings should trigger override
        assert score.get("severity_override") is True

    def test_severity_is_critical(self):
        score = self.result.get("dynamic_score", {})
        assert score.get("severity") == "Critical"

    def test_pcap_result_returned(self):
        pcap = self.result.get("pcap_result", {})
        assert pcap.get("total_connections", 0) >= 3
        assert pcap.get("telegram_c2_connections", 0) >= 1

    def test_frida_events_returned(self):
        events = self.result.get("frida_events", [])
        assert len(events) >= 5
        hooks = [e.get("hook_name","") for e in events]
        assert "sendTextMessage" in hooks

    def test_injected_sms_returned(self):
        sms = self.result.get("injected_sms", [])
        assert len(sms) == 3  # inject_test_sms(count=3)

    def test_screenshot_timeline_returned(self):
        timeline = self.result.get("screenshot_timeline", {})
        assert "screenshot_count" in timeline

    def test_dynamic_prompt_section_generated(self):
        prompt = self.result.get("dynamic_prompt_section", "")
        assert "Dynamic Analysis" in prompt
        assert len(prompt) > 100

    def test_timeline_report_section_generated(self):
        report_section = self.result.get("timeline_report_section", "")
        assert "Dynamic Sandbox" in report_section
        assert "Runtime Behavior" in report_section

    def test_run_duration_recorded(self):
        assert self.result.get("run_duration_seconds", 0) >= 0

    def test_orchestrator_build_dynamic_prompt(self):
        frida = FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        pcap = PCAPAnalyzer(use_mock=True).analyze()
        findings = DynamicFindingNormalizer.from_frida_events(frida)
        dyn_score = DynamicRiskScorer.compute(findings, 60)
        section = SandboxOrchestrator.build_dynamic_prompt_section(findings, pcap, frida, dyn_score)
        assert "Frida Hook Intercepts" in section

    def test_orchestrator_build_timeline_section(self):
        findings = DynamicFindingNormalizer.from_frida_events(
            FridaEventParser.parse_events(MOCK_FRIDA_EVENTS)
        )
        timeline = {"screenshot_count": 5, "screenshots": []}
        sms = [{"otp": "834521", "sender": "+919000000000"}]
        section = SandboxOrchestrator.build_timeline_report_section(findings, timeline, sms, 120)
        assert "OTP SMS" in section
        assert "Runtime Behavior Timeline" in section
