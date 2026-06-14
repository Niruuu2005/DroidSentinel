"""
Sprint 45: End-to-End Iteration 1 Verification Tests
Tests the full pipeline (manifest → DEX → scoring → report) using:
1. Synthetic "Banking Trojan" APK — expects Critical severity
2. Synthetic "Benign App" APK — expects Clean/Low severity
3. Complete pipeline integration through ManifestParser + DEXAnalyzer + RiskCalculator + ReportCompiler
"""

import io
import os
import zipfile
import tempfile
import pytest

from src.static_analysis.manifest_parser import ManifestParser
from src.static_analysis.dex_analyzer import DEXAnalyzer
from src.static_analysis.scoring_engine import RiskCalculator
from src.genai.gemini_analyst import run_ai_analysis
from src.genai.report_compiler import compile_report


# ─── APK Factory ──────────────────────────────────────────────────────────────

TROJAN_MANIFEST = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.fraud.boi.fake"
    android:versionCode="1"
    android:versionName="1.0">

    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>

    <uses-permission android:name="android.permission.READ_SMS"/>
    <uses-permission android:name="android.permission.RECEIVE_SMS"/>
    <uses-permission android:name="android.permission.SEND_SMS"/>
    <uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE"/>
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>
    <uses-permission android:name="android.permission.READ_CONTACTS"/>
    <uses-permission android:name="android.permission.RECORD_AUDIO"/>

    <application android:label="Bank of India Mobile Banking" android:icon="@mipmap/ic_launcher">
        <activity android:name=".FakeLoginActivity" android:exported="true"/>

        <service android:name=".A11ySpyService"
            android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"
            android:exported="false">
            <intent-filter>
                <action android:name="android.accessibilityservice.AccessibilityService"/>
            </intent-filter>
        </service>

        <receiver android:name=".SmsInterceptReceiver" android:exported="true">
            <intent-filter android:priority="1000">
                <action android:name="android.provider.Telephony.SMS_RECEIVED"/>
            </intent-filter>
        </receiver>

        <receiver android:name=".BootPersistReceiver" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED"/>
            </intent-filter>
        </receiver>
    </application>
</manifest>"""


BENIGN_MANIFEST = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.noteapp"
    android:versionCode="5"
    android:versionName="2.1.0">

    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33"/>

    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.VIBRATE"/>

    <application android:label="Simple Notes" android:icon="@mipmap/ic_launcher">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity android:name=".NoteDetailActivity" android:exported="false"/>
    </application>
</manifest>"""


def _build_mock_apk(manifest_bytes: bytes, dex_payload: bytes) -> str:
    """Build a mock APK zip file containing manifest and classes.dex."""
    tmp = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("classes.dex", dex_payload)
    tmp.close()
    return tmp.name


TROJAN_DEX = (
    "https://panel.fraudops.ru/gate.php?victim=BOI_INDIA "
    "bot9876543210:AAFakeLongBotTokenStringHere12345 "
    "sendTextMessage SmsManager AccessibilityService onAccessibilityEvent "
    "DexClassLoader loadClass TYPE_SYSTEM_ALERT "
    "Login to BOI Internet Banking secure verification UPI BHIM PayTM "
    "aB3xQ9zL1mK7wR2pT8vN5sY0cF4jG6hD "
    "getInstalledPackages DevicePolicyManager ClipboardManager"
).encode("ascii")

BENIGN_DEX = (
    "MainActivity onCreate setContentView noteTitle noteBody saveButton "
    "SharedPreferences getString putString apply "
    "RecyclerView LinearLayoutManager adapter notifyDataSetChanged"
).encode("ascii")


# ─── Sprint 45: Full pipeline tests ───────────────────────────────────────────

class TestBankingTrojanFullPipeline:
    """Validates the complete Iteration 1 pipeline classifies a banking trojan correctly."""

    @classmethod
    def setup_class(cls):
        cls.apk_path = _build_mock_apk(TROJAN_MANIFEST, TROJAN_DEX)
        # Run pipeline
        cls.manifest = ManifestParser.parse(cls.apk_path)
        cls.dex      = DEXAnalyzer.analyze(cls.apk_path)
        calc         = RiskCalculator()
        cls.risk     = calc.compute(cls.manifest, cls.dex)
        cls.ai       = run_ai_analysis(cls.risk, cls.manifest, cls.dex,
                                        cls.manifest.get("package_name"),
                                        cls.manifest.get("app_label"))
        cls.report   = compile_report(
            manifest_result=cls.manifest,
            dex_result=cls.dex,
            risk_result=cls.risk,
            ai_result=cls.ai,
            analysis_id="test-trojan-e2e",
            sample_sha256="deadbeef" * 8,
            file_name="boi_fake.apk"
        )

    @classmethod
    def teardown_class(cls):
        os.unlink(cls.apk_path)

    # Manifest checks
    def test_manifest_package_name(self):
        assert self.manifest["package_name"] == "com.fraud.boi.fake"

    def test_manifest_risky_permissions_detected(self):
        perm_names = {p["name"] for p in self.manifest["permissions"]}
        assert "android.permission.READ_SMS" in perm_names
        assert "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_names
        assert "android.permission.SYSTEM_ALERT_WINDOW" in perm_names

    def test_manifest_sms_receiver_detected(self):
        sms_rcvrs = [c for c in self.manifest["components"] if c.get("is_sms_receiver")]
        assert len(sms_rcvrs) >= 1

    def test_manifest_boot_receiver_detected(self):
        boot_rcvrs = [c for c in self.manifest["components"] if c.get("is_boot_receiver")]
        assert len(boot_rcvrs) >= 1

    def test_manifest_accessibility_service_detected(self):
        a11y = [c for c in self.manifest["components"] if c.get("is_accessibility_service")]
        assert len(a11y) >= 1

    # DEX checks
    def test_dex_c2_url_detected(self):
        urls = self.dex["iocs"]["urls"]
        assert any("fraudops.ru" in u for u in urls)

    def test_dex_telegram_bot_detected(self):
        assert len(self.dex["iocs"]["telegram_bots"]) >= 1

    def test_dex_sensitive_apis_detected(self):
        apis = self.dex["sensitive_apis"]
        assert "sendTextMessage" in apis
        assert "AccessibilityService" in apis
        assert "DexClassLoader" in apis

    def test_dex_bank_impersonation_detected(self):
        imp = self.dex["bank_impersonation"]
        assert "boi" in imp
        assert "upi" in imp

    # Scoring checks
    def test_risk_score_critical(self):
        assert self.risk["total_score"] >= 75
        assert self.risk["severity"] == "Critical"

    def test_risk_classification_is_banking_related(self):
        cls = self.risk["classification"]
        assert any(kw in cls for kw in ["Banking", "Trojan", "Interceptor", "Overlay"])

    def test_risk_confidence_above_50pct(self):
        assert self.risk["confidence"] >= 0.50

    def test_risk_permissions_category_score_nonzero(self):
        assert self.risk["category_scores"]["permissions"] > 0

    def test_risk_components_category_score_nonzero(self):
        assert self.risk["category_scores"]["components"] > 0

    def test_risk_network_category_score_nonzero(self):
        assert self.risk["category_scores"]["network"] > 0

    def test_risk_code_category_score_nonzero(self):
        assert self.risk["category_scores"]["code"] > 0

    # Report checks
    def test_report_contains_severity_badge(self):
        assert "CRITICAL" in self.report.upper() or "Critical" in self.report

    def test_report_contains_package_name(self):
        assert "com.fraud.boi.fake" in self.report

    def test_report_contains_ioc_section(self):
        assert "Network IOCs" in self.report or "IOC" in self.report

    def test_report_contains_permissions_section(self):
        assert "Permission" in self.report

    def test_report_contains_ai_section(self):
        assert "AI-Assisted" in self.report or "Executive Summary" in self.report

    def test_report_is_markdown_string(self):
        assert isinstance(self.report, str)
        assert len(self.report) > 500


class TestBenignAppFullPipeline:
    """Validates the complete Iteration 1 pipeline scores a benign app as Clean/Low."""

    @classmethod
    def setup_class(cls):
        cls.apk_path = _build_mock_apk(BENIGN_MANIFEST, BENIGN_DEX)
        cls.manifest = ManifestParser.parse(cls.apk_path)
        cls.dex      = DEXAnalyzer.analyze(cls.apk_path)
        calc         = RiskCalculator()
        cls.risk     = calc.compute(cls.manifest, cls.dex)
        cls.ai       = run_ai_analysis(cls.risk, cls.manifest, cls.dex,
                                        cls.manifest.get("package_name"),
                                        cls.manifest.get("app_label"))
        cls.report   = compile_report(
            manifest_result=cls.manifest,
            dex_result=cls.dex,
            risk_result=cls.risk,
            ai_result=cls.ai,
            analysis_id="test-benign-e2e",
            sample_sha256="aabbccdd" * 8,
            file_name="noteapp.apk"
        )

    @classmethod
    def teardown_class(cls):
        os.unlink(cls.apk_path)

    def test_manifest_package_name(self):
        assert self.manifest["package_name"] == "com.example.noteapp"

    def test_manifest_no_dangerous_permissions(self):
        risky = [p for p in self.manifest["permissions"]
                 if p["risk_level"] in ("critical", "high")]
        assert len(risky) == 0

    def test_dex_no_sensitive_apis(self):
        assert self.dex["sensitive_apis"] == []

    def test_dex_no_bank_impersonation(self):
        assert self.dex["bank_impersonation"] == []

    def test_dex_no_c2_urls(self):
        assert self.dex["iocs"]["urls"] == []

    def test_risk_score_is_low(self):
        assert self.risk["total_score"] <= 25

    def test_risk_severity_is_clean_or_low(self):
        assert self.risk["severity"] in ("Clean", "Low")

    def test_risk_classification_is_benign(self):
        assert self.risk["classification"] == "Benign"

    def test_report_generated(self):
        assert isinstance(self.report, str)
        assert "com.example.noteapp" in self.report
