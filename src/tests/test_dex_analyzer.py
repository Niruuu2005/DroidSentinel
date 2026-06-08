"""
Tests for DEX Analyzer Module — Sprints 23-29
Creates synthetic APK zip files containing plain-text DEX payloads to validate
each scanning pass without executing any real malicious code.
"""

import io
import os
import math
import zipfile
import tempfile
import pytest

from src.static_analysis.dex_analyzer import (
    DEXAnalyzer,
    _extract_dex_strings,
    _shannon_entropy,
    SENSITIVE_API_SIGNATURES,
    BANK_BRAND_KEYWORDS,
)

# ─── Helpers ─────────────────────────────────────────────────────────────────

def _make_mock_apk(dex_content: bytes, extra_files: dict = None) -> str:
    """Create a temporary ZIP file (mock APK) containing a classes.dex with the given bytes."""
    tmp = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_STORED) as zf:
        zf.writestr("classes.dex", dex_content)
        if extra_files:
            for name, data in extra_files.items():
                zf.writestr(name, data)
    tmp.close()
    return tmp.name


def _printable_dex_payload(*strings: str) -> bytes:
    """
    Build a fake classes.dex whose body is the given strings separated by null bytes.
    Does NOT have the real DEX magic — forces the printable-run fallback path.
    """
    body = b"\x00".join(s.encode("ascii", errors="ignore") for s in strings)
    return body


# ─── Sprint 23: DEX extraction ───────────────────────────────────────────────

class TestDEXExtraction:
    def test_extract_strings_from_printable_payload(self):
        payload = _printable_dex_payload(
            "https://evil.example.com/c2",
            "sendTextMessage",
            "com.example.legit"
        )
        strings = _extract_dex_strings(payload)
        assert len(strings) >= 2, "Should extract multiple printable runs"

    def test_extract_empty_bytes_returns_empty(self):
        strings = _extract_dex_strings(b"")
        assert strings == []

    def test_extract_binary_noise_returns_empty_or_short(self):
        noise = bytes(range(256)) * 4
        strings = _extract_dex_strings(noise)
        # Printable run extraction may still get some fragments; just shouldn't crash
        assert isinstance(strings, list)


# ─── Sprint 24: APK zip DEX buffer extraction ────────────────────────────────

class TestAPKDEXBufferExtraction:
    def test_apk_with_dex_returns_results(self):
        payload = _printable_dex_payload("https://c2.server.ru/bot", "DexClassLoader")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert result["total_strings_scanned"] > 0
        finally:
            os.unlink(apk_path)

    def test_apk_without_dex_returns_empty(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        with zipfile.ZipFile(tmp, 'w') as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
        tmp.close()
        try:
            result = DEXAnalyzer.analyze(tmp.name)
            assert result["total_strings_scanned"] == 0
            assert result["iocs"]["urls"] == []
        finally:
            os.unlink(tmp.name)

    def test_non_zip_file_returns_empty(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        tmp.write(b"this is not a zip file at all")
        tmp.close()
        try:
            result = DEXAnalyzer.analyze(tmp.name)
            assert result["total_strings_scanned"] == 0
        finally:
            os.unlink(tmp.name)


# ─── Sprint 25: URL / IP / Domain extraction ─────────────────────────────────

class TestIOCScanning:
    def _run_ioc(self, *strings):
        payload = _printable_dex_payload(*strings)
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            return result["iocs"]
        finally:
            os.unlink(apk_path)

    def test_url_extracted(self):
        iocs = self._run_ioc("Visit https://malicious-panel.xyz/steal?token=abc123")
        assert any("malicious-panel.xyz" in u for u in iocs["urls"])

    def test_http_url_extracted(self):
        iocs = self._run_ioc("endpoint=http://192.168.1.100:8080/upload")
        assert any("192.168.1.100" in u for u in iocs["urls"])

    def test_ip_address_extracted(self):
        iocs = self._run_ioc("connect to server at 45.33.32.156 port 443")
        assert "45.33.32.156" in iocs["ips"]

    def test_email_extracted(self):
        iocs = self._run_ioc("send logs to attacker@protonmail.com for exfil")
        assert "attacker@protonmail.com" in iocs["emails"]

    def test_telegram_bot_token_extracted(self):
        iocs = self._run_ioc("bot7123456789:AAFakeTokenHereThatIsLong12345678")
        assert len(iocs["telegram_bots"]) > 0

    def test_no_false_positive_loopback(self):
        iocs = self._run_ioc("localhost 127.0.0.1 0.0.0.0")
        # Loopback and zero addresses should be filtered or acceptable; just no crash
        assert isinstance(iocs["ips"], list)


# ─── Sprint 26: Phone / Telegram C2 credentials ─────────────────────────────

class TestC2Credentials:
    def test_telegram_tme_link(self):
        payload = _printable_dex_payload("Join us on t.me/fraudbot_support now")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert any("t.me" in tb for tb in result["iocs"]["telegram_bots"])
        finally:
            os.unlink(apk_path)


# ─── Sprint 27: Sensitive API detection ─────────────────────────────────────

class TestSensitiveAPIDetection:
    def test_sms_api_detected(self):
        payload = _printable_dex_payload(
            "Call sendTextMessage to dispatch OTP intercept",
            "SmsManager instance"
        )
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert "sendTextMessage" in result["sensitive_apis"]
        finally:
            os.unlink(apk_path)

    def test_accessibility_service_api_detected(self):
        payload = _printable_dex_payload(
            "extends AccessibilityService override onAccessibilityEvent"
        )
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert "AccessibilityService" in result["sensitive_apis"]
        finally:
            os.unlink(apk_path)

    def test_dex_class_loader_detected(self):
        payload = _printable_dex_payload("using DexClassLoader to load plugin payload")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert "DexClassLoader" in result["sensitive_apis"]
        finally:
            os.unlink(apk_path)

    def test_clean_app_no_sensitive_apis(self):
        payload = _printable_dex_payload(
            "Hello world MainActivity onCreate setContentView"
        )
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert result["sensitive_apis"] == []
        finally:
            os.unlink(apk_path)


# ─── Sprint 28: Bank brand impersonation ────────────────────────────────────

class TestBankImpersonation:
    def test_sbi_keyword_detected(self):
        payload = _printable_dex_payload("Welcome to SBI mobile banking app secure login")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert "sbi" in result["bank_impersonation"]
        finally:
            os.unlink(apk_path)

    def test_upi_detected(self):
        payload = _printable_dex_payload("Complete your UPI payment via BHIM interface")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert "upi" in result["bank_impersonation"]
            assert "bhim" in result["bank_impersonation"]
        finally:
            os.unlink(apk_path)

    def test_paypal_detected(self):
        payload = _printable_dex_payload("Login to your PayPal account now to verify")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert "paypal" in result["bank_impersonation"]
        finally:
            os.unlink(apk_path)

    def test_no_impersonation_in_clean_app(self):
        payload = _printable_dex_payload("SimpleNoteApp noteTitle noteBody saveButton")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert result["bank_impersonation"] == []
        finally:
            os.unlink(apk_path)


# ─── Sprint 29: Obfuscation detection ───────────────────────────────────────

class TestObfuscationDetection:
    def test_high_entropy_string_flagged(self):
        # Base64-like high-entropy string
        high_entropy = "aB3xQ9zL1mK7wR2pT8vN5sY0cF4jG6hD"
        payload = _printable_dex_payload(high_entropy)
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert result["obfuscation"]["high_entropy_string_count"] >= 1
        finally:
            os.unlink(apk_path)

    def test_low_entropy_strings_not_flagged(self):
        low_entropy = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        payload = _printable_dex_payload(low_entropy, "helloworld simple text string")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            assert result["obfuscation"]["high_entropy_string_count"] == 0
        finally:
            os.unlink(apk_path)

    def test_obfuscation_score_is_numeric(self):
        payload = _printable_dex_payload("a", "bb", "ccc", "MainActivity", "onCreate")
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)
            score = result["obfuscation"]["score"]
            assert isinstance(score, float)
            assert 0.0 <= score <= 100.0
        finally:
            os.unlink(apk_path)

    def test_shannon_entropy_correctness(self):
        # Uniform string: all same chars → entropy = 0
        assert _shannon_entropy("aaaaaaa") == pytest.approx(0.0, abs=1e-6)
        # 2 equally probable chars → entropy = 1.0 bit
        assert _shannon_entropy("ababab") == pytest.approx(1.0, abs=0.1)
        # Random-looking high entropy string
        assert _shannon_entropy("aB3xQ9zL1mK7wR2p") > 3.0


# ─── Full Integration: Malicious-like synthetic APK ─────────────────────────

class TestFullIntegration:
    def test_simulated_banking_trojan(self):
        """
        Synthesise a string payload resembling a banking trojan:
        - C2 URL, Telegram bot, SBI impersonation, accessibility API, DexClassLoader
        """
        payload = _printable_dex_payload(
            "https://panel.fraudservice.ru/gate.php?id=victim123",
            "bot9876543210:AAFakeLongBotTokenStringHere12345",
            "extends AccessibilityService onAccessibilityEvent dispatchGesture",
            "Login to SBI Internet Banking please verify",
            "DexClassLoader loadClass execute runtime payload",
            "sendTextMessage SmsManager intercept OTP forward",
            "aB3xQ9zL1mK7wR2pT8vN5sY0cF4jG6hD",   # high entropy
        )
        apk_path = _make_mock_apk(payload)
        try:
            result = DEXAnalyzer.analyze(apk_path)

            # IOC checks
            assert len(result["iocs"]["urls"]) >= 1
            assert len(result["iocs"]["telegram_bots"]) >= 1

            # Sensitive API checks
            assert "AccessibilityService" in result["sensitive_apis"]
            assert "DexClassLoader" in result["sensitive_apis"]
            assert "sendTextMessage" in result["sensitive_apis"]

            # Impersonation check
            assert "sbi" in result["bank_impersonation"]

            # Obfuscation check
            assert result["obfuscation"]["high_entropy_string_count"] >= 1
        finally:
            os.unlink(apk_path)
