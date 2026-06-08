"""
Behavioral Detectors & Dynamic Finding Normalizer — Sprints 75-79
Post-processes the raw outputs from logcat, PCAP, and Frida to detect
high-level behavioral patterns and produce normalized DynamicFinding records.

Detectors:
  - Sprint 75: Active overlay window detection
  - Sprint 76: Dynamic DEX drop event detection
  - Sprint 77: Subprocess / shell execution detection
  - Sprint 78: Sandbox/emulator evasion detection
  - Sprint 79: Finding schema normalizer (all sources → DynamicFinding format)
"""

import re
from typing import List, Dict, Any, Optional
from src.utils.logging import logger


# ─── Sprint 75: Overlay detector ─────────────────────────────────────────────

OVERLAY_INDICATORS = [
    re.compile(r'TYPE_APPLICATION_OVERLAY', re.IGNORECASE),
    re.compile(r'TYPE_SYSTEM_ALERT', re.IGNORECASE),
    re.compile(r'WindowManager.*SYSTEM_ALERT', re.IGNORECASE),
    re.compile(r'overlay.*phishing', re.IGNORECASE),
    re.compile(r'addView.*SYSTEM_ALERT', re.IGNORECASE),
    re.compile(r'alert window.*granted', re.IGNORECASE),
]

def detect_overlay_events(logcat_lines: List[str]) -> List[Dict[str, Any]]:
    """
    Sprint 75: Scan logcat lines for system overlay window rendering.
    Returns a list of overlay detection events.
    """
    findings = []
    for i, line in enumerate(logcat_lines):
        for pattern in OVERLAY_INDICATORS:
            if pattern.search(line):
                findings.append({
                    "source": "logcat",
                    "category": "overlay",
                    "title": "System Overlay Window Detected",
                    "description": "App rendered a system overlay window — potential phishing screen covering banking app.",
                    "severity": "High",
                    "risk_contribution": 12,
                    "raw_evidence": line[:512],
                    "timestamp_offset_ms": i * 100,  # approximate
                })
                break  # one match per line
    return findings


# ─── Sprint 76: DEX drop detector ────────────────────────────────────────────

DEX_DROP_PATTERNS = [
    re.compile(r'DexClassLoader.*loading\s+/data/data/', re.IGNORECASE),
    re.compile(r'PathClassLoader.*\.dex', re.IGNORECASE),
    re.compile(r'openDexFileNative.*\.dex', re.IGNORECASE),
    re.compile(r'InMemoryDexClassLoader', re.IGNORECASE),
    re.compile(r'files/.*\.dex|cache/.*\.dex', re.IGNORECASE),
]

def detect_dex_drops(logcat_lines: List[str]) -> List[Dict[str, Any]]:
    """
    Sprint 76: Detect dynamic DEX file drops into app private storage.
    Indicates dropper/loader malware stage 2 payload delivery.
    """
    findings = []
    seen_paths = set()

    for i, line in enumerate(logcat_lines):
        for pattern in DEX_DROP_PATTERNS:
            m = pattern.search(line)
            if m:
                dex_path = m.group(0)[:128]
                if dex_path not in seen_paths:
                    seen_paths.add(dex_path)
                    findings.append({
                        "source": "logcat",
                        "category": "dex_drop",
                        "title": "Dynamic DEX File Loaded",
                        "description": f"A secondary DEX payload was loaded at runtime from: {dex_path}",
                        "severity": "High",
                        "risk_contribution": 10,
                        "raw_evidence": line[:512],
                        "timestamp_offset_ms": i * 100,
                    })
                break

    return findings


# ─── Sprint 77: Subprocess / shell execution detector ────────────────────────

SUBPROCESS_PATTERNS = [
    re.compile(r'Runtime\.exec\s*\(', re.IGNORECASE),
    re.compile(r'ProcessBuilder.*start', re.IGNORECASE),
    re.compile(r'executing shell command:\s*(.+)', re.IGNORECASE),
    re.compile(r'/system/bin/sh\s+-c', re.IGNORECASE),
    re.compile(r'su\s+root', re.IGNORECASE),
    re.compile(r'am\s+start|pm\s+install', re.IGNORECASE),
]

def detect_subprocess_execution(logcat_lines: List[str]) -> List[Dict[str, Any]]:
    """
    Sprint 77: Detect subprocess and shell command execution from logcat.
    Root escalation and silent APK installs are Critical severity.
    """
    findings = []

    for i, line in enumerate(logcat_lines):
        for pattern in SUBPROCESS_PATTERNS:
            if pattern.search(line):
                is_root = "su" in line.lower() or "root" in line.lower()
                severity = "Critical" if is_root else "High"
                risk = 15 if is_root else 8

                findings.append({
                    "source": "logcat",
                    "category": "subprocess",
                    "title": "Shell Command Execution" + (" (Root Attempt)" if is_root else ""),
                    "description": f"App executed shell command at runtime.{' Root privilege escalation detected.' if is_root else ''}",
                    "severity": severity,
                    "risk_contribution": risk,
                    "raw_evidence": line[:512],
                    "timestamp_offset_ms": i * 100,
                })
                break

    return findings


# ─── Sprint 78: Sandbox / emulator evasion detector ──────────────────────────

EVASION_PATTERNS = [
    re.compile(r'isEmulator|isVirtualDevice|isRunningOnEmulator', re.IGNORECASE),
    re.compile(r'ro\.product\.model.*sdk|generic.*emulator', re.IGNORECASE),
    re.compile(r'Build\.FINGERPRINT.*generic', re.IGNORECASE),
    re.compile(r'detected.*emulator|emulator.*detected', re.IGNORECASE),
    re.compile(r'getprop.*ro\.build\.fingerprint', re.IGNORECASE),
    re.compile(r'qemu\.sf\.fake_camera', re.IGNORECASE),
    re.compile(r'android\.os\.Build.*TAGS.*test-keys', re.IGNORECASE),
]

EVASION_DEVICE_PROPS = [
    ("ro.product.model", ["sdk", "emulator", "goldfish", "generic"]),
    ("ro.build.fingerprint", ["generic", "emulator"]),
    ("ro.hardware", ["goldfish", "ranchu"]),
]


def detect_sandbox_evasion(logcat_lines: List[str], device_fingerprint: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Sprint 78: Detect sandbox/emulator detection routines the app may use.
    If the app detects the emulator, it may alter behavior — reducing confidence.
    Also checks device fingerprint for known emulator signatures.
    """
    findings = []

    for i, line in enumerate(logcat_lines):
        for pattern in EVASION_PATTERNS:
            if pattern.search(line):
                findings.append({
                    "source": "logcat",
                    "category": "sandbox_evasion",
                    "title": "Sandbox Detection Routine Triggered",
                    "description": "App executed code that checks for emulator/virtual device properties.",
                    "severity": "Medium",
                    "risk_contribution": 5,
                    "raw_evidence": line[:512],
                    "timestamp_offset_ms": i * 100,
                })
                break

    # Check device fingerprint string for known emulator identifiers
    if device_fingerprint:
        fp_lower = device_fingerprint.lower()
        for keyword in ["generic", "emulator", "sdk_gphone", "goldfish", "test-keys"]:
            if keyword in fp_lower:
                findings.append({
                    "source": "system",
                    "category": "sandbox_evasion",
                    "title": "Emulator Fingerprint Detected in Device Props",
                    "description": f"Device build fingerprint contains emulator keyword '{keyword}' — app may self-censor behavior.",
                    "severity": "Low",
                    "risk_contribution": 2,
                    "raw_evidence": f"fingerprint={device_fingerprint[:128]}",
                    "timestamp_offset_ms": 0,
                })
                break  # one finding per fingerprint check

    return findings


# ─── Sprint 79: Dynamic finding normalizer ───────────────────────────────────

class DynamicFindingNormalizer:
    """
    Sprint 79: Aggregates all dynamic analysis outputs into a unified
    list of normalized finding dicts, ready for DB persistence and
    risk score integration.
    """

    @staticmethod
    def from_logcat_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Convert LogcatParser.scan_lines() events to normalized findings."""
        findings = []
        for ev in events:
            findings.append({
                "source": "logcat",
                "category": ev.get("category", "unknown"),
                "title": ev.get("rule_name", "logcat_detection").replace("_", " ").title(),
                "description": ev.get("description", ""),
                "severity": ev.get("severity", "Medium"),
                "risk_contribution": ev.get("risk_contribution", 3),
                "raw_evidence": ev.get("raw_evidence", ""),
                "timestamp_offset_ms": ev.get("timestamp_offset_ms", 0),
            })
        return findings

    @staticmethod
    def from_frida_events(frida_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Convert FridaEventParser output to normalized findings."""
        findings = []

        FRIDA_TITLE_MAP = {
            "sendTextMessage":               "SMS API Intercepted — outgoing text message",
            "onReceive_SMS_RECEIVED":        "SMS Receive Event Intercepted",
            "dispatchGesture":               "Accessibility Gesture Dispatched",
            "onAccessibilityEvent":          "Accessibility Event Fired",
            "TelephonyManager.getImei":      "Device IMEI Extracted at Runtime",
            "TelephonyManager.getLine1Number": "Phone Number Extracted at Runtime",
            "ClipboardManager.getPrimaryClip": "Clipboard Content Read",
            "ClipboardManager.setPrimaryClip": "Clipboard Content Written",
            "ContentResolver.query_contacts":  "Contact Database Query Intercepted",
            "onNotificationPosted":          "Notification Content Intercepted",
        }

        for ev in frida_events:
            hook = ev.get("hook_name", "")
            title = FRIDA_TITLE_MAP.get(hook, f"Frida Hook: {hook}")
            args = ev.get("args_json", {})

            # Build a human-readable description
            arg_summary = "; ".join(f"{k}={v}" for k, v in args.items() if v) if args else ""
            description = f"Frida intercepted {hook}." + (f" Args: {arg_summary[:200]}" if arg_summary else "")

            findings.append({
                "source": "frida",
                "category": ev.get("hook_category", "unknown"),
                "title": title,
                "description": description,
                "severity": ev.get("severity", "High"),
                "risk_contribution": ev.get("risk_contribution", 5),
                "raw_evidence": f"{hook}({arg_summary[:256]})",
                "timestamp_offset_ms": ev.get("timestamp_offset_ms", 0),
            })
        return findings

    @staticmethod
    def from_pcap_result(pcap_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Convert PCAPAnalyzer output to normalized findings."""
        findings = []

        for conn in pcap_result.get("suspicious_details", []):
            host = conn.get("hostname", conn.get("dst_ip", "unknown"))
            port = conn.get("dst_port", "?")
            proto = conn.get("proto", "TCP")
            url = conn.get("url") or ""

            findings.append({
                "source": "pcap",
                "category": "c2",
                "title": f"Suspicious {proto} Connection — {host}:{port}",
                "description": f"Outbound connection to suspicious host: {host} port {port}. URL: {url}",
                "severity": "High",
                "risk_contribution": 10,
                "raw_evidence": f"{proto} {host}:{port} url={url[:128]}",
                "timestamp_offset_ms": conn.get("timestamp_offset_ms", 0),
            })

        for conn in pcap_result.get("exfil_details", []):
            host = conn.get("hostname", conn.get("dst_ip", "unknown"))
            snippet = conn.get("payload_snippet") or ""
            snippet = snippet[:128]

            findings.append({
                "source": "pcap",
                "category": "exfil",
                "title": f"Cleartext Credential/OTP Exfiltration — {host}",
                "description": f"Network payload contains OTP/credential pattern in cleartext. Destination: {host}",
                "severity": "Critical",
                "risk_contribution": 20,
                "raw_evidence": f"payload_snippet={snippet}",
                "timestamp_offset_ms": conn.get("timestamp_offset_ms", 0),
            })

        if pcap_result.get("telegram_c2_connections", 0) > 0:
            findings.append({
                "source": "pcap",
                "category": "c2",
                "title": "Telegram Bot C2 Communication Detected",
                "description": "App sent data to api.telegram.org — Telegram bot used as Command & Control channel.",
                "severity": "Critical",
                "risk_contribution": 20,
                "raw_evidence": "dst=api.telegram.org:443",
                "timestamp_offset_ms": 0,
            })

        return findings

    @staticmethod
    def from_behavioral_detectors(
        overlay_events: List[Dict],
        dex_drops: List[Dict],
        subprocess_events: List[Dict],
        evasion_events: List[Dict],
    ) -> List[Dict[str, Any]]:
        """Merge all behavioral detector outputs into a single normalized list."""
        all_findings: List[Dict[str, Any]] = []
        all_findings.extend(overlay_events)
        all_findings.extend(dex_drops)
        all_findings.extend(subprocess_events)
        all_findings.extend(evasion_events)
        return all_findings

    @classmethod
    def aggregate_all(
        cls,
        logcat_events: List[Dict],
        frida_events: List[Dict],
        pcap_result: Dict[str, Any],
        logcat_lines: List[str],
        device_fingerprint: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Master aggregator — combines all dynamic sources into one unified
        normalized finding list sorted by risk_contribution descending.
        """
        findings: List[Dict[str, Any]] = []

        findings.extend(cls.from_logcat_events(logcat_events))
        findings.extend(cls.from_frida_events(frida_events))
        findings.extend(cls.from_pcap_result(pcap_result))

        # Run behavioral detectors directly on logcat lines
        findings.extend(detect_overlay_events(logcat_lines))
        findings.extend(detect_dex_drops(logcat_lines))
        findings.extend(detect_subprocess_execution(logcat_lines))
        findings.extend(detect_sandbox_evasion(logcat_lines, device_fingerprint))

        # De-duplicate by (category + title) to avoid redundancy between sources
        seen = set()
        deduped = []
        for f in findings:
            key = (f.get("category", ""), f.get("title", "")[:60])
            if key not in seen:
                seen.add(key)
                deduped.append(f)

        # Sort: highest risk first
        deduped.sort(key=lambda x: x.get("risk_contribution", 0), reverse=True)

        logger.info(f"DynamicFindingNormalizer: {len(deduped)} unique findings aggregated.")
        return deduped
