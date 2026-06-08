"""
Logcat Parser Module — Sprints 52-53
Captures and parses Android system log (logcat) output for dynamic behavior indicators.

Two operational modes:
  1. Real mode: streams logcat via ADB subprocess in a background thread
  2. Mock mode: parses pre-recorded logcat text files from test fixtures

Extracts:
  - SMS API calls (sendTextMessage, SmsManager)
  - Accessibility service events
  - Overlay window detection
  - DexClassLoader / dynamic code loading
  - Clipboard access
  - Device admin API calls
  - Exception / security errors
  - Subprocess / shell execution
"""

import re
import os
import time
import threading
import queue
from typing import List, Dict, Any, Optional, Iterator
from src.utils.logging import logger

# ─── Logcat Line Pattern ──────────────────────────────────────────────────────
# Format: "MM-DD HH:MM:SS.mmm  PID  TID LEVEL TAG: MESSAGE"
_LOGCAT_RE = re.compile(
    r'^(?P<date>\d{2}-\d{2})\s+'
    r'(?P<time>\d{2}:\d{2}:\d{2}\.\d{3})\s+'
    r'(?P<pid>\d+)\s+(?P<tid>\d+)\s+'
    r'(?P<level>[VDIWEFS])\s+'
    r'(?P<tag>[^:]+):\s*'
    r'(?P<message>.*)$'
)

# ─── Detection Pattern Registry (Sprint 53) ──────────────────────────────────

LOGCAT_DETECTION_RULES: List[Dict[str, Any]] = [
    # SMS intercept / exfiltration
    {
        "name": "sms_send_api",
        "category": "sms_intercept",
        "severity": "Critical",
        "risk": 15,
        "patterns": [
            re.compile(r'sendTextMessage\s+called', re.IGNORECASE),
            re.compile(r'SmsManager.*send', re.IGNORECASE),
        ],
        "description": "Runtime SMS dispatch API call detected in logcat."
    },
    {
        "name": "sms_intercept_otp",
        "category": "sms_intercept",
        "severity": "Critical",
        "risk": 20,
        "patterns": [
            re.compile(r'SMS_RECEIVED.*OTP', re.IGNORECASE),
            re.compile(r'Received SMS.*OTP', re.IGNORECASE),
            re.compile(r'onReceive.*SMS.*msg=\d{4,8}', re.IGNORECASE),
        ],
        "description": "OTP-containing SMS intercepted at runtime."
    },
    # Accessibility abuse
    {
        "name": "accessibility_event",
        "category": "accessibility",
        "severity": "High",
        "risk": 10,
        "patterns": [
            re.compile(r'onAccessibilityEvent', re.IGNORECASE),
            re.compile(r'AccessibilityService.*TYPE_VIEW_CLICKED', re.IGNORECASE),
            re.compile(r'dispatchGesture', re.IGNORECASE),
        ],
        "description": "Accessibility service event fired at runtime."
    },
    # Overlay phishing
    {
        "name": "overlay_detected",
        "category": "overlay",
        "severity": "High",
        "risk": 12,
        "patterns": [
            re.compile(r'TYPE_APPLICATION_OVERLAY', re.IGNORECASE),
            re.compile(r'TYPE_SYSTEM_ALERT', re.IGNORECASE),
            re.compile(r'overlay.*detected', re.IGNORECASE),
            re.compile(r'WindowManager.*SYSTEM_ALERT', re.IGNORECASE),
        ],
        "description": "System overlay window rendered — potential phishing screen."
    },
    # Dynamic code loading
    {
        "name": "dex_classloader",
        "category": "dex_drop",
        "severity": "High",
        "risk": 10,
        "patterns": [
            re.compile(r'DexClassLoader\s+loading', re.IGNORECASE),
            re.compile(r'PathClassLoader.*\.dex', re.IGNORECASE),
            re.compile(r'Runtime.*load.*\.dex', re.IGNORECASE),
        ],
        "description": "Dynamic DEX file loading detected at runtime."
    },
    # Clipboard harvesting
    {
        "name": "clipboard_access",
        "category": "exfil",
        "severity": "Medium",
        "risk": 6,
        "patterns": [
            re.compile(r'ClipboardManager.*setPrimaryClip', re.IGNORECASE),
            re.compile(r'ClipboardManager.*getPrimaryClip', re.IGNORECASE),
            re.compile(r'setPrimaryClip.*called.*text=', re.IGNORECASE),
        ],
        "description": "Clipboard content access detected at runtime."
    },
    # Device admin abuse
    {
        "name": "device_admin_abuse",
        "category": "device_admin",
        "severity": "High",
        "risk": 10,
        "patterns": [
            re.compile(r'resetPassword\s+attempt', re.IGNORECASE),
            re.compile(r'DevicePolicyManager.*lock', re.IGNORECASE),
            re.compile(r'DevicePolicyManager.*wipe', re.IGNORECASE),
        ],
        "description": "Device admin API abuse detected — device lock or wipe attempt."
    },
    # Subprocess / shell execution
    {
        "name": "subprocess_exec",
        "category": "subprocess",
        "severity": "High",
        "risk": 8,
        "patterns": [
            re.compile(r'Runtime\.exec\(', re.IGNORECASE),
            re.compile(r'ProcessBuilder.*start', re.IGNORECASE),
            re.compile(r'executing shell command', re.IGNORECASE),
        ],
        "description": "Shell command execution detected at runtime."
    },
    # Sandbox evasion
    {
        "name": "sandbox_evasion",
        "category": "sandbox_evasion",
        "severity": "Medium",
        "risk": 5,
        "patterns": [
            re.compile(r'isEmulator|BuildCheck|generic.*emulator', re.IGNORECASE),
            re.compile(r'ro\.product\.model.*sdk', re.IGNORECASE),
            re.compile(r'Detected.*virtual.*device', re.IGNORECASE),
        ],
        "description": "Possible sandbox/emulator detection check by the app."
    },
    # Security exceptions (attempted privilege escalation)
    {
        "name": "security_exception",
        "category": "privilege_escalation",
        "severity": "Medium",
        "risk": 4,
        "patterns": [
            re.compile(r'SecurityException', re.IGNORECASE),
            re.compile(r'Permission denied.*READ_CONTACTS', re.IGNORECASE),
            re.compile(r'Permission denied.*CAMERA', re.IGNORECASE),
        ],
        "description": "Security exception logged — app attempted access to restricted resource."
    },
]


# ─── Parsed Event dataclass ───────────────────────────────────────────────────

class LogcatEvent(dict):
    """A single matched logcat detection event."""
    pass


# ─── Sprint 52: Logcat daemon ─────────────────────────────────────────────────

class LogcatDaemon:
    """
    Sprint 52: Real logcat stream listener using ADB subprocess.
    Runs in a background thread, collecting lines into an internal queue.
    """

    def __init__(self, adb_interface, package_filter: Optional[str] = None):
        self._adb = adb_interface
        self._package = package_filter
        self._q: queue.Queue = queue.Queue()
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Start the background logcat reader thread."""
        self._running = True
        self._thread = threading.Thread(target=self._stream_loop, daemon=True)
        self._thread.start()
        logger.info("LogcatDaemon started.")

    def stop(self) -> None:
        """Stop the logcat reader thread."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("LogcatDaemon stopped.")

    def _stream_loop(self) -> None:
        if self._adb.mock:
            # Mock mode: push pre-canned lines into queue after small delays
            from src.dynamic_analysis.adb_interface import MockADBResponses
            for line in MockADBResponses.LOGCAT_SAMPLE.splitlines():
                if not self._running:
                    break
                self._q.put(line)
                time.sleep(0.05)
            return

        import subprocess as sp
        cmd = [self._adb._adb_binary if hasattr(self._adb, "_adb_binary") else "adb",
               "-s", self._adb.serial, "logcat", "-v", "threadtime"]
        try:
            proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, bufsize=1)
            for line in proc.stdout:
                if not self._running:
                    break
                self._q.put(line.rstrip())
            proc.terminate()
        except Exception as e:
            logger.error(f"Logcat stream error: {e}")

    def drain(self, timeout: float = 0.1) -> List[str]:
        """Drain available log lines from the queue (non-blocking)."""
        lines = []
        try:
            while True:
                lines.append(self._q.get(timeout=timeout))
        except queue.Empty:
            pass
        return lines


# ─── Sprint 53: Logcat parser ─────────────────────────────────────────────────

class LogcatParser:
    """
    Sprint 53: Parses raw logcat lines against detection rules.
    Returns structured LogcatEvent objects with timing, severity, and evidence.
    """

    @staticmethod
    def parse_line(line: str) -> Optional[Dict[str, str]]:
        """Parse a single logcat line into fields using the standard format regex."""
        m = _LOGCAT_RE.match(line.strip())
        if not m:
            return None
        return m.groupdict()

    @staticmethod
    def scan_lines(lines: List[str], run_start_time: float = 0.0) -> List[LogcatEvent]:
        """
        Apply all detection rules to a list of logcat lines.
        Returns a de-duplicated list of matched LogcatEvent objects.
        """
        events: List[LogcatEvent] = []
        seen_rules: set = set()

        for i, line in enumerate(lines):
            fields = LogcatParser.parse_line(line)
            message = fields["message"] if fields else line

            for rule in LOGCAT_DETECTION_RULES:
                rule_name = rule["name"]
                for pattern in rule["patterns"]:
                    if pattern.search(message):
                        # Allow multiple hits for OTP intercept (each OTP is new evidence)
                        dedup_key = rule_name if rule_name != "sms_intercept_otp" else f"{rule_name}_{i}"
                        if dedup_key not in seen_rules:
                            seen_rules.add(dedup_key)
                            event = LogcatEvent({
                                "rule_name": rule_name,
                                "category":  rule["category"],
                                "severity":  rule["severity"],
                                "risk_contribution": rule["risk"],
                                "description": rule["description"],
                                "raw_evidence": line[:512],
                                "timestamp_offset_ms": int((time.time() - run_start_time) * 1000),
                                "tag": fields.get("tag", "") if fields else "",
                                "pid": fields.get("pid", "") if fields else "",
                            })
                            events.append(event)
                        break

        return events

    @staticmethod
    def parse_file(logcat_path: str) -> List[LogcatEvent]:
        """Parse a saved logcat file and return all matched events."""
        if not os.path.exists(logcat_path):
            logger.warning(f"Logcat file not found: {logcat_path}")
            return []
        with open(logcat_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        logger.info(f"Parsing logcat file: {logcat_path} ({len(lines)} lines)")
        return LogcatParser.scan_lines(lines)

    @staticmethod
    def save_raw_log(lines: List[str], output_path: str) -> None:
        """Persist raw logcat lines to a file for later forensic review."""
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        logger.info(f"Logcat saved: {output_path} ({len(lines)} lines)")
