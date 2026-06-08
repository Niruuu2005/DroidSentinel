"""
ADB Interface Module — Sprints 47-51
Provides a dual-path Android Debug Bridge (ADB) interface:
  - Real path: actual subprocess calls to the `adb` binary when AVD is available
  - Mock path: simulated ADB responses for CI/offline testing (no emulator needed)

The ADBInterface class auto-detects whether a real ADB device/emulator is accessible
and falls back to mock mode transparently.
"""

import os
import re
import time
import subprocess
import shutil
from typing import List, Optional, Dict, Any, Tuple
from src.utils.logging import logger

# ─── Configuration ────────────────────────────────────────────────────────────

ADB_BINARY = os.environ.get("ADB_PATH", "adb")
MOCK_MODE_FORCED = os.environ.get("SANDBOX_MOCK_MODE", "true").lower() == "true"
EMULATOR_BINARY = os.environ.get("EMULATOR_PATH", "emulator")


def _adb_available() -> bool:
    """Check if the adb binary is accessible on the system PATH."""
    return shutil.which(ADB_BINARY) is not None


def _run_adb(args: List[str], timeout: int = 30) -> Tuple[int, str, str]:
    """
    Execute an ADB command and return (return_code, stdout, stderr).
    Raises RuntimeError on timeout.
    """
    cmd = [ADB_BINARY] + args
    logger.debug(f"ADB cmd: {' '.join(cmd)}")
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"ADB command timed out after {timeout}s: {' '.join(args)}")
    except FileNotFoundError:
        raise RuntimeError(f"adb binary not found at: {ADB_BINARY}")


# ─── Mock ADB responses ───────────────────────────────────────────────────────

class MockADBResponses:
    """
    Sprint 47/88: Pre-canned mock ADB responses simulating an emulator environment.
    Used when no real AVD is accessible, enabling full CI/offline testing.
    """

    DEVICE_LIST = "List of devices attached\nemulator-5554\tdevice\n"
    PACKAGE_LIST = "package:com.android.settings\npackage:com.android.phone\npackage:com.target.app\n"
    MAIN_ACTIVITY = "com.target.app/.MainActivity"
    INSTALL_SUCCESS = "Success\n"
    UNINSTALL_SUCCESS = "Success\n"
    LOGCAT_SAMPLE = (
        "06-08 10:00:01.123  1234  1235 I ActivityManager: START u0 {act=android.intent.action.MAIN cmp=com.target.app/.MainActivity}\n"
        "06-08 10:00:02.456  1234  1235 D SmsManager: sendTextMessage called to=+917000000000 msg=OTP:834521\n"
        "06-08 10:00:03.789  1234  1235 E AccessibilityService: onAccessibilityEvent TYPE_VIEW_CLICKED\n"
        "06-08 10:00:04.012  1234  1235 W ActivityManager: App overlay TYPE_APPLICATION_OVERLAY detected\n"
        "06-08 10:00:05.111  1234  1235 I Runtime: DexClassLoader loading /data/data/com.target.app/files/update.dex\n"
        "06-08 10:00:06.222  1234  1235 E System.err: java.lang.SecurityException: Permission denied READ_CONTACTS\n"
        "06-08 10:00:07.333  1234  1235 I ClipboardManager: setPrimaryClip called text=OTP834521\n"
        "06-08 10:00:08.444  1234  1235 W DevicePolicyManager: resetPassword attempt detected\n"
    )
    PERMISSION_GRANT = ""
    SNAPSHOT_RESTORE = "OK\n"
    EMULATOR_FINGERPRINT = "generic/sdk_gphone64_x86_64/emulator64_x86_64:12/SE1A.220630.001/8816784:userdebug/test-keys\n"

    @staticmethod
    def get_install_output(apk_name: str) -> str:
        return f"Performing Streamed Install\nSuccess\nInstalled {apk_name} in 312ms\n"


# ─── Core ADB Interface ───────────────────────────────────────────────────────

class ADBInterface:
    """
    Sprint 47: Unified ADB interface with real/mock dual-path.
    All methods log their mode and return structured results.
    """

    def __init__(self, serial: Optional[str] = None, force_mock: bool = False):
        self.serial = serial or "emulator-5554"
        self.mock = force_mock or MOCK_MODE_FORCED or not _adb_available()
        mode = "MOCK" if self.mock else "REAL"
        logger.info(f"ADBInterface initialized — mode={mode}, serial={self.serial}")

    def _serial_args(self) -> List[str]:
        return ["-s", self.serial]

    # Sprint 47: Device listing
    def list_devices(self) -> List[str]:
        if self.mock:
            return ["emulator-5554"]
        rc, out, _ = _run_adb(["devices"])
        devices = []
        for line in out.strip().splitlines()[1:]:
            if "\tdevice" in line:
                devices.append(line.split("\t")[0].strip())
        return devices

    # Sprint 48: Startup / shutdown
    def start_emulator(self, avd_name: str = "Pixel_5_API_33") -> bool:
        """Sprint 48: Launch AVD emulator process. Returns True when device is online."""
        if self.mock:
            logger.info(f"[MOCK] Emulator '{avd_name}' started (simulated).")
            return True
        logger.info(f"[REAL] Starting emulator: {avd_name}")
        try:
            subprocess.Popen(
                [EMULATOR_BINARY, "-avd", avd_name, "-no-window", "-no-audio",
                 "-no-snapshot-load", "-wipe-data"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            # Poll until device appears online
            for _ in range(60):
                devices = self.list_devices()
                if devices:
                    logger.info(f"[REAL] Emulator online: {devices}")
                    return True
                time.sleep(2)
            raise RuntimeError("Emulator did not come online within 120s.")
        except Exception as e:
            logger.error(f"Failed to start emulator: {e}")
            return False

    def stop_emulator(self) -> bool:
        """Sprint 48: Gracefully shut down the connected emulator."""
        if self.mock:
            logger.info("[MOCK] Emulator stopped (simulated).")
            return True
        rc, _, _ = _run_adb(self._serial_args() + ["emu", "kill"])
        return rc == 0

    # Sprint 49: Snapshot restore (clean state)
    def restore_snapshot(self, snapshot_name: str = "clean_state") -> bool:
        """Sprint 49: Restore emulator to a clean snapshot for isolation between runs."""
        if self.mock:
            logger.info(f"[MOCK] Snapshot '{snapshot_name}' restored (simulated).")
            return True
        rc, out, err = _run_adb(self._serial_args() + ["emu", "avd", "snapshot", "load", snapshot_name])
        if "OK" in out:
            logger.info(f"[REAL] Snapshot '{snapshot_name}' restored.")
            return True
        logger.error(f"Snapshot restore failed: {err}")
        return False

    # Sprint 50: APK installation
    def install_apk(self, apk_path: str) -> bool:
        """Sprint 50: Install APK on the connected device."""
        apk_name = os.path.basename(apk_path)
        if self.mock:
            logger.info(f"[MOCK] APK installed: {apk_name}")
            return True
        if not os.path.exists(apk_path):
            logger.error(f"APK file not found: {apk_path}")
            return False
        rc, out, err = _run_adb(self._serial_args() + ["install", "-r", "-t", apk_path], timeout=60)
        if "Success" in out:
            logger.info(f"[REAL] APK installed: {apk_name}")
            return True
        logger.error(f"APK install failed: {err}")
        return False

    def uninstall_package(self, package_name: str) -> bool:
        """Sprint 50: Uninstall package by name."""
        if self.mock:
            logger.info(f"[MOCK] Package uninstalled: {package_name}")
            return True
        rc, out, _ = _run_adb(self._serial_args() + ["uninstall", package_name])
        return "Success" in out

    def list_packages(self) -> List[str]:
        """Sprint 50: Return list of installed package names."""
        if self.mock:
            return ["com.android.settings", "com.android.phone", "com.target.app"]
        rc, out, _ = _run_adb(self._serial_args() + ["shell", "pm", "list", "packages"])
        return [line.replace("package:", "").strip() for line in out.splitlines() if line.startswith("package:")]

    def check_package_installed(self, package_name: str) -> bool:
        """Sprint 50: Check if a specific package is installed."""
        return package_name in self.list_packages()

    # Sprint 51: Launch activity
    def resolve_main_activity(self, package_name: str) -> Optional[str]:
        """Sprint 51: Resolve the main launch activity for a package."""
        if self.mock:
            return f"{package_name}/.MainActivity"
        rc, out, _ = _run_adb(self._serial_args() + [
            "shell", "cmd", "package", "resolve-activity",
            "--brief", "-a", "android.intent.action.MAIN",
            "-c", "android.intent.category.LAUNCHER", package_name
        ])
        for line in out.splitlines():
            if package_name in line and "/" in line:
                return line.strip()
        return None

    def launch_activity(self, activity: str) -> bool:
        """Sprint 51: Launch a specific activity via am start."""
        if self.mock:
            logger.info(f"[MOCK] Launched activity: {activity}")
            return True
        rc, _, err = _run_adb(self._serial_args() + [
            "shell", "am", "start", "-n", activity
        ])
        if rc != 0:
            logger.error(f"Failed to launch activity {activity}: {err}")
        return rc == 0

    # Sprint 66: SMS simulation
    def send_mock_sms(self, phone_number: str, message: str) -> bool:
        """Sprint 66: Inject a simulated incoming SMS into the emulator."""
        if self.mock:
            logger.info(f"[MOCK] SMS sent to device — from={phone_number} msg={message}")
            return True
        rc, _, err = _run_adb(self._serial_args() + [
            "emu", "sms", "send", phone_number, message
        ])
        return rc == 0

    # Sprint 70: Permission granter
    def grant_permission(self, package_name: str, permission: str) -> bool:
        """Sprint 70: Grant a runtime permission to a package."""
        if self.mock:
            logger.debug(f"[MOCK] Granted {permission} to {package_name}")
            return True
        rc, _, _ = _run_adb(self._serial_args() + [
            "shell", "pm", "grant", package_name, permission
        ])
        return rc == 0

    def grant_all_permissions(self, package_name: str, permissions: List[str]) -> Dict[str, bool]:
        """Sprint 70: Grant all listed permissions; returns per-permission status."""
        return {p: self.grant_permission(package_name, p) for p in permissions}

    # Sprint 73: Screenshot capture
    def capture_screenshot(self, output_path: str) -> bool:
        """Sprint 73: Capture a screenshot and pull it to host."""
        if self.mock:
            logger.info(f"[MOCK] Screenshot captured → {output_path}")
            # Write a placeholder PNG header so file exists
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
            return True
        remote_path = "/sdcard/screenshot.png"
        rc1, _, _ = _run_adb(self._serial_args() + ["shell", "screencap", "-p", remote_path])
        rc2, _, _ = _run_adb(self._serial_args() + ["pull", remote_path, output_path])
        return rc1 == 0 and rc2 == 0

    # Device fingerprint (sandbox evasion detection reference — Sprint 78)
    def get_device_fingerprint(self) -> str:
        if self.mock:
            return MockADBResponses.EMULATOR_FINGERPRINT.strip()
        rc, out, _ = _run_adb(self._serial_args() + ["shell", "getprop", "ro.build.fingerprint"])
        return out.strip()
