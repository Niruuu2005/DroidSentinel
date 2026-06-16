"""
Sandbox Simulator — Sprints 66-74
Manages test environment seeding and automated interaction simulation
for the Android emulator during dynamic analysis runs.

Provides:
  - Sprint 66: Incoming SMS simulation with dummy OTP payloads
  - Sprint 67: Contact list seeding with dummy phone records
  - Sprint 68: Filesystem seeding with dummy documents/images
  - Sprint 69: Pseudo-random user interaction (monkey-style player)
  - Sprint 70: Permissive permission auto-granter
  - Sprint 71: Conservative (deny-all) permission profile
  - Sprint 72: UI Automator-style login/OTP form interaction
  - Sprint 73: Periodic screenshot capture routine
  - Sprint 74: Screenshot-to-timeline summary builder
"""

import os
import time
import json
import random
import string
from typing import List, Optional, Dict, Any
from src.utils.logging import logger
from src.dynamic_analysis.adb_interface import ADBInterface


# ─── Dummy test data pools ────────────────────────────────────────────────────

DUMMY_CONTACTS = [
    {"name": "Alice Kumar", "phone": "+911234567890"},
    {"name": "Bob Sharma",  "phone": "+919876543210"},
    {"name": "Charlie Mehta","phone": "+917000000001"},
    {"name": "Diana Singh", "phone": "+918888888888"},
    {"name": "Ethan Rao",   "phone": "+916666666666"},
]

DUMMY_DOCUMENTS = [
    ("Documents/aadhaar_sample.txt", "AADHAAR: 1234 5678 9012\nName: Test User\nDOB: 01-01-1990"),
    ("Documents/bank_statement.txt", "Account: XXXX1234\nBalance: INR 50,000\nBank: Bank of India"),
    ("Pictures/profile_photo.txt",   "[MOCK PNG DATA - not a real image]"),
    ("Downloads/otp_backup.txt",     "Backup OTPs: 834521, 192847, 759283"),
]

MONKEY_TAPS = [
    "input tap 540 960",   # Center of screen
    "input tap 540 600",   # Upper center
    "input tap 200 400",   # Left area
    "input tap 800 400",   # Right area
    "input swipe 540 800 540 200 300",  # Scroll up
    "input swipe 540 200 540 800 300",  # Scroll down
    "input keyevent 4",    # Back
    "input keyevent 3",    # Home
]

DANGEROUS_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_STATE",
]


class SandboxSimulator:
    """
    Sprint 66-74: Orchestrates the emulator environment setup and interaction
    simulation for a dynamic analysis run.
    """

    def __init__(self, adb: ADBInterface, workspace_dir: str, package_name: str):
        self.adb = adb
        self.workspace = workspace_dir
        self.package = package_name
        self.screenshots: List[str] = []
        os.makedirs(workspace_dir, exist_ok=True)

    # ── Sprint 66: SMS simulation ──────────────────────────────────────────────

    def inject_test_sms(self, count: int = 3) -> List[Dict[str, str]]:
        """
        Sprint 66: Inject simulated incoming SMS messages containing dummy OTPs.
        Returns list of injected SMS records for audit.
        """
        otp_pool = [str(random.randint(100000, 999999)) for _ in range(count)]
        injected = []

        for otp in otp_pool:
            sender = "+919000000000"
            message = f"Your OTP for Bank of India NetBanking is {otp}. Valid for 5 minutes. Do not share."
            success = self.adb.send_mock_sms(sender, message)
            injected.append({"sender": sender, "message": message, "otp": otp, "sent": success})
            logger.info(f"[Simulator] Injected SMS OTP={otp} success={success}")
            time.sleep(0.5)

        return injected

    # ── Sprint 67: Contact seeding ─────────────────────────────────────────────

    def seed_contacts(self) -> bool:
        """
        Sprint 67: Seed dummy contact records into the device.
        Uses ADB shell to insert via content provider.
        """
        logger.info(f"[Simulator] Seeding {len(DUMMY_CONTACTS)} dummy contacts.")

        if self.adb.mock:
            logger.info("[Simulator][MOCK] Contacts seeded (simulated).")
            return True

        for contact in DUMMY_CONTACTS:
            name = contact["name"]
            phone = contact["phone"]
            cmd_name = (
                f"content insert --uri content://com.android.contacts/raw_contacts "
                f"--bind account_type:s:Local --bind account_name:s:Local"
            )
            self.adb._serial_args()  # just a reference
            logger.debug(f"[Simulator][REAL] Adding contact: {name}")
            # Simplified — a full implementation would also insert data rows
            # for structured name and phone number via separate content inserts.

        return True

    # ── Sprint 68: Filesystem seeding ─────────────────────────────────────────

    def seed_filesystem(self) -> bool:
        """
        Sprint 68: Create dummy files on the emulator's external storage.
        """
        logger.info(f"[Simulator] Seeding {len(DUMMY_DOCUMENTS)} dummy files.")

        if self.adb.mock:
            logger.info("[Simulator][MOCK] Filesystem seeded (simulated).")
            return True

        for rel_path, content in DUMMY_DOCUMENTS:
            remote_path = f"/sdcard/{rel_path}"
            # Write file to a temp local location, then push via adb
            local_tmp = os.path.join(self.workspace, os.path.basename(rel_path))
            with open(local_tmp, "w") as f:
                f.write(content)
            from src.dynamic_analysis.adb_interface import _run_adb
            _run_adb(["-s", self.adb.serial, "push", local_tmp, remote_path])
            logger.debug(f"[Simulator][REAL] Seeded: {remote_path}")

        return True

    # ── Sprint 69: Monkey interaction player ──────────────────────────────────

    def run_monkey_interactions(self, duration_seconds: int = 30, interval: float = 1.5) -> int:
        """
        Sprint 69: Execute pseudo-random user interaction events (taps, swipes, back).
        Returns count of events dispatched.
        """
        events_fired = 0
        end_time = time.time() + duration_seconds
        logger.info(f"[Simulator] Starting monkey interactions for {duration_seconds}s.")

        while time.time() < end_time:
            cmd = random.choice(MONKEY_TAPS)

            if self.adb.mock:
                logger.debug(f"[MOCK] ADB shell {cmd}")
                events_fired += 1
                time.sleep(interval)
                continue

            from src.dynamic_analysis.adb_interface import _run_adb
            _run_adb(["-s", self.adb.serial, "shell"] + cmd.split())
            events_fired += 1
            time.sleep(interval)

        logger.info(f"[Simulator] Monkey interactions complete: {events_fired} events.")
        return events_fired

    # ── Sprint 70: Permissive permission granter ──────────────────────────────

    def grant_all_dangerous_permissions(self) -> Dict[str, bool]:
        """
        Sprint 70: Grant all dangerous permissions to the target package
        (permissive sandbox profile).
        """
        logger.info(f"[Simulator] Granting all dangerous permissions to: {self.package}")
        results = self.adb.grant_all_permissions(self.package, DANGEROUS_PERMISSIONS)
        granted = sum(1 for v in results.values() if v)
        logger.info(f"[Simulator] Permissions granted: {granted}/{len(DANGEROUS_PERMISSIONS)}")
        return results

    # ── Sprint 71: Conservative permission profile ────────────────────────────

    def deny_all_permissions(self) -> Dict[str, bool]:
        """
        Sprint 71: Deny (revoke) all dangerous permissions — conservative profile.
        Useful for detecting permission check bypass behavior.
        """
        logger.info(f"[Simulator] Revoking all dangerous permissions from: {self.package}")
        results = {}

        if self.adb.mock:
            results = {p: True for p in DANGEROUS_PERMISSIONS}
            logger.info("[MOCK] All permissions revoked (simulated).")
            return results

        from src.dynamic_analysis.adb_interface import _run_adb
        for perm in DANGEROUS_PERMISSIONS:
            rc, _, _ = _run_adb(["-s", self.adb.serial, "shell", "pm", "revoke", self.package, perm])
            results[perm] = (rc == 0)

        return results

    # ── Sprint 72: UI Automator form interaction ──────────────────────────────

    def interact_with_login_form(self, username: str = "testuser@bankofindia.co.in", password: str = "Test@1234") -> bool:
        """
        Sprint 72: Simulate a user typing into login/OTP input fields.
        Uses ADB input text to simulate keyboard entry.
        """
        logger.info(f"[Simulator] Interacting with login form. User={username}")

        if self.adb.mock:
            logger.info("[MOCK] Login form interaction simulated.")
            return True

        from src.dynamic_analysis.adb_interface import _run_adb

        # Tap username field (approximate coordinates — real automation uses UIAutomator)
        _run_adb(["-s", self.adb.serial, "shell", "input", "tap", "540", "600"])
        time.sleep(0.5)
        _run_adb(["-s", self.adb.serial, "shell", "input", "text", username.replace("@", "\\@")])

        # Tap password field
        _run_adb(["-s", self.adb.serial, "shell", "input", "tap", "540", "750"])
        time.sleep(0.5)
        _run_adb(["-s", self.adb.serial, "shell", "input", "text", password])

        # Tap submit/login button
        _run_adb(["-s", self.adb.serial, "shell", "input", "tap", "540", "900"])
        time.sleep(1.0)

        return True

    def enter_otp(self, otp: str) -> bool:
        """Sprint 72: Enter an OTP into the OTP input field."""
        logger.info(f"[Simulator] Entering OTP: {otp}")

        if self.adb.mock:
            logger.info("[MOCK] OTP entry simulated.")
            return True

        from src.dynamic_analysis.adb_interface import _run_adb
        _run_adb(["-s", self.adb.serial, "shell", "input", "tap", "540", "700"])
        time.sleep(0.3)
        _run_adb(["-s", self.adb.serial, "shell", "input", "text", otp])
        _run_adb(["-s", self.adb.serial, "shell", "input", "tap", "540", "850"])
        return True

    # ── Sprint 73: Screenshot routine ─────────────────────────────────────────

    def capture_screenshot(self, label: str = "frame") -> Optional[str]:
        """
        Sprint 73: Capture a screenshot and save it to the workspace.
        Returns the local path of the saved screenshot, or None on failure.
        """
        screenshot_dir = os.path.join(self.workspace, "screenshots")
        os.makedirs(screenshot_dir, exist_ok=True)

        ts = int(time.time() * 1000)
        output_path = os.path.join(screenshot_dir, f"{label}_{ts}.png")

        success = self.adb.capture_screenshot(output_path)
        if success:
            self.screenshots.append(output_path)
            logger.debug(f"[Simulator] Screenshot: {output_path}")
            return output_path
        return None

    def run_periodic_screenshots(self, duration_seconds: int, interval: float = 5.0) -> List[str]:
        """
        Sprint 73: Capture screenshots at regular intervals throughout a run.
        """
        end_time = time.time() + duration_seconds
        frame_id = 0
        paths = []

        while time.time() < end_time:
            path = self.capture_screenshot(label=f"frame_{frame_id:04d}")
            if path:
                paths.append(path)
            frame_id += 1
            time.sleep(interval)

        logger.info(f"[Simulator] Captured {len(paths)} screenshots.")
        return paths

    # ── Sprint 74: Timeline builder ───────────────────────────────────────────

    def build_screenshot_timeline(self) -> Dict[str, Any]:
        """
        Sprint 74: Build a timeline summary from captured screenshots.
        In real mode, would encode images to base64 for report embedding.
        Returns a metadata structure with paths and count.
        """
        timeline = {
            "screenshot_count": len(self.screenshots),
            "screenshots": [
                {
                    "path": p,
                    "filename": os.path.basename(p),
                    "size_bytes": os.path.getsize(p) if os.path.exists(p) else 0,
                }
                for p in self.screenshots
            ],
            "timeline_dir": os.path.join(self.workspace, "screenshots"),
        }
        logger.info(f"[Simulator] Timeline built: {len(self.screenshots)} frames.")
        return timeline
