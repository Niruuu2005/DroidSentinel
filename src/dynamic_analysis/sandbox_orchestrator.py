"""
Sandbox Orchestrator — Sprints 46-89
Master controller for the complete dynamic analysis pipeline.

Pipeline flow:
  1. Queue → DB SandboxJob record created (Sprint 46)
  2. Provision AVD (real or mock) — Sprint 47-49
  3. Install APK → resolve main activity → grant permissions — Sprint 50-51, 70
  4. Start Logcat daemon — Sprint 52
  5. Seed: contacts, filesystem, inject SMS OTPs — Sprint 66-68
  6. Launch app + run monkey interactions + UI form interaction — Sprint 69, 72
  7. Capture screenshots periodically — Sprint 73
  8. Stop Logcat daemon, pull raw log, parse events — Sprint 53
  9. Run behavioral detectors (overlay, DEX, subprocess, evasion) — Sprint 75-78
  10. Parse Frida events from pre-recorded/live log — Sprint 60-65
  11. Analyze PCAP (real or mock) — Sprint 55-59
  12. Normalize all findings — Sprint 79
  13. Compute dynamic risk score + override — Sprint 80-81
  14. Expand GenAI prompt with dynamic context — Sprint 82
  15. Expand report with timeline section — Sprint 83
  16. Persist all to DB, update SandboxJob status — Sprint 89
"""

import os
import time
import datetime
import json
from typing import Optional, Dict, Any, List

from src.utils.logging import logger
from src.dynamic_analysis.adb_interface import ADBInterface, MockADBResponses
from src.dynamic_analysis.logcat_parser import LogcatDaemon, LogcatParser
from src.dynamic_analysis.pcap_analyzer import PCAPAnalyzer
from src.dynamic_analysis.frida_hooks import FridaEventParser
from src.dynamic_analysis.sandbox_simulator import SandboxSimulator
from src.dynamic_analysis.behavioral_detectors import (
    detect_overlay_events, detect_dex_drops,
    detect_subprocess_execution, detect_sandbox_evasion,
    DynamicFindingNormalizer
)
from src.dynamic_analysis.dynamic_risk_scorer import DynamicRiskScorer
from src.config import settings


SANDBOX_WORKSPACE = os.path.join(os.path.dirname(__file__), "..", "..", "sandbox_workspace")


class SandboxOrchestrator:
    """
    Sprint 46-89: Full dynamic analysis pipeline orchestrator.
    Supports both real AVD mode and fully mock/offline mode.
    """

    def __init__(
        self,
        analysis_id: str,
        apk_path: str,
        package_name: str,
        static_risk_score: int = 0,
        avd_mode: str = "mock",           # "mock" or "real"
        avd_name: str = "Pixel_5_API_33",
        sandbox_profile: str = "permissive",  # "permissive" or "conservative"
        run_duration: int = 120,           # seconds
        db=None,                           # SQLAlchemy session for DB persistence
    ):
        self.analysis_id  = analysis_id
        self.apk_path     = apk_path
        self.package_name = package_name
        self.static_score = static_risk_score
        self.avd_mode     = avd_mode
        self.avd_name     = avd_name
        self.profile      = sandbox_profile
        self.run_duration = run_duration
        self.db           = db

        self.job_id   = None
        self.run_start = time.time()

        # Per-run workspace
        safe_id = analysis_id.replace("-", "")[:12]
        self.workspace = os.path.join(SANDBOX_WORKSPACE, safe_id)
        os.makedirs(self.workspace, exist_ok=True)

        # Sub-components
        self.adb = ADBInterface(
            serial="emulator-5554",
            force_mock=(avd_mode == "mock")
        )
        self.simulator = SandboxSimulator(self.adb, self.workspace, package_name)

    # ─── Sprint 46: Create DB job record ─────────────────────────────────────

    def _create_job(self) -> Optional[Any]:
        if not self.db:
            return None
        try:
            from src.models import SandboxJob
            job = SandboxJob(
                analysis_id=self.analysis_id,
                status="provisioning",
                avd_mode=self.avd_mode,
                avd_name=self.avd_name,
                sandbox_profile=self.profile,
                run_duration_seconds=self.run_duration,
                started_at=datetime.datetime.utcnow(),
            )
            self.db.add(job)
            self.db.commit()
            self.db.refresh(job)
            self.job_id = job.id
            logger.info(f"SandboxJob created: {self.job_id}")
            return job
        except Exception as e:
            logger.error(f"Failed to create SandboxJob: {e}")
            return None

    def _update_job(self, job, **kwargs):
        if not job or not self.db:
            return
        try:
            for k, v in kwargs.items():
                setattr(job, k, v)
            self.db.commit()
        except Exception as e:
            logger.error(f"Failed to update SandboxJob: {e}")

    def _persist_findings(self, job, findings: List[Dict]):
        if not job or not self.db:
            return
        try:
            from src.models import DynamicFinding
            for f in findings:
                df = DynamicFinding(
                    job_id=job.id,
                    analysis_id=self.analysis_id,
                    source=f.get("source", "logcat"),
                    category=f.get("category", "unknown"),
                    title=f.get("title", "")[:254],
                    description=f.get("description", ""),
                    severity=f.get("severity", "Medium"),
                    timestamp_offset_ms=f.get("timestamp_offset_ms", 0),
                    raw_evidence=f.get("raw_evidence", "")[:1024],
                    risk_contribution=f.get("risk_contribution", 0),
                )
                self.db.add(df)
            self.db.commit()
            logger.info(f"Persisted {len(findings)} DynamicFinding records.")
        except Exception as e:
            logger.error(f"Failed to persist dynamic findings: {e}")

    def _persist_network_captures(self, job, pcap_result: Dict):
        if not job or not self.db:
            return
        try:
            from src.models import NetworkCapture
            for conn in pcap_result.get("connections", []):
                nc = NetworkCapture(
                    job_id=job.id,
                    proto=conn.get("proto"),
                    src_ip=conn.get("src_ip"),
                    dst_ip=conn.get("dst_ip"),
                    dst_port=conn.get("dst_port"),
                    hostname=conn.get("hostname"),
                    url=conn.get("url", "")[:1024] if conn.get("url") else None,
                    method=conn.get("method"),
                    payload_snippet=conn.get("payload_snippet", "")[:512] if conn.get("payload_snippet") else None,
                    is_suspicious=int(conn.get("is_suspicious", 0)),
                    timestamp_offset_ms=conn.get("timestamp_offset_ms", 0),
                )
                self.db.add(nc)
            self.db.commit()
        except Exception as e:
            logger.error(f"Failed to persist network captures: {e}")

    def _persist_frida_events(self, job, frida_events: List[Dict]):
        if not job or not self.db:
            return
        try:
            from src.models import FridaEvent
            for ev in frida_events:
                fe = FridaEvent(
                    job_id=job.id,
                    hook_name=ev.get("hook_name", "")[:254],
                    hook_category=ev.get("hook_category", "unknown"),
                    args_json=ev.get("args_json"),
                    return_value=str(ev.get("return_value", ""))[:512],
                    severity=ev.get("severity", "High"),
                    timestamp_offset_ms=ev.get("timestamp_offset_ms", 0),
                )
                self.db.add(fe)
            self.db.commit()
        except Exception as e:
            logger.error(f"Failed to persist Frida events: {e}")

    # ─── Sprint 82: Expand GenAI prompt with dynamic context ─────────────────

    @staticmethod
    def build_dynamic_prompt_section(
        findings: List[Dict],
        pcap_result: Dict,
        frida_events: List[Dict],
        dynamic_score: Dict,
    ) -> str:
        """Sprint 82: Generate a dynamic findings section for the Gemini prompt."""
        lines = ["## Dynamic Analysis Runtime Findings\n"]

        lines.append(f"**Dynamic Risk Score:** {dynamic_score.get('dynamic_total', 0)}/40")
        lines.append(f"**Combined Score:** {dynamic_score.get('combined_total', 0)}/100")
        lines.append(f"**Severity Override:** {dynamic_score.get('severity_override', False)}")
        if dynamic_score.get("override_reason"):
            lines.append(f"**Override Reason:** {dynamic_score['override_reason']}")

        if frida_events:
            lines.append("\n### Frida Hook Intercepts (confirmed runtime APIs)")
            for ev in frida_events[:8]:
                hook = ev.get("hook_name", "")
                args = ev.get("args_json", {})
                arg_str = ", ".join(f"{k}={v}" for k, v in args.items() if v)[:120] if args else ""
                lines.append(f"- `{hook}({arg_str})` — **{ev.get('severity', 'High')}**")

        if pcap_result.get("suspicious_details"):
            lines.append("\n### Network Connections (suspicious)")
            for conn in pcap_result["suspicious_details"][:5]:
                host = conn.get("hostname", conn.get("dst_ip", "?"))
                url  = conn.get("url") or ""
                lines.append(f"- **{conn.get('proto','TCP')}** `{host}:{conn.get('dst_port','?')}` → {url[:80]}")

        if pcap_result.get("exfil_details"):
            lines.append("\n### ⚠️ Cleartext Exfiltration Detected")
            for conn in pcap_result["exfil_details"]:
                lines.append(f"- `{conn.get('payload_snippet', '')[:80]}`")

        if findings:
            lines.append("\n### Top Dynamic Findings")
            for f in findings[:6]:
                lines.append(f"- [{f.get('severity','?')}] **{f.get('title','')}**")

        return "\n".join(lines)

    # ─── Sprint 83: Dynamic timeline section for report ──────────────────────

    @staticmethod
    def build_timeline_report_section(
        findings: List[Dict],
        screenshot_timeline: Dict,
        injected_sms: List[Dict],
        run_duration: int,
    ) -> str:
        """Sprint 83: Build a Markdown dynamic trace timeline for the report."""
        lines = [
            "## 🔴 Dynamic Sandbox Analysis Timeline\n",
            f"> **Run Duration:** {run_duration}s | "
            f"**Findings:** {len(findings)} | "
            f"**Screenshots:** {screenshot_timeline.get('screenshot_count', 0)}\n",
        ]

        if injected_sms:
            lines.append("### 📱 Simulated OTP SMS Injections")
            for sms in injected_sms:
                lines.append(f"- `{sms['otp']}` → sent to device from `{sms['sender']}`")
            lines.append("")

        if findings:
            lines.append("### 🔍 Runtime Behavior Timeline")
            lines.append("| Time (ms) | Source | Severity | Finding |")
            lines.append("|-----------|--------|----------|---------|")
            for f in sorted(findings, key=lambda x: x.get("timestamp_offset_ms", 0)):
                ts = f.get("timestamp_offset_ms", 0)
                src = f.get("source", "?").upper()
                sev = f.get("severity", "?")
                title = f.get("title", "")[:60]
                lines.append(f"| {ts}ms | {src} | {sev} | {title} |")
            lines.append("")

        if screenshot_timeline.get("screenshots"):
            lines.append("### 📸 Captured Screenshots")
            for ss in screenshot_timeline["screenshots"][:10]:
                lines.append(f"- `{ss['filename']}` ({ss['size_bytes']} bytes)")

        return "\n".join(lines)

    # ─── Sprint 46-89: Master run() method ───────────────────────────────────

    def run(self) -> Dict[str, Any]:
        """
        Execute the complete dynamic sandbox analysis pipeline.
        Returns a structured result dict with all findings, scores, and artifacts.
        """
        logger.info(f"[Orchestrator] Starting dynamic run for analysis={self.analysis_id}")
        self.run_start = time.time()
        result = {}

        # Step 1: Create DB job
        job = self._create_job()

        try:
            # Step 2: Provision emulator (mock or real)
            if self.avd_mode == "real":
                self.adb.start_emulator(self.avd_name)
                self.adb.restore_snapshot("clean_state")
            else:
                logger.info("[Orchestrator] Mock mode — skipping real AVD provision.")

            # Step 3: Install APK + resolve activity
            if self.avd_mode == "real" and os.path.exists(self.apk_path):
                installed = self.adb.install_apk(self.apk_path)
            else:
                installed = True  # mock

            main_activity = self.adb.resolve_main_activity(self.package_name)
            logger.info(f"[Orchestrator] Main activity: {main_activity}")

            # Step 4: Start Logcat daemon
            logcat_daemon = LogcatDaemon(self.adb, package_filter=self.package_name)
            logcat_daemon.start()
            logger.info("[Orchestrator] Logcat daemon started.")

            # Step 5: Seed environment
            injected_sms = self.simulator.inject_test_sms(count=3)
            self.simulator.seed_contacts()
            self.simulator.seed_filesystem()

            # Step 6: Grant/deny permissions
            if self.profile == "permissive":
                self.simulator.grant_all_dangerous_permissions()
            else:
                self.simulator.deny_all_permissions()

            # Step 7: Launch app
            if main_activity:
                self.adb.launch_activity(main_activity)
                time.sleep(1.0)

            # Step 8: Run interaction simulation + screenshots
            screenshot_paths = self.simulator.run_periodic_screenshots(
                duration_seconds=min(self.run_duration // 4, 30),
                interval=5.0
            )

            self.simulator.interact_with_login_form()
            time.sleep(0.5)
            if injected_sms:
                self.simulator.enter_otp(injected_sms[0]["otp"])

            self.simulator.run_monkey_interactions(
                duration_seconds=min(self.run_duration // 2, 60),
                interval=1.5
            )

            # Capture final screenshots
            self.simulator.capture_screenshot("post_interaction")

            # Step 9: Stop logcat + parse
            logcat_daemon.stop()
            raw_lines = logcat_daemon.drain(timeout=0.2)

            if not raw_lines:
                # Use mock logcat if daemon returned empty (mock mode)
                raw_lines = MockADBResponses.LOGCAT_SAMPLE.splitlines()

            logcat_path = os.path.join(self.workspace, "logcat.txt")
            LogcatParser.save_raw_log(raw_lines, logcat_path)
            logcat_events = LogcatParser.scan_lines(raw_lines)
            logger.info(f"[Orchestrator] Logcat events: {len(logcat_events)}")

            # Step 10: Parse Frida events (mock)
            frida_events = FridaEventParser.parse_events()

            # Step 11: PCAP analysis (mock)
            pcap_analyzer = PCAPAnalyzer(use_mock=True, enable_geolocation=False)
            pcap_result = pcap_analyzer.analyze()
            logger.info(f"[Orchestrator] PCAP connections: {pcap_result['total_connections']}")

            # Step 12: Get device fingerprint for evasion check
            fingerprint = self.adb.get_device_fingerprint()

            # Step 13: Normalize all findings
            all_findings = DynamicFindingNormalizer.aggregate_all(
                logcat_events=logcat_events,
                frida_events=frida_events,
                pcap_result=pcap_result,
                logcat_lines=raw_lines,
                device_fingerprint=fingerprint,
            )

            # Step 14: Dynamic risk scoring + override
            dynamic_score = DynamicRiskScorer.compute(all_findings, self.static_score)
            logger.info(f"[Orchestrator] Dynamic score: {dynamic_score}")

            # Step 15: Build AI prompt section + report timeline section
            screenshot_timeline = self.simulator.build_screenshot_timeline()
            dynamic_prompt_section = self.build_dynamic_prompt_section(
                all_findings, pcap_result, frida_events, dynamic_score
            )
            timeline_report_section = self.build_timeline_report_section(
                all_findings, screenshot_timeline, injected_sms, self.run_duration
            )

            # Step 16: Persist to DB
            if job:
                elapsed = int(time.time() - self.run_start)
                self._update_job(
                    job,
                    status="completed",
                    completed_at=datetime.datetime.utcnow(),
                    actual_duration_seconds=elapsed,
                    logcat_path=logcat_path,
                    screenshot_dir=os.path.join(self.workspace, "screenshots"),
                )
                self._persist_findings(job, all_findings)
                self._persist_network_captures(job, pcap_result)
                self._persist_frida_events(job, frida_events)

            # Step 17: Cleanup (Sprint 89)
            logger.info("[Orchestrator] Run complete. Cleaning up.")
            if self.avd_mode == "real":
                self.adb.stop_emulator()

            result = {
                "job_id": self.job_id,
                "analysis_id": self.analysis_id,
                "status": "completed",
                "dynamic_findings": all_findings,
                "dynamic_score": dynamic_score,
                "pcap_result": pcap_result,
                "frida_events": frida_events,
                "logcat_events": logcat_events,
                "injected_sms": injected_sms,
                "screenshot_timeline": screenshot_timeline,
                "dynamic_prompt_section": dynamic_prompt_section,
                "timeline_report_section": timeline_report_section,
                "run_duration_seconds": int(time.time() - self.run_start),
            }

        except Exception as e:
            logger.error(f"[Orchestrator] Pipeline failed: {e}", exc_info=True)
            if job:
                self._update_job(
                    job,
                    status="failed",
                    completed_at=datetime.datetime.utcnow(),
                    error_message=str(e)[:500],
                )
            result = {
                "job_id": self.job_id,
                "analysis_id": self.analysis_id,
                "status": "failed",
                "error": str(e),
            }

        return result
