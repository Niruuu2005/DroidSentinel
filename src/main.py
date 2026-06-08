import os
import json
import hashlib
import shutil
import datetime
from fastapi import FastAPI, UploadFile, File, Form, Depends, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session
from typing import Optional

from src.config import settings
from src.database import get_db, SessionLocal
from src.init_db import init_db
from src.models import Sample, Analysis, User, APKMetadata, Finding, SandboxJob, DynamicFinding, NetworkCapture, FridaEvent
from src.schemas import UploadAPKResponse, UploadResponseLinks, APIResponse
from src.utils.logging import logger
from src.utils.exceptions import (
    APIException,
    BadRequestException,
    NotFoundException,
    api_exception_handler,
    generic_exception_handler
)
from src.static_analysis.manifest_parser import ManifestParser
from src.static_analysis.dex_analyzer import DEXAnalyzer
from src.static_analysis.scoring_engine import RiskCalculator
from src.genai.gemini_analyst import run_ai_analysis
from src.genai.report_compiler import compile_report

# Initialize FastAPI app
app = FastAPI(title=settings.APP_NAME, debug=settings.DEBUG)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register exception handlers
app.add_exception_handler(APIException, api_exception_handler)
app.add_exception_handler(Exception, generic_exception_handler)

# Initialize database tables and seed data on startup
@app.on_event("startup")
def startup_event():
    init_db()

@app.get("/")
def read_root():
    return {"status": "healthy", "service": settings.APP_NAME}

# ─── Full Analysis Pipeline (Sprints 13-42) ─────────────────────────────────

def run_full_analysis(analysis_id: str, db_session_factory):
    """
    Background task that runs the complete static analysis pipeline:
    ManifestParser → DEXAnalyzer → RiskCalculator → Gemini AI → Markdown Report
    Persists all results to the database.
    """
    db = db_session_factory()
    try:
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            logger.error(f"Analysis {analysis_id} not found in DB.")
            return

        logger.info(f"[Pipeline] Starting full analysis for: {analysis_id}")
        analysis.status = "running"
        db.commit()

        storage_path = analysis.sample.storage_uri

        # ── Step 1: Manifest Parsing (Sprints 13-22) ──────────────────────
        try:
            manifest_result = ManifestParser.parse(storage_path)
            logger.info(f"[Pipeline] Manifest parsed: {manifest_result.get('package_name')}")
        except Exception as e:
            logger.error(f"[Pipeline] Manifest parse failed: {e}")
            manifest_result = {
                "package_name": "unknown", "app_label": "Unknown",
                "version_name": None, "version_code": None,
                "min_sdk": None, "target_sdk": None,
                "certificate_sha256": None, "certificate_subject": None,
                "permissions": [], "components": []
            }

        # Persist APK Metadata
        pkg = manifest_result.get("package_name", "unknown")
        app_label = manifest_result.get("app_label", "Unknown")
        meta = APKMetadata(
            analysis_id=analysis_id,
            package_name=pkg,
            app_label=app_label,
            version_name=manifest_result.get("version_name"),
            version_code=manifest_result.get("version_code"),
            min_sdk=manifest_result.get("min_sdk"),
            target_sdk=manifest_result.get("target_sdk"),
            certificate_sha256=manifest_result.get("certificate_sha256"),
            certificate_subject=manifest_result.get("certificate_subject"),
            permissions_json=json.dumps(manifest_result.get("permissions", [])),
            components_json=json.dumps(manifest_result.get("components", [])),
        )
        db.add(meta)
        db.commit()

        # ── Step 2: DEX Analysis (Sprints 23-29) ──────────────────────────
        try:
            dex_result = DEXAnalyzer.analyze(storage_path)
            logger.info(f"[Pipeline] DEX analysis complete. Strings scanned: {dex_result.get('total_strings_scanned')}")
        except Exception as e:
            logger.error(f"[Pipeline] DEX analysis failed: {e}")
            dex_result = DEXAnalyzer._empty_result()

        # ── Step 3: Risk Scoring (Sprints 30-38) ──────────────────────────
        try:
            calc = RiskCalculator()
            risk_result = calc.compute(manifest_result, dex_result)
            logger.info(f"[Pipeline] Risk score: {risk_result['total_score']} ({risk_result['severity']})")
        except Exception as e:
            logger.error(f"[Pipeline] Scoring failed: {e}")
            risk_result = {
                "total_score": 0, "severity": "Unknown", "severity_color": "#888",
                "classification": "Unknown", "confidence": 0,
                "category_scores": {}, "fired_rules": []
            }

        # Persist risk scores to Analysis record
        analysis.risk_score   = risk_result["total_score"]
        analysis.severity     = risk_result["severity"]
        analysis.classification = risk_result["classification"]
        analysis.confidence   = risk_result["confidence"]
        analysis.rule_version = "1.0"
        db.commit()

        # Persist fired rules as Finding records
        for rule_name in risk_result.get("fired_rules", []):
            finding = Finding(
                analysis_id=analysis_id,
                title=rule_name,
                category=rule_name.split("_")[0] if "_" in rule_name else "other",
                severity=risk_result["severity"],
                description=f"Detection rule fired: {rule_name}",
            )
            db.add(finding)
        db.commit()

        # Persist IOCs
        iocs = dex_result.get("iocs", {})
        from src.models import IOC
        for url in iocs.get("urls", []):
            db.add(IOC(analysis_id=analysis_id, ioc_type="url", value=url[:512]))
        for ip in iocs.get("ips", []):
            db.add(IOC(analysis_id=analysis_id, ioc_type="ip", value=ip))
        for bot in iocs.get("telegram_bots", []):
            db.add(IOC(analysis_id=analysis_id, ioc_type="telegram_bot", value=bot[:512]))
        db.commit()

        # ── Step 4: AI Analysis (Sprints 39-41) ───────────────────────────
        try:
            ai_result = run_ai_analysis(
                risk_result, manifest_result, dex_result, pkg, app_label
            )
            logger.info("[Pipeline] AI analysis complete.")
        except Exception as e:
            logger.error(f"[Pipeline] AI analysis failed: {e}")
            ai_result = {"executive": "N/A", "technical": "N/A", "recommendations": "N/A", "findings_payload": {}}

        # ── Step 5: Compile Report (Sprint 42) ────────────────────────────
        try:
            report_md = compile_report(
                manifest_result=manifest_result,
                dex_result=dex_result,
                risk_result=risk_result,
                ai_result=ai_result,
                analysis_id=analysis_id,
                sample_sha256=analysis.sample.sha256,
                file_name=analysis.sample.file_name,
            )
            analysis.report_markdown = report_md
            logger.info("[Pipeline] Report compiled.")
        except Exception as e:
            logger.error(f"[Pipeline] Report compilation failed: {e}")

        # ── Finalize ──────────────────────────────────────────────────────
        analysis.status       = "completed"
        analysis.completed_at = datetime.datetime.utcnow()
        db.commit()
        logger.info(f"[Pipeline] Analysis {analysis_id} completed successfully.")

    except Exception as e:
        logger.error(f"[Pipeline] Fatal error for analysis {analysis_id}: {e}")
        try:
            analysis.status = "failed"
            db.commit()
        except Exception:
            pass
    finally:
        db.close()

@app.post("/api/v1/apks", response_model=UploadAPKResponse)
async def upload_apk(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    source_url: Optional[str] = Form(None),
    source_channel: Optional[str] = Form(None),
    suspected_brand: Optional[str] = Form(None),
    complaint_id: Optional[str] = Form(None),
    campaign_tag: Optional[str] = Form(None),
    analysis_profile: Optional[str] = Form("static_only"),
    db: Session = Depends(get_db)
):
    logger.info(f"Received APK upload request. Filename: {file.filename}")
    
    # 1. Validation (Sprint 9)
    # Validate extension
    if not file.filename.lower().endswith(".apk"):
        raise BadRequestException(
            message="Invalid file format",
            details={"allowed_extensions": [".apk"]}
        )
        
    # Read file content into memory for validation and hashing
    file_bytes = await file.read()
    file_size = len(file_bytes)
    
    # Validate size (Max 50MB for MVP)
    MAX_SIZE = 50 * 1024 * 1024
    if file_size > MAX_SIZE:
        raise BadRequestException(
            message="File size exceeds limit",
            details={"max_size_bytes": MAX_SIZE, "uploaded_size_bytes": file_size}
        )
        
    # 2. Hashing (Sprint 10)
    md5 = hashlib.md5(file_bytes).hexdigest()
    sha1 = hashlib.sha1(file_bytes).hexdigest()
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    logger.info(f"Computed hashes. MD5: {md5}, SHA256: {sha256}")
    
    # Get default analyst user (Sprint 6 seeded user)
    default_analyst = db.query(User).filter(User.email == "analyst@bank.com").first()
    submitted_by = default_analyst.id if default_analyst else None
    
    # 3. Duplicate check (Sprint 11)
    existing_sample = db.query(Sample).filter(Sample.sha256 == sha256).first()
    duplicate = False
    
    if existing_sample:
        logger.info(f"Duplicate sample detected. HASH: {sha256}")
        duplicate = True
        sample_id = existing_sample.id
        storage_path = existing_sample.storage_uri
    else:
        # 4. Storage (Sprint 12)
        storage_filename = f"{sha256}.apk"
        storage_path = os.path.join(settings.UPLOAD_DIR, storage_filename).replace("\\", "/")
        try:
            with open(storage_path, "wb") as f:
                f.write(file_bytes)
            logger.info(f"Sample stored successfully at {storage_path}")
        except Exception as e:
            logger.error(f"Failed to write sample to disk: {e}")
            raise APIException(status_code=500, message="Failed to store sample file")
            
        # Create Sample record
        new_sample = Sample(
            sha256=sha256,
            sha1=sha1,
            md5=md5,
            file_name=file.filename,
            file_size_bytes=file_size,
            storage_uri=storage_path
        )
        db.add(new_sample)
        db.commit()
        db.refresh(new_sample)
        sample_id = new_sample.id
        
    # 5. Create Analysis Record (Sprint 8)
    analysis = Analysis(
        sample_id=sample_id,
        submitted_by=submitted_by,
        status="queued",
        analysis_profile=analysis_profile,
        source_url=source_url,
        source_channel=source_channel,
        suspected_brand=suspected_brand
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)
    
    # Trigger background worker tasks
    background_tasks.add_task(run_full_analysis, analysis.id, SessionLocal)
    
    # Build API schemas links
    links = UploadResponseLinks(
        status=f"/api/v1/analyses/{analysis.id}",
        report=f"/api/v1/analyses/{analysis.id}/report"
    )
    
    return UploadAPKResponse(
        analysis_id=analysis.id,
        sample_id=sample_id,
        status=analysis.status,
        sha256=sha256,
        duplicate=duplicate,
        links=links
    )

@app.get("/api/v1/analyses/{analysis_id}")
def get_analysis_status(analysis_id: str, db: Session = Depends(get_db)):
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise NotFoundException(message=f"Analysis ID {analysis_id} not found")
        
    # Fetch user details if present
    # We will build response schema mapper helper or map attributes directly
    # Wait, we need to map to schemas.AnalysisSummaryResponse format. Let's return it directly.
    metadata_dct = None
    if analysis.metadata_rel:
        metadata_dct = {
            "file_name": analysis.sample.file_name,
            "app_label": analysis.metadata_rel.app_label,
            "package_name": analysis.metadata_rel.package_name,
            "version_name": analysis.metadata_rel.version_name,
            "version_code": analysis.metadata_rel.version_code,
            "sha256": analysis.sample.sha256,
            "md5": analysis.sample.md5,
            "sha1": analysis.sample.sha1,
            "file_size_bytes": analysis.sample.file_size_bytes,
            "certificate_sha256": analysis.metadata_rel.certificate_sha256
        }
    else:
        # Fallback to sample metadata
        metadata_dct = {
            "file_name": analysis.sample.file_name,
            "sha256": analysis.sample.sha256,
            "md5": analysis.sample.md5,
            "sha1": analysis.sample.sha1,
            "file_size_bytes": analysis.sample.file_size_bytes
        }
        
    risk_dct = None
    if analysis.risk_score is not None:
        risk_dct = {
            "score": analysis.risk_score,
            "severity": analysis.severity,
            "classification": analysis.classification,
            "confidence": float(analysis.confidence) if analysis.confidence else None,
            "rule_version": analysis.rule_version
        }
        
    summary_dct = {
        "executive": None,
        "top_findings": [f.title for f in analysis.findings] if analysis.findings else []
    }
    
    return {
        "analysis_id": analysis.id,
        "sample_id": analysis.sample_id,
        "status": analysis.status,
        "submitted_at": analysis.created_at,
        "completed_at": analysis.completed_at,
        "apk_metadata": metadata_dct,
        "risk": risk_dct,
        "summary": summary_dct
    }


@app.get("/api/v1/analyses/{analysis_id}/report", response_class=PlainTextResponse)
def get_analysis_report(analysis_id: str, db: Session = Depends(get_db)):
    """Sprint 42: Download the compiled Markdown report for an analysis."""
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise NotFoundException(message=f"Analysis ID {analysis_id} not found")
    if analysis.status != "completed":
        return PlainTextResponse(
            content=f"Analysis {analysis_id} is not yet complete (status: {analysis.status}).",
            status_code=202
        )
    report = getattr(analysis, "report_markdown", None)
    if not report:
        return PlainTextResponse(content="Report not yet generated.", status_code=202)
    return PlainTextResponse(content=report, media_type="text/markdown")


@app.get("/api/v1/analyses/{analysis_id}/findings")
def get_analysis_findings(analysis_id: str, db: Session = Depends(get_db)):
    """Return the structured findings (IOCs, fired rules, scores) for an analysis."""
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise NotFoundException(message=f"Analysis ID {analysis_id} not found")
    return {
        "analysis_id": analysis_id,
        "status": analysis.status,
        "risk_score": analysis.risk_score,
        "severity": analysis.severity,
        "classification": analysis.classification,
        "confidence": float(analysis.confidence) if analysis.confidence else None,
        "fired_rules": [f.title for f in analysis.findings] if analysis.findings else [],
        "iocs": [
            {"type": ioc.ioc_type, "value": ioc.value}
            for ioc in (analysis.iocs if hasattr(analysis, "iocs") else [])
        ],
    }


# ═══════════════════════════════════════════════════════════════════════════
# ITERATION 2: Dynamic Sandbox API Endpoints (Sprints 84-87)
# ═══════════════════════════════════════════════════════════════════════════

def _run_sandbox_pipeline(analysis_id: str, apk_path: str, package_name: str, static_score: int,
                          profile: str, duration: int) -> None:
    """Sprint 84: Background task running the full sandbox orchestration."""
    from src.dynamic_analysis.sandbox_orchestrator import SandboxOrchestrator
    db = SessionLocal()
    try:
        orch = SandboxOrchestrator(
            analysis_id=analysis_id,
            apk_path=apk_path,
            package_name=package_name,
            static_risk_score=static_score,
            avd_mode="mock",
            sandbox_profile=profile,
            run_duration=duration,
            db=db,
        )
        result = orch.run()
        logger.info(f"Sandbox run complete for {analysis_id}: status={result.get('status')}")

        # Update analysis with combined dynamic score
        dynamic_score = result.get("dynamic_score", {})
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if analysis and dynamic_score:
            analysis.risk_score    = dynamic_score.get("combined_total", analysis.risk_score)
            analysis.severity      = dynamic_score.get("severity", analysis.severity)
            analysis.classification = dynamic_score.get("classification", analysis.classification)
        db.commit()
    except Exception as e:
        logger.error(f"Sandbox pipeline error for {analysis_id}: {e}", exc_info=True)
    finally:
        db.close()


@app.post("/api/v1/analyses/{analysis_id}/sandbox")
def trigger_sandbox_run(
    analysis_id: str,
    background_tasks: BackgroundTasks,
    profile: str = "permissive",
    duration: int = 120,
    db: Session = Depends(get_db)
):
    """Sprint 84: Trigger a dynamic sandbox analysis run for an existing analysis."""
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise NotFoundException(message=f"Analysis ID {analysis_id} not found")
    if analysis.status != "completed":
        raise BadRequestException(message="Static analysis must be completed before sandbox run.")

    # Get APK path from sample
    sample = db.query(Sample).filter(Sample.id == analysis.sample_id).first()
    apk_path = sample.storage_uri if sample else ""
    package_name = ""
    if analysis.metadata_rel:
        package_name = analysis.metadata_rel.package_name

    # Create sandbox job record
    job = SandboxJob(
        analysis_id=analysis_id,
        status="queued",
        avd_mode="mock",
        sandbox_profile=profile,
        run_duration_seconds=duration,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    background_tasks.add_task(
        _run_sandbox_pipeline,
        analysis_id, apk_path, package_name,
        analysis.risk_score or 0, profile, duration
    )

    return {
        "message": "Sandbox run queued.",
        "job_id": job.id,
        "analysis_id": analysis_id,
        "profile": profile,
        "duration_seconds": duration,
    }


@app.get("/api/v1/analyses/{analysis_id}/dynamic")
def get_dynamic_results(analysis_id: str, db: Session = Depends(get_db)):
    """Sprint 85: Return structured dynamic findings and network captures."""
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise NotFoundException(message=f"Analysis ID {analysis_id} not found")

    jobs = db.query(SandboxJob).filter(SandboxJob.analysis_id == analysis_id).all()
    if not jobs:
        return {"analysis_id": analysis_id, "sandbox_jobs": [], "message": "No sandbox runs found."}

    latest_job = sorted(jobs, key=lambda j: j.queued_at or datetime.datetime.min, reverse=True)[0]

    findings = db.query(DynamicFinding).filter(DynamicFinding.job_id == latest_job.id).all()
    captures = db.query(NetworkCapture).filter(NetworkCapture.job_id == latest_job.id).all()
    frida_evts = db.query(FridaEvent).filter(FridaEvent.job_id == latest_job.id).all()

    return {
        "analysis_id": analysis_id,
        "job_id": latest_job.id,
        "job_status": latest_job.status,
        "avd_mode": latest_job.avd_mode,
        "sandbox_profile": latest_job.sandbox_profile,
        "run_duration_seconds": latest_job.actual_duration_seconds,
        "dynamic_findings": [
            {
                "source": f.source,
                "category": f.category,
                "title": f.title,
                "severity": f.severity,
                "risk_contribution": f.risk_contribution,
                "raw_evidence": f.raw_evidence,
            }
            for f in findings
        ],
        "network_connections": [
            {
                "proto": nc.proto,
                "hostname": nc.hostname,
                "dst_ip": nc.dst_ip,
                "dst_port": nc.dst_port,
                "url": nc.url,
                "is_suspicious": bool(nc.is_suspicious),
            }
            for nc in captures
        ],
        "frida_events": [
            {
                "hook_name": fe.hook_name,
                "hook_category": fe.hook_category,
                "severity": fe.severity,
                "args": fe.args_json,
            }
            for fe in frida_evts
        ],
    }


@app.get("/api/v1/analyses/{analysis_id}/network-graph")
def get_network_graph(analysis_id: str, db: Session = Depends(get_db)):
    """Sprint 85: Return network connection data for graph visualisation."""
    jobs = db.query(SandboxJob).filter(SandboxJob.analysis_id == analysis_id).all()
    if not jobs:
        return {"nodes": [], "edges": []}

    latest_job = sorted(jobs, key=lambda j: j.queued_at or datetime.datetime.min, reverse=True)[0]
    captures = db.query(NetworkCapture).filter(NetworkCapture.job_id == latest_job.id).all()

    nodes = {}
    edges = []
    device_node = {"id": "device", "label": "Device", "type": "device"}
    nodes["device"] = device_node

    for nc in captures:
        host_id = nc.hostname or nc.dst_ip or "unknown"
        if host_id not in nodes:
            nodes[host_id] = {
                "id": host_id,
                "label": host_id,
                "type": "server",
                "suspicious": bool(nc.is_suspicious),
            }
        edges.append({
            "source": "device",
            "target": host_id,
            "proto": nc.proto,
            "port": nc.dst_port,
            "suspicious": bool(nc.is_suspicious),
        })

    return {"nodes": list(nodes.values()), "edges": edges}
