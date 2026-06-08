from sqlalchemy import Column, String, Integer, DateTime, ForeignKey, Text, Numeric, JSON
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
import uuid
import datetime
from src.database import Base

def generate_uuid():
    return str(uuid.uuid4())

class User(Base):
    __tablename__ = "users"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=True)
    role = Column(String(50), default="analyst")  # viewer, analyst, admin, integration
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Sample(Base):
    __tablename__ = "samples"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    sha256 = Column(String(64), unique=True, nullable=False, index=True)
    sha1 = Column(String(40), nullable=False)
    md5 = Column(String(32), nullable=False)
    file_name = Column(Text, nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    storage_uri = Column(Text, nullable=False)
    first_seen_at = Column(DateTime, default=datetime.datetime.utcnow)
    
    analyses = relationship("Analysis", back_populates="sample")

class Analysis(Base):
    __tablename__ = "analyses"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    sample_id = Column(String(36), ForeignKey("samples.id"), nullable=False)
    submitted_by = Column(String(36), ForeignKey("users.id"), nullable=True)
    status = Column(String(50), default="queued")  # queued, running, completed, failed
    analysis_profile = Column(String(50), default="static_only")  # static_only, full, dynamic_only
    source_url = Column(Text, nullable=True)
    source_channel = Column(String(100), nullable=True)  # WhatsApp, SMS, email, etc.
    suspected_brand = Column(String(255), nullable=True)
    risk_score = Column(Integer, nullable=True)  # 0 to 100
    severity = Column(String(50), nullable=True)  # Low, Suspicious, Medium, High, Critical
    classification = Column(Text, nullable=True)  # primary classification name
    confidence = Column(Numeric(3, 2), nullable=True)  # 0.00 to 1.00
    rule_version = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    
    sample = relationship("Sample", back_populates="analyses")
    metadata_rel = relationship("APKMetadata", uselist=False, back_populates="analysis")
    findings = relationship("Finding", back_populates="analysis")
    iocs = relationship("IOC", back_populates="analysis")
    reports = relationship("Report", back_populates="analysis")
    report_markdown = Column(Text, nullable=True)  # Sprint 42: compiled markdown report

class APKMetadata(Base):
    __tablename__ = "apk_metadata"
    
    analysis_id = Column(String(36), ForeignKey("analyses.id"), primary_key=True)
    package_name = Column(String(255), nullable=False, index=True)
    app_label = Column(String(255), nullable=True)
    version_name = Column(String(100), nullable=True)
    version_code = Column(String(100), nullable=True)
    min_sdk = Column(String(50), nullable=True)
    target_sdk = Column(String(50), nullable=True)
    certificate_sha256 = Column(String(64), nullable=True)
    certificate_subject = Column(Text, nullable=True)
    permissions_json = Column(Text, nullable=True)   # JSON string of permission list
    components_json  = Column(Text, nullable=True)   # JSON string of component list
    
    analysis = relationship("Analysis", back_populates="metadata_rel")

class Finding(Base):
    __tablename__ = "findings"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id = Column(String(36), ForeignKey("analyses.id"), nullable=False)
    module = Column(String(100), nullable=True)   # static, dynamic, TI, GenAI
    category = Column(String(100), nullable=False)  # permission, API, IOC, behavior
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(50), nullable=False)  # Low, Medium, High, Critical
    confidence = Column(Numeric(3, 2), nullable=True)  # 0.00 to 1.00
    risk_contribution = Column(Integer, default=0)
    evidence_json = Column(JSON, nullable=True)
    mitre_json = Column(JSON, nullable=True)
    
    analysis = relationship("Analysis", back_populates="findings")

class IOC(Base):
    __tablename__ = "iocs"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id = Column(String(36), ForeignKey("analyses.id"), nullable=False)
    ioc_type = Column(String(100), nullable=False)  # domain, IP, URL, hash, package, certificate, phone
    value = Column(Text, nullable=False, index=True)
    normalized_value = Column(Text, nullable=True)
    source_module = Column(String(100), nullable=True)
    source_location = Column(Text, nullable=True)
    reputation_status = Column(String(100), default="unknown")  # unknown, benign, suspicious, malicious
    confidence = Column(Numeric(3, 2), nullable=True)
    
    analysis = relationship("Analysis", back_populates="iocs")

class Report(Base):
    __tablename__ = "reports"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id = Column(String(36), ForeignKey("analyses.id"), nullable=False)
    format = Column(String(50), nullable=False)  # markdown, html, pdf, json
    storage_uri = Column(Text, nullable=False)
    generated_at = Column(DateTime, default=datetime.datetime.utcnow)
    
    analysis = relationship("Analysis", back_populates="reports")

class AuditLog(Base):
    __tablename__ = "audit_logs"
    
    id = Column(String(36), primary_key=True, default=generate_uuid)
    actor_id = Column(String(36), nullable=True)  # reference to user.id or system
    action = Column(String(100), nullable=False)  # upload, override, delete, rescore
    object_type = Column(String(100), nullable=False)  # sample, analysis, report, rule
    object_id = Column(String(36), nullable=True)
    details_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


# ─── Iteration 2: Dynamic Sandbox Models (Sprint 46) ─────────────────────────

class SandboxJob(Base):
    """
    Sprint 46: Scheduler queue entry for a dynamic sandbox run.
    Tracks job lifecycle from queued → provisioning → running → completed/failed.
    """
    __tablename__ = "sandbox_jobs"

    id            = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id   = Column(String(36), ForeignKey("analyses.id"), nullable=False)
    status        = Column(String(50), default="queued")   # queued|provisioning|running|completed|failed|timeout
    avd_mode      = Column(String(50), default="mock")     # mock|real
    avd_name      = Column(String(100), nullable=True)     # e.g. Pixel_5_API_33
    sandbox_profile = Column(String(50), default="permissive")  # permissive|conservative
    run_duration_seconds = Column(Integer, default=120)    # target run time
    actual_duration_seconds = Column(Integer, nullable=True)
    queued_at     = Column(DateTime, default=datetime.datetime.utcnow)
    started_at    = Column(DateTime, nullable=True)
    completed_at  = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    logcat_path   = Column(Text, nullable=True)            # path to raw logcat file
    pcap_path     = Column(Text, nullable=True)            # path to raw PCAP file
    screenshot_dir = Column(Text, nullable=True)           # path to screenshots directory
    frida_log_path = Column(Text, nullable=True)           # path to Frida event log

    analysis      = relationship("Analysis", backref="sandbox_jobs")
    dynamic_findings = relationship("DynamicFinding", back_populates="job")
    network_captures = relationship("NetworkCapture", back_populates="job")
    frida_events  = relationship("FridaEvent", back_populates="job")


class DynamicFinding(Base):
    """
    Sprint 79: Normalized dynamic behavior finding from sandbox run.
    """
    __tablename__ = "dynamic_findings"

    id            = Column(String(36), primary_key=True, default=generate_uuid)
    job_id        = Column(String(36), ForeignKey("sandbox_jobs.id"), nullable=False)
    analysis_id   = Column(String(36), ForeignKey("analyses.id"), nullable=False)
    source        = Column(String(50), nullable=False)  # logcat|frida|pcap|screenshot|system
    category      = Column(String(100), nullable=False) # sms_intercept|overlay|dex_drop|subprocess|c2|exfil|sandbox_evasion
    title         = Column(String(255), nullable=False)
    description   = Column(Text, nullable=True)
    severity      = Column(String(50), nullable=False)  # Low|Medium|High|Critical
    timestamp_offset_ms = Column(Integer, nullable=True)  # ms from run start
    raw_evidence  = Column(Text, nullable=True)         # raw log line or packet summary
    risk_contribution = Column(Integer, default=0)

    job           = relationship("SandboxJob", back_populates="dynamic_findings")


class NetworkCapture(Base):
    """
    Sprints 56-59: Structured network connection entry from PCAP analysis.
    """
    __tablename__ = "network_captures"

    id            = Column(String(36), primary_key=True, default=generate_uuid)
    job_id        = Column(String(36), ForeignKey("sandbox_jobs.id"), nullable=False)
    proto         = Column(String(10), nullable=True)   # TCP|UDP|DNS
    src_ip        = Column(String(45), nullable=True)
    dst_ip        = Column(String(45), nullable=True)
    dst_port      = Column(Integer, nullable=True)
    hostname      = Column(String(255), nullable=True)
    url           = Column(Text, nullable=True)
    method        = Column(String(10), nullable=True)   # GET|POST|etc.
    payload_snippet = Column(Text, nullable=True)       # first 512 bytes of cleartext
    country       = Column(String(100), nullable=True)
    asn           = Column(String(100), nullable=True)
    is_suspicious = Column(Integer, default=0)          # 0|1
    timestamp_offset_ms = Column(Integer, nullable=True)

    job           = relationship("SandboxJob", back_populates="network_captures")


class FridaEvent(Base):
    """
    Sprints 61-65: Single Frida hook intercept event.
    """
    __tablename__ = "frida_events"

    id            = Column(String(36), primary_key=True, default=generate_uuid)
    job_id        = Column(String(36), ForeignKey("sandbox_jobs.id"), nullable=False)
    hook_name     = Column(String(255), nullable=False)  # e.g. sendTextMessage
    hook_category = Column(String(100), nullable=False)  # sms|accessibility|clipboard|identity|network
    args_json     = Column(JSON, nullable=True)          # intercepted method arguments
    return_value  = Column(Text, nullable=True)
    severity      = Column(String(50), default="High")
    timestamp_offset_ms = Column(Integer, nullable=True)

    job           = relationship("SandboxJob", back_populates="frida_events")
