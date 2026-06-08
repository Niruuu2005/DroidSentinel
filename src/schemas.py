from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from datetime import datetime

class APIResponse(BaseModel):
    status: str
    message: str
    details: Optional[Any] = None

class UploadResponseLinks(BaseModel):
    status: str
    report: str

class UploadAPKResponse(BaseModel):
    analysis_id: str
    sample_id: str
    status: str
    sha256: str
    duplicate: bool
    links: UploadResponseLinks

class APKMetadataSchema(BaseModel):
    file_name: str
    app_label: Optional[str] = None
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    sha256: str
    md5: str
    sha1: str
    file_size_bytes: int
    certificate_sha256: Optional[str] = None
    
    model_config = {
        "from_attributes": True
    }

class RiskSchema(BaseModel):
    score: Optional[int] = None
    severity: Optional[str] = None
    classification: Optional[str] = None
    confidence: Optional[float] = None
    rule_version: Optional[str] = None
    
    model_config = {
        "from_attributes": True
    }

class SummarySchema(BaseModel):
    executive: Optional[str] = None
    top_findings: List[str] = []

class AnalysisSummaryResponse(BaseModel):
    analysis_id: str
    sample_id: str
    status: str
    submitted_at: datetime
    completed_at: Optional[datetime] = None
    apk_metadata: Optional[APKMetadataSchema] = None
    risk: Optional[RiskSchema] = None
    summary: Optional[SummarySchema] = None
    
    model_config = {
        "from_attributes": True
    }

class EvidenceSchema(BaseModel):
    type: str
    location: str
    value: str

class MitreSchema(BaseModel):
    technique_id: str
    technique_name: str

class FindingSchema(BaseModel):
    finding_id: str
    analysis_id: str
    module: str
    category: str
    title: str
    description: Optional[str] = None
    severity: str
    confidence: Optional[float] = None
    risk_contribution: int = 0
    evidence: List[Dict[str, Any]] = []
    mitre_mobile: List[Dict[str, Any]] = []
    created_at: Optional[datetime] = None
    
    model_config = {
        "from_attributes": True
    }

class IOCReputationSchema(BaseModel):
    status: str = "unknown"
    source: str = "not_enriched"
    checked_at: Optional[datetime] = None

class IOCSchema(BaseModel):
    ioc_id: str
    analysis_id: str
    type: str
    value: str
    normalized_value: str
    source_module: str
    source_location: Optional[str] = None
    reputation: IOCReputationSchema = Field(default_factory=IOCReputationSchema)
    tags: List[str] = []
    
    model_config = {
        "from_attributes": True
    }
