from datetime import datetime
from src.schemas import UploadAPKResponse, APKMetadataSchema, AnalysisSummaryResponse

def test_upload_apk_response_serialization():
    payload = {
        "analysis_id": "ANL-1",
        "sample_id": "SMP-1",
        "status": "queued",
        "sha256": "abcdef123",
        "duplicate": False,
        "links": {
            "status": "/api/v1/analyses/ANL-1",
            "report": "/api/v1/analyses/ANL-1/report"
        }
    }
    response = UploadAPKResponse(**payload)
    assert response.analysis_id == "ANL-1"
    assert response.links.status == "/api/v1/analyses/ANL-1"
    
def test_apk_metadata_serialization():
    payload = {
        "file_name": "test.apk",
        "app_label": "Test App",
        "package_name": "com.test",
        "version_name": "1.0",
        "version_code": "1",
        "sha256": "hash256",
        "md5": "md5hash",
        "sha1": "sha1hash",
        "file_size_bytes": 1024,
        "certificate_sha256": "certsha"
    }
    meta = APKMetadataSchema(**payload)
    assert meta.file_name == "test.apk"
    assert meta.file_size_bytes == 1024
