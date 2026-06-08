import os
import io
import hashlib
from fastapi.testclient import TestClient
from src.main import app
from src.database import settings, SessionLocal
from src.models import Sample, Analysis, User

client = TestClient(app)

def setup_module(module):
    # Ensure database is clean
    from src.database import Base, engine
    from src.init_db import init_db
    Base.metadata.drop_all(bind=engine)
    init_db()
    
    # Clean up mock file from disk if exists
    mock_file_content = b"PK\x03\x04MockAPKContentSignatureHere"
    sha256 = hashlib.sha256(mock_file_content).hexdigest()
    expected_storage_path = os.path.join(settings.UPLOAD_DIR, f"{sha256}.apk").replace("\\", "/")
    if os.path.exists(expected_storage_path):
        os.remove(expected_storage_path)

def test_upload_benign_mock_apk():
    # 1. Prepare a mock APK file (valid APK extension)
    mock_file_content = b"PK\x03\x04MockAPKContentSignatureHere"
    mock_file_name = "test_sprint8.apk"
    
    # Compute client-side hashes to verify later
    sha256 = hashlib.sha256(mock_file_content).hexdigest()
    md5 = hashlib.md5(mock_file_content).hexdigest()
    
    # 2. Upload APK
    response = client.post(
        "/api/v1/apks",
        files={"file": (mock_file_name, mock_file_content, "application/octet-stream")},
        data={"suspected_brand": "MockBank"}
    )
    
    # 3. Verify Sprint 8 (Upload succeeded, analysis ID returned)
    assert response.status_code == 200
    json_data = response.json()
    assert "analysis_id" in json_data
    assert "sample_id" in json_data
    assert json_data["status"] == "queued"
    assert json_data["sha256"] == sha256
    assert json_data["duplicate"] is False
    assert json_data["links"]["status"] == f"/api/v1/analyses/{json_data['analysis_id']}"
    
    # 4. Verify Sprint 12 (Sample stored inside secure upload directory)
    expected_storage_path = os.path.join(settings.UPLOAD_DIR, f"{sha256}.apk").replace("\\", "/")
    assert os.path.exists(expected_storage_path), "File should be stored in secure upload directory"
    
    # 5. Verify Sprint 11 (Duplicate check works)
    # Upload same content again
    response_dup = client.post(
        "/api/v1/apks",
        files={"file": ("another_name.apk", mock_file_content, "application/octet-stream")}
    )
    assert response_dup.status_code == 200
    json_dup = response_dup.json()
    assert json_dup["duplicate"] is True
    assert json_dup["sha256"] == sha256
    assert json_dup["sample_id"] == json_data["sample_id"]

def test_upload_validation_extension():
    # 1. Sprint 9 validation: Non-APK extension should be rejected
    response = client.post(
        "/api/v1/apks",
        files={"file": ("malicious.exe", b"malware content", "application/octet-stream")}
    )
    assert response.status_code == 400
    json_data = response.json()
    assert json_data["status"] == "error"
    assert "Invalid file format" in json_data["message"]

def test_upload_validation_size():
    # 2. Sprint 9 validation: Large files should be rejected
    # Create mock stream exceeding max size (50MB + 1)
    huge_content = b"\x00" * (50 * 1024 * 1024 + 1)
    response = client.post(
        "/api/v1/apks",
        files={"file": ("huge.apk", huge_content, "application/octet-stream")}
    )
    assert response.status_code == 400
    json_data = response.json()
    assert json_data["status"] == "error"
    assert "File size exceeds limit" in json_data["message"]
