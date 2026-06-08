import os
from src.config import settings

def test_settings_initialization():
    assert settings.APP_NAME == "Generative AI APK Risk Analysis Platform"
    assert settings.DATABASE_URL.startswith("sqlite:///") or settings.DATABASE_URL.startswith("postgresql://")
    assert settings.UPLOAD_DIR == "d:/BOI_Cyber_security/secure_samples"
    assert os.path.exists(settings.UPLOAD_DIR), "Upload folder should be created"
