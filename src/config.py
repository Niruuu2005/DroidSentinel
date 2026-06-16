import os
from pydantic import BaseModel, Field
from typing import Optional

# Setup basic env loading from .env if present
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

class Settings(BaseModel):
    # App General Settings
    APP_NAME: str = "DroidSentinel — Banking Fraud APK Triage System"
    DEBUG: bool = True
    
    # DB Settings
    # Defaulting to a local SQLite database in the workspace directory
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///d:/BOI_Cyber_security/boi_cyber_security.db")
    
    # Storage Settings
    UPLOAD_DIR: str = os.getenv("UPLOAD_DIR", "d:/BOI_Cyber_security/secure_samples")
    
    # Security/Auth Settings
    SECRET_KEY: str = os.getenv("SECRET_KEY", "7d4b71-a561-f9792307b543-c8f3bdb1-6b7d")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    
    # GenAI Settings
    GEMINI_API_KEY: Optional[str] = os.getenv("GEMINI_API_KEY", "")
    
    # Static rules config path
    RULES_FILE_PATH: str = os.getenv("RULES_FILE_PATH", "d:/BOI_Cyber_security/src/scoring/rules.json")

# Instantiate settings
settings = Settings()

# Ensure directories exist
os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
