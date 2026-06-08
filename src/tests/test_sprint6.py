import os
from src.init_db import init_db
from src.database import SessionLocal, settings
from src.models import User

def test_init_db_creates_and_seeds():
    # Clean up existing database if any to test fresh creation
    db_file = settings.DATABASE_URL.replace("sqlite:///", "")
    if os.path.exists(db_file):
        try:
            os.remove(db_file)
        except Exception:
            pass
            
    # Run DB init
    init_db()
    
    # Verify DB file exists
    assert os.path.exists(db_file), f"Database file {db_file} should have been created"
    
    # Verify default user is seeded
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == "analyst@bank.com").first()
        assert user is not None, "Default analyst user should exist"
        assert user.name == "Default Analyst"
        assert user.role == "analyst"
    finally:
        db.close()
