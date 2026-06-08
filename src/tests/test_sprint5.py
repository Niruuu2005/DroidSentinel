from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from src.database import Base
from src.models import User, Sample, Analysis, APKMetadata, Finding, IOC, Report, AuditLog

def test_create_and_query_tables():
    # Use in-memory SQLite for testing models
    test_engine = create_engine("sqlite:///:memory:")
    Session = sessionmaker(bind=test_engine)
    
    # Create all tables
    Base.metadata.create_all(test_engine)
    
    db = Session()
    try:
        # 1. Insert a test user
        user = User(email="test_analyst@bank.com", name="Test Analyst", role="analyst")
        db.add(user)
        db.commit()
        db.refresh(user)
        assert user.id is not None
        assert user.email == "test_analyst@bank.com"
        
        # 2. Insert a sample
        sample = Sample(
            sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            sha1="da39a3ee5e6b4b0d3255bfef95601890afd80709",
            md5="d41d8cd98f00b204e9800998ecf8427e",
            file_name="empty.apk",
            file_size_bytes=0,
            storage_uri="secure_samples/empty.apk"
        )
        db.add(sample)
        db.commit()
        db.refresh(sample)
        assert sample.id is not None
        
        # 3. Create analysis
        analysis = Analysis(
            sample_id=sample.id,
            submitted_by=user.id,
            status="completed",
            risk_score=10,
            severity="Low"
        )
        db.add(analysis)
        db.commit()
        db.refresh(analysis)
        assert analysis.id is not None
        assert analysis.sample_id == sample.id
        
        # Verify relationship works
        assert len(sample.analyses) == 1
        assert sample.analyses[0].id == analysis.id
        
    finally:
        db.close()
        Base.metadata.drop_all(test_engine)
