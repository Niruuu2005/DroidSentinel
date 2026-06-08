from sqlalchemy.orm import Session
from src.database import engine, SessionLocal, get_db

def test_database_engine():
    assert engine is not None
    db = SessionLocal()
    assert isinstance(db, Session)
    db.close()

def test_get_db_generator():
    db_gen = get_db()
    db = next(db_gen)
    assert isinstance(db, Session)
    # Tear down by calling next or close
    try:
        next(db_gen)
    except StopIteration:
        pass
