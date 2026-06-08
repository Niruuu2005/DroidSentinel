from src.database import engine, Base, SessionLocal
from src.models import User
from src.utils.logging import logger

def init_db():
    logger.info("Initializing database and creating tables...")
    try:
        # Create all tables defined in models.py
        Base.metadata.create_all(bind=engine)
        logger.info("Database tables created successfully.")
        
        # Seed default user if not exists
        db = SessionLocal()
        try:
            default_email = "analyst@bank.com"
            existing_user = db.query(User).filter(User.email == default_email).first()
            if not existing_user:
                logger.info("Seeding default analyst user...")
                default_user = User(
                    email=default_email,
                    name="Default Analyst",
                    role="analyst"
                )
                db.add(default_user)
                db.commit()
                logger.info(f"Default user seeded with email: {default_email} and ID: {default_user.id}")
            else:
                logger.info(f"Default analyst user already exists: {default_email}")
        finally:
            db.close()
    except Exception as e:
        logger.error(f"Error during database initialization: {e}")
        raise e

if __name__ == "__main__":
    init_db()
