from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from app.core.config import get_settings


settings = get_settings()
db_url = settings.sqlalchemy_database_url

if not db_url.startswith("mysql"):
    raise RuntimeError(
        f"Invalid database URL '{db_url}'. CyberShield AI must connect exclusively to MySQL (cybershield_db)."
    )

engine = create_engine(
    db_url,
    pool_pre_ping=True,
    pool_recycle=1800,
    pool_size=10,
    max_overflow=20,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
