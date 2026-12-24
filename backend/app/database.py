from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, declarative_base

SQLALCHEMY_DATABASE_URL = "sqlite:///./aegis.db"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def ensure_schema_migrations():
    """Apply additive column migrations safely on existing SQLite databases."""
    migrations = [
        ("tenants", "auto_patch_policy", "ALTER TABLE tenants ADD COLUMN auto_patch_policy VARCHAR(32) DEFAULT 'manual'"),
        ("endpoints", "inventory_hash", "ALTER TABLE endpoints ADD COLUMN inventory_hash VARCHAR(64)"),
        ("endpoints", "reboot_required", "ALTER TABLE endpoints ADD COLUMN reboot_required BOOLEAN DEFAULT 0"),
        ("endpoints", "os_pretty", "ALTER TABLE endpoints ADD COLUMN os_pretty VARCHAR(120)"),
        ("endpoints", "os_release", "ALTER TABLE endpoints ADD COLUMN os_release VARCHAR(32)"),
        ("endpoints", "cpu_model", "ALTER TABLE endpoints ADD COLUMN cpu_model VARCHAR(120)"),
        ("endpoints", "ram_mb", "ALTER TABLE endpoints ADD COLUMN ram_mb INTEGER"),
        ("endpoints", "gpu_model", "ALTER TABLE endpoints ADD COLUMN gpu_model VARCHAR(120)"),
        ("endpoints", "machine_id", "ALTER TABLE endpoints ADD COLUMN machine_id VARCHAR(64)"),
        ("endpoints", "eol_date", "ALTER TABLE endpoints ADD COLUMN eol_date VARCHAR(32)"),
        ("endpoints", "eol_status", "ALTER TABLE endpoints ADD COLUMN eol_status VARCHAR(32)"),
        ("vulnerabilities", "endpoint_id", "ALTER TABLE vulnerabilities ADD COLUMN endpoint_id VARCHAR(64)"),
        ("vulnerabilities", "source", "ALTER TABLE vulnerabilities ADD COLUMN source VARCHAR(20) DEFAULT 'seed'"),
        ("patch_jobs", "scheduled_for", "ALTER TABLE patch_jobs ADD COLUMN scheduled_for VARCHAR(64)"),
    ]
    with engine.begin() as conn:
        for table, column, ddl in migrations:
            cols = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            if column not in cols:
                conn.execute(text(ddl))

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
