from sqlalchemy import Column, String, Integer, Boolean, ForeignKey, DateTime, Text
from datetime import datetime, timezone
from .database import Base

class Tenant(Base):
    __tablename__ = "tenants"
    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    sector = Column(String(120), nullable=False)
    maintenance_window = Column(String(100), default="Sexta-feira, 21:00 - 23:00")
    auto_reboot_allowed = Column(Boolean, default=False)
    auto_patch_policy = Column(String(32), default="manual")

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(150), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(32), default="tenant_admin")
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=True)
    totp_secret = Column(String(64), nullable=True)
    mfa_enabled = Column(Boolean, default=False)

class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=False)
    ring = Column(String(32), default="Production")
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False)

class EndpointAsset(Base):
    __tablename__ = "endpoints"
    id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), index=True, nullable=False)
    hostname = Column(String(120), nullable=False)
    os = Column(String(80), nullable=False)
    ip_address = Column(String(45), nullable=False)
    status = Column(String(20), default="online")
    ring = Column(String(32), default="Production")
    agent_key_hash = Column(String(64), nullable=True)
    inventory_hash = Column(String(64), nullable=True)
    reboot_required = Column(Boolean, default=False)
    os_pretty = Column(String(120), nullable=True)
    os_release = Column(String(32), nullable=True)
    cpu_model = Column(String(120), nullable=True)
    ram_mb = Column(Integer, nullable=True)
    gpu_model = Column(String(120), nullable=True)
    machine_id = Column(String(64), nullable=True)
    eol_date = Column(String(32), nullable=True)
    eol_status = Column(String(32), nullable=True)
    last_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class VulnerabilityItem(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(32), index=True, nullable=False)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), index=True, nullable=False)
    endpoint_id = Column(String(64), ForeignKey("endpoints.id"), index=True, nullable=True)
    hostname = Column(String(120), nullable=False)
    package_name = Column(String(120), nullable=False)
    current_version = Column(String(64), nullable=False)
    fixed_version = Column(String(64), nullable=False)
    severity = Column(String(20), nullable=False)
    is_kev = Column(Boolean, default=False)
    status = Column(String(20), default="open")
    source = Column(String(20), default="seed")

class InstalledPackage(Base):
    __tablename__ = "installed_packages"
    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(String(64), ForeignKey("endpoints.id"), index=True, nullable=False)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), index=True, nullable=False)
    ecosystem = Column(String(32), nullable=False)
    package_name = Column(String(120), index=True, nullable=False)
    version = Column(String(64), nullable=False)
    architecture = Column(String(32), default="amd64")
    collected_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class CveCache(Base):
    __tablename__ = "cve_cache"
    cache_key = Column(String(256), primary_key=True)
    ecosystem = Column(String(32), nullable=False)
    package_name = Column(String(120), nullable=False)
    version = Column(String(64), nullable=False)
    vulns_json = Column(Text, nullable=False)
    fetched_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class KevCache(Base):
    __tablename__ = "kev_cache"
    cve_id = Column(String(32), primary_key=True)
    fetched_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class EolCache(Base):
    __tablename__ = "eol_cache"
    cache_key = Column(String(64), primary_key=True)
    eol_date = Column(String(32), nullable=True)
    eol_status = Column(String(32), nullable=False)
    fetched_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class PatchJob(Base):
    __tablename__ = "patch_jobs"
    id = Column(String(64), primary_key=True, index=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), index=True, nullable=False)
    endpoint_id = Column(String(64), ForeignKey("endpoints.id"), index=True, nullable=False)
    cve_id = Column(String(32), index=True, nullable=False)
    package_name = Column(String(120), nullable=False)
    action = Column(String(32), default="apt_upgrade_pkg", nullable=False)
    status = Column(String(20), default="pending", index=True)
    nonce = Column(String(64), unique=True, nullable=False)
    signature = Column(String(64), nullable=False)
    expires_at = Column(String(64), nullable=False)
    scheduled_for = Column(String(64), nullable=True)
    force_now = Column(Boolean, default=False)
    exit_code = Column(Integer, nullable=True)
    installed_version = Column(String(64), nullable=True)
    reboot_required = Column(Boolean, default=False)
    output_summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(String(64), index=True, nullable=True)
    actor_id = Column(String(150), nullable=False)
    action = Column(String(64), index=True, nullable=False)
    target_id = Column(String(120), nullable=False)
    legal_basis = Column(String(64), nullable=False)
    details = Column(Text, default="{}")
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), unique=True, nullable=False)
    created_at = Column(String(64), nullable=False)
