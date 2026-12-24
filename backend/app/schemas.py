from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    totp_code: Optional[str] = Field(default=None, max_length=6)

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    tenant_id: Optional[str]

class EnrollmentTokenCreate(BaseModel):
    tenant_id: str = Field(min_length=2, max_length=64)
    ring: str = Field(default="Production", pattern="^(Pilot \\(Canary\\)|Production)$")

class AgentEnrollRequest(BaseModel):
    enrollment_token: str = Field(min_length=16, max_length=128)
    hostname: str = Field(min_length=1, max_length=120)
    os: str = Field(min_length=2, max_length=80)
    ip_address: str = Field(min_length=7, max_length=45)

class AgentHeartbeatRequest(BaseModel):
    os: str = Field(min_length=2, max_length=80)
    ip_address: str = Field(min_length=7, max_length=45)
    os_pretty: Optional[str] = Field(default=None, max_length=120)
    os_release: Optional[str] = Field(default=None, max_length=32)
    cpu_model: Optional[str] = Field(default=None, max_length=120)
    ram_mb: Optional[int] = Field(default=None, ge=0)
    gpu_model: Optional[str] = Field(default=None, max_length=120)
    machine_id: Optional[str] = Field(default=None, max_length=64)

class EndpointResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    hostname: str
    os: str
    ip_address: str
    status: str
    ring: str
    inventory_hash: Optional[str] = None
    reboot_required: bool = False
    os_pretty: Optional[str] = None
    os_release: Optional[str] = None
    cpu_model: Optional[str] = None
    ram_mb: Optional[int] = None
    gpu_model: Optional[str] = None
    machine_id: Optional[str] = None
    eol_date: Optional[str] = None
    eol_status: Optional[str] = None
    last_seen: Optional[datetime] = None

class PackageItemIn(BaseModel):
    ecosystem: str = Field(min_length=2, max_length=32, pattern=r"^(Debian|Ubuntu|Alpine|Winget|Windows)$")
    package_name: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=64)
    architecture: str = Field(default="amd64", min_length=1, max_length=32)

class AgentInventoryRequest(BaseModel):
    inventory_hash: str = Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")
    packages: list[PackageItemIn] = Field(max_length=5000)

class InstalledPackageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    endpoint_id: str
    ecosystem: str
    package_name: str
    version: str
    architecture: str
    collected_at: datetime

class VulnerabilityResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cve_id: str
    tenant_id: str
    endpoint_id: Optional[str] = None
    hostname: str
    package_name: str
    current_version: str
    fixed_version: str
    severity: str
    is_kev: bool
    status: str
    source: str = "seed"

class PatchTriggerRequest(BaseModel):
    force_now: bool = False
    scheduled_for: Optional[str] = Field(default=None, max_length=64)

class AgentJobResultRequest(BaseModel):
    exit_code: int
    installed_version: str = Field(default="", max_length=64)
    reboot_required: bool = False
    output_summary: str = Field(default="", max_length=1000)

class PatchJobResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    endpoint_id: str
    cve_id: str
    package_name: str
    action: str
    status: str
    scheduled_for: Optional[str] = None
    force_now: bool
    exit_code: Optional[int] = None
    installed_version: Optional[str] = None
    reboot_required: bool = False
    output_summary: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: Optional[str] = None
    actor_id: str
    action: str
    target_id: str
    legal_basis: str
    details: str
    prev_hash: str
    entry_hash: str
    created_at: str

class AuditVerifyResponse(BaseModel):
    valid: bool
    checked_entries: int
    broken_at_id: Optional[int] = None

class MfaConfirmRequest(BaseModel):
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")

class TenantPolicyUpdate(BaseModel):
    auto_patch_policy: str = Field(pattern=r"^(manual|kev_only|critical_kev)$")

class BulkPatchRequest(BaseModel):
    endpoint_ids: list[str] = Field(min_length=1, max_length=100)
    force_now: bool = True
