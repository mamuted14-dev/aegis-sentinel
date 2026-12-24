import os
import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import hmac
import io
import json
import re
import secrets
import shlex
import uuid
import qrcode
import qrcode.image.svg
from datetime import datetime, timedelta, timezone
from typing import Optional
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Query, Header, BackgroundTasks, Body, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy.orm import Session
from .database import Base, engine, get_db, SessionLocal, ensure_schema_migrations
from .models import (
    Tenant,
    User,
    EnrollmentToken,
    EndpointAsset,
    VulnerabilityItem,
    InstalledPackage,
    PatchJob,
    AuditLog,
)
from .schemas import (
    LoginRequest,
    TokenResponse,
    EnrollmentTokenCreate,
    AgentEnrollRequest,
    AgentHeartbeatRequest,
    EndpointResponse,
    AgentInventoryRequest,
    InstalledPackageResponse,
    VulnerabilityResponse,
    PatchTriggerRequest,
    AgentJobResultRequest,
    PatchJobResponse,
    AuditLogResponse,
    AuditVerifyResponse,
    MfaConfirmRequest,
    TenantPolicyUpdate,
    BulkPatchRequest,
)
from .cve_engine import correlate_endpoint_packages, refresh_endpoint_eol
from .security import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    enforce_tenant_scope,
    verify_totp_code,
    generate_totp_secret,
)

load_dotenv()

Base.metadata.create_all(bind=engine)
ensure_schema_migrations()

def _promote_scheduled_jobs() -> None:
    """Promote scheduled patch jobs whose UTC timestamp is due (non-blocking thread)."""
    db = SessionLocal()
    try:
        now_utc = datetime.now(timezone.utc)
        due_jobs = db.query(PatchJob).filter(PatchJob.status == "scheduled").all()
        promoted = 0
        for job in due_jobs:
            if not job.scheduled_for:
                continue
            try:
                sched_dt = datetime.fromisoformat(job.scheduled_for.replace("Z", "+00:00"))
                if sched_dt.tzinfo is None:
                    sched_dt = sched_dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if sched_dt <= now_utc:
                updated = (
                    db.query(PatchJob)
                    .filter(PatchJob.id == job.id, PatchJob.status == "scheduled")
                    .update({"status": "pending"}, synchronize_session=False)
                )
                if updated == 1:
                    promoted += 1
        if promoted:
            db.commit()
    finally:
        db.close()


async def _scheduler_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(_promote_scheduled_jobs)
        except Exception:
            pass
        await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = asyncio.create_task(_scheduler_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Aegis Guard API", version="0.10.0", lifespan=lifespan)

allowed_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Agent-Id", "X-Agent-Key"],
)

def sha256_hex(raw_value: str) -> str:
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    tenant_id: Optional[str],
    actor_id: str,
    action: str,
    target_id: str,
    legal_basis: str,
    details_dict: Optional[dict] = None,
) -> AuditLog:
    """Append an immutable, SHA-256 hash-chained audit record (NIS2/GDPR 180d)."""
    last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last.entry_hash if last else "0" * 64
    created_at = datetime.now(timezone.utc).isoformat()
    details = json.dumps(details_dict or {}, sort_keys=True, ensure_ascii=False)
    canonical = f"{prev_hash}|{tenant_id or ''}|{actor_id}|{action}|{target_id}|{legal_basis}|{details}|{created_at}"
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_id=actor_id,
        action=action,
        target_id=target_id,
        legal_basis=legal_basis,
        details=details,
        prev_hash=prev_hash,
        entry_hash=sha256_hex(canonical),
        created_at=created_at,
    )
    db.add(entry)
    return entry

def seed_initial_data():
    db = SessionLocal()
    try:
        if db.query(Tenant).count() > 0:
            return

        t_alfa = Tenant(
            id="tenant-alfa",
            name="Example Tenant",
            sector="Healthcare (NIS2 / GDPR)",
            maintenance_window="Friday, 21:00 - 23:00",
            auto_reboot_allowed=False,
        )
        db.add(t_alfa)

        msp_email = os.getenv("SEED_MSP_ADMIN_EMAIL", "admin@example.com")
        msp_password = os.getenv("SEED_MSP_ADMIN_PASSWORD")
        tenant_email = os.getenv("SEED_TENANT_ADMIN_EMAIL", "manager@example.com")
        tenant_password = os.getenv("SEED_TENANT_ADMIN_PASSWORD")

        users_to_add = []
        if msp_password:
            users_to_add.append(
                User(
                    email=msp_email,
                    hashed_password=hash_password(msp_password),
                    role="msp_superadmin",
                    tenant_id=None,
                    mfa_enabled=False,
                )
            )
        if tenant_password:
            users_to_add.append(
                User(
                    email=tenant_email,
                    hashed_password=hash_password(tenant_password),
                    role="tenant_admin",
                    tenant_id="tenant-alfa",
                    mfa_enabled=False,
                )
            )
        if users_to_add:
            db.add_all(users_to_add)
        db.commit()
    finally:
        db.close()

seed_initial_data()

@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "aegis-guard-api", "version": "0.10.0"}

@app.post("/api/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Email ou palavra-passe incorretos")

    if user.mfa_enabled:
        if not payload.totp_code or not verify_totp_code(user.totp_secret, payload.totp_code):
            raise HTTPException(status_code=401, detail="Código MFA (2FA) inválido ou em falta")

    token = create_access_token(
        {"sub": user.email, "role": user.role, "tenant_id": user.tenant_id}
    )
    record_audit_event(
        db,
        user.tenant_id,
        user.email,
        "AUTH_LOGIN",
        user.email,
        "NIS2_ACCESS_CONTROL",
        {"role": user.role},
    )
    db.commit()
    return TokenResponse(
        access_token=token, role=user.role, tenant_id=user.tenant_id
    )


@app.post("/api/auth/mfa/setup")
def mfa_setup(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    secret = generate_totp_secret()
    current_user.totp_secret = secret
    db.commit()
    otpauth_uri = f"otpauth://totp/AegisGuard:{current_user.email}?secret={secret}&issuer=AegisGuard"
    img = qrcode.make(otpauth_uri, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return {
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "qr_data_uri": f"data:image/svg+xml;base64,{qr_b64}",
        "mfa_enabled": current_user.mfa_enabled,
    }


@app.post("/api/auth/mfa/confirm")
def mfa_confirm(
    payload: MfaConfirmRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user.totp_secret or not verify_totp_code(current_user.totp_secret, payload.totp_code):
        raise HTTPException(status_code=400, detail="Código TOTP inválido")
    current_user.mfa_enabled = True
    record_audit_event(
        db,
        current_user.tenant_id,
        current_user.email,
        "AUTH_MFA_ENABLED",
        current_user.email,
        "NIS2_ACCESS_CONTROL",
        {"role": current_user.role},
    )
    db.commit()
    return {"message": "MFA (2FA) ativado com sucesso", "mfa_enabled": True}

@app.get("/api/tenants")
def list_tenants(
    current_user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    if current_user.role == "msp_superadmin":
        return db.query(Tenant).all()
    return db.query(Tenant).filter(Tenant.id == current_user.tenant_id).all()


@app.patch("/api/tenants/{tenant_id}/policy")
def update_tenant_policy(
    tenant_id: str,
    payload: TenantPolicyUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    enforce_tenant_scope(current_user, tenant_id)
    tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant inexistente")
    tenant.auto_patch_policy = payload.auto_patch_policy
    record_audit_event(
        db,
        tenant_id,
        current_user.email,
        "TENANT_POLICY_UPDATE",
        tenant_id,
        "NIS2_PATCH_REMEDIATION",
        {"auto_patch_policy": payload.auto_patch_policy},
    )
    db.commit()
    return {"tenant_id": tenant.id, "auto_patch_policy": tenant.auto_patch_policy}


@app.post("/api/endpoints/bulk-patch")
def bulk_patch_endpoints(
    payload: BulkPatchRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now_utc = datetime.now(timezone.utc)
    expires_at = (now_utc + timedelta(minutes=10)).isoformat()
    queued_jobs = 0
    skipped = 0

    for ep_id in payload.endpoint_ids:
        ep = db.query(EndpointAsset).filter(EndpointAsset.id == ep_id).first()
        if not ep:
            skipped += 1
            continue
        enforce_tenant_scope(current_user, ep.tenant_id)
        if not ep.agent_key_hash:
            skipped += 1
            continue

        open_cves = (
            db.query(VulnerabilityItem)
            .filter(VulnerabilityItem.endpoint_id == ep.id, VulnerabilityItem.status == "open")
            .all()
        )
        seen_pkgs: set[str] = set()
        for cve in open_cves:
            if cve.fixed_version.startswith("Sem correção"):
                skipped += 1
                continue
            pkg_name = _extract_debian_package(cve.package_name)
            if pkg_name in seen_pkgs:
                cve.status = "patching"
                continue
            seen_pkgs.add(pkg_name)

            job_id = f"job-{uuid.uuid4().hex[:10]}"
            nonce = secrets.token_hex(16)
            action = "apt_upgrade_pkg"
            sig = _sign_patch_job(ep.agent_key_hash, ep.id, job_id, action, pkg_name, nonce, expires_at)
            db.add(
                PatchJob(
                    id=job_id,
                    tenant_id=ep.tenant_id,
                    endpoint_id=ep.id,
                    cve_id=cve.cve_id,
                    package_name=pkg_name,
                    action=action,
                    status="pending",
                    nonce=nonce,
                    signature=sig,
                    expires_at=expires_at,
                    force_now=payload.force_now,
                )
            )
            cve.status = "patching"
            queued_jobs += 1

        record_audit_event(
            db,
            ep.tenant_id,
            current_user.email,
            "BULK_PATCH_TRIGGERED",
            ep.id,
            "NIS2_PATCH_REMEDIATION",
            {"queued_packages": len(seen_pkgs)},
        )

    db.commit()
    return {
        "queued_jobs": queued_jobs,
        "skipped": skipped,
        "message": f"{queued_jobs} atualizações assinadas enviadas para a fila do agente",
    }

@app.get("/api/endpoints", response_model=list[EndpointResponse])
def list_endpoints(
    tenant_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scoped_tenant = enforce_tenant_scope(current_user, tenant_id)
    query = db.query(EndpointAsset)
    if scoped_tenant:
        query = query.filter(EndpointAsset.tenant_id == scoped_tenant)
    return query.all()

@app.get("/api/cves", response_model=list[VulnerabilityResponse])
def list_cves(
    tenant_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scoped_tenant = enforce_tenant_scope(current_user, tenant_id)
    query = db.query(VulnerabilityItem)
    if scoped_tenant:
        query = query.filter(VulnerabilityItem.tenant_id == scoped_tenant)
    return query.all()

DEBIAN_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")


def _extract_debian_package(raw_name: str) -> str:
    pkg = re.sub(r"\s+\((debian|ubuntu|apt)\)$", "", raw_name.strip(), flags=re.IGNORECASE)
    if not DEBIAN_PKG_RE.match(pkg):
        raise HTTPException(status_code=400, detail="Nome de pacote inválido para execução segura")
    return pkg


def _sign_patch_job(
    agent_key_hash: str,
    endpoint_id: str,
    job_id: str,
    action: str,
    package_name: str,
    nonce: str,
    expires_at: str,
) -> str:
    canonical = f"{endpoint_id}|{job_id}|{action}|{package_name}|{nonce}|{expires_at}"
    return hmac.new(
        agent_key_hash.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@app.post("/api/cves/{cve_id}/patch")
def trigger_patch(
    cve_id: str,
    payload: Optional[PatchTriggerRequest] = Body(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cve = db.query(VulnerabilityItem).filter(VulnerabilityItem.cve_id == cve_id).first()
    if not cve:
        raise HTTPException(status_code=404, detail="CVE não encontrado")

    enforce_tenant_scope(current_user, cve.tenant_id)

    if not cve.endpoint_id:
        cve.status = "verified"
        db.commit()
        return {"message": f"Patch demo verificado para {cve.cve_id}", "status": cve.status}

    ep = db.query(EndpointAsset).filter(EndpointAsset.id == cve.endpoint_id).first()
    if not ep or not ep.agent_key_hash:
        raise HTTPException(status_code=400, detail="Equipamento sem agente ativo registado")

    pkg_name = _extract_debian_package(cve.package_name)
    force_now = bool(payload.force_now) if payload else False
    scheduled_for_iso: Optional[str] = None
    now_utc = datetime.now(timezone.utc)

    if payload and payload.scheduled_for:
        try:
            sched_dt = datetime.fromisoformat(payload.scheduled_for.replace("Z", "+00:00"))
            if sched_dt.tzinfo is None:
                sched_dt = sched_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(status_code=400, detail="Formato de data/hora inválido (use ISO-8601)")
        scheduled_for_iso = sched_dt.astimezone(timezone.utc).isoformat()
        immediate = sched_dt <= now_utc
        expires_at = (sched_dt.astimezone(timezone.utc) + timedelta(minutes=10)).isoformat()
    else:
        immediate = force_now or ep.ring == "Pilot (Canary)" or cve.is_kev
        expires_at = (now_utc + timedelta(minutes=10)).isoformat()

    job_id = f"job-{uuid.uuid4().hex[:10]}"
    nonce = secrets.token_hex(16)
    action = "apt_upgrade_pkg"
    signature = _sign_patch_job(ep.agent_key_hash, ep.id, job_id, action, pkg_name, nonce, expires_at)

    job = PatchJob(
        id=job_id,
        tenant_id=ep.tenant_id,
        endpoint_id=ep.id,
        cve_id=cve.cve_id,
        package_name=pkg_name,
        action=action,
        status="pending" if immediate else "scheduled",
        nonce=nonce,
        signature=signature,
        expires_at=expires_at,
        scheduled_for=scheduled_for_iso,
        force_now=immediate,
    )
    cve.status = "patching" if immediate else "open"
    db.add(job)
    record_audit_event(
        db,
        ep.tenant_id,
        current_user.email,
        "PATCH_TRIGGERED" if immediate else "PATCH_SCHEDULED",
        f"{ep.id}:{cve.cve_id}",
        "NIS2_PATCH_REMEDIATION",
        {"package": pkg_name, "job_id": job.id, "force_now": immediate, "scheduled_for": scheduled_for_iso},
    )
    db.commit()

    return {
        "message": (
            f"Patch assinado agendado para execução imediata em {ep.hostname} ({pkg_name})"
            if immediate
            else f"Manutenção agendada para {scheduled_for_iso} em {ep.hostname} ({pkg_name})"
        ),
        "status": cve.status,
        "job_id": job.id,
        "job_status": job.status,
        "scheduled_for": scheduled_for_iso,
    }


@app.get("/api/jobs", response_model=list[PatchJobResponse])
def list_patch_jobs(
    tenant_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scoped_tenant = enforce_tenant_scope(current_user, tenant_id)
    query = db.query(PatchJob)
    if scoped_tenant:
        query = query.filter(PatchJob.tenant_id == scoped_tenant)
    return query.order_by(PatchJob.created_at.desc()).limit(50).all()

@app.post("/api/endpoints/{endpoint_id}/isolate")
def toggle_endpoint_isolation(
    endpoint_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ep = db.query(EndpointAsset).filter(EndpointAsset.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Equipamento não encontrado")

    enforce_tenant_scope(current_user, ep.tenant_id)
    ep.status = "online" if ep.status == "isolated" else "isolated"
    action = "ENDPOINT_ISOLATE" if ep.status == "isolated" else "ENDPOINT_RELEASE"
    record_audit_event(
        db,
        ep.tenant_id,
        current_user.email,
        action,
        ep.id,
        "NIS2_INCIDENT_RESPONSE",
        {"hostname": ep.hostname, "new_status": ep.status},
    )
    db.commit()
    return {"id": ep.id, "hostname": ep.hostname, "status": ep.status}


@app.get("/api/audit-logs", response_model=list[AuditLogResponse])
def list_audit_logs(
    tenant_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scoped_tenant = enforce_tenant_scope(current_user, tenant_id)
    query = db.query(AuditLog)
    if scoped_tenant:
        query = query.filter(AuditLog.tenant_id == scoped_tenant)
    return query.order_by(AuditLog.id.desc()).limit(100).all()


@app.get("/api/audit-logs/verify", response_model=AuditVerifyResponse)
def verify_audit_chain(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    expected_prev = "0" * 64
    for row in rows:
        if row.prev_hash != expected_prev:
            return AuditVerifyResponse(valid=False, checked_entries=len(rows), broken_at_id=row.id)
        canonical = (
            f"{row.prev_hash}|{row.tenant_id or ''}|{row.actor_id}|{row.action}|"
            f"{row.target_id}|{row.legal_basis}|{row.details}|{row.created_at}"
        )
        if sha256_hex(canonical) != row.entry_hash:
            return AuditVerifyResponse(valid=False, checked_entries=len(rows), broken_at_id=row.id)
        expected_prev = row.entry_hash
    return AuditVerifyResponse(valid=True, checked_entries=len(rows), broken_at_id=None)


@app.delete("/api/tenants/{tenant_id}")
def delete_tenant_gdpr(
    tenant_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "msp_superadmin":
        raise HTTPException(status_code=403, detail="Apenas o MSP Superadmin pode eliminar um Tenant")

    tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant inexistente")

    db.query(InstalledPackage).filter(InstalledPackage.tenant_id == tenant_id).delete(synchronize_session=False)
    db.query(PatchJob).filter(PatchJob.tenant_id == tenant_id).delete(synchronize_session=False)
    db.query(VulnerabilityItem).filter(VulnerabilityItem.tenant_id == tenant_id).delete(synchronize_session=False)
    db.query(EnrollmentToken).filter(EnrollmentToken.tenant_id == tenant_id).delete(synchronize_session=False)
    db.query(EndpointAsset).filter(EndpointAsset.tenant_id == tenant_id).delete(synchronize_session=False)
    db.query(User).filter(User.tenant_id == tenant_id).delete(synchronize_session=False)
    db.delete(tenant)

    # Preserve immutable audit_logs history and record GDPR Art. 17 erasure proof
    record_audit_event(
        db,
        tenant_id,
        current_user.email,
        "GDPR_ART17_ERASURE",
        tenant_id,
        "GDPR_ART17_ERASURE",
        {"erased_operational_data": True},
    )
    db.commit()
    return {"message": f"Dados operacionais do tenant {tenant_id} eliminados (RGPD Art. 17)", "tenant_id": tenant_id}


def _build_purl(ecosystem: str, package_name: str, version: str, arch: str) -> str:
    eco_lower = ecosystem.lower()
    if eco_lower in {"debian", "ubuntu"}:
        return f"pkg:deb/{eco_lower}/{package_name}@{version}?arch={arch}"
    return f"pkg:generic/{eco_lower}/{package_name}@{version}"


@app.get("/api/endpoints/{endpoint_id}/sbom")
def export_endpoint_sbom(
    endpoint_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ep = db.query(EndpointAsset).filter(EndpointAsset.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Equipamento não encontrado")
    enforce_tenant_scope(current_user, ep.tenant_id)

    packages = (
        db.query(InstalledPackage)
        .filter(InstalledPackage.endpoint_id == ep.id)
        .order_by(InstalledPackage.package_name.asc())
        .all()
    )
    vulns = (
        db.query(VulnerabilityItem)
        .filter(VulnerabilityItem.endpoint_id == ep.id)
        .all()
    )

    components = [
        {
            "type": "library",
            "bom-ref": f"{pkg.ecosystem}:{pkg.package_name}@{pkg.version}",
            "name": pkg.package_name,
            "version": pkg.version,
            "purl": _build_purl(pkg.ecosystem, pkg.package_name, pkg.version, pkg.architecture),
        }
        for pkg in packages
    ]

    cdx_vulns = [
        {
            "id": v.cve_id,
            "ratings": [{"severity": v.severity.lower()}],
            "analysis": {"state": "resolved" if v.status == "verified" else "exploitable" if v.is_kev else "in_triage"},
            "affects": [{"ref": f"{v.package_name}@{v.current_version}"}],
        }
        for v in vulns
    ]

    bom_dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "Aegis Guard", "name": "aegis-sbom-exporter", "version": "0.7.0"}],
            "component": {
                "type": "device",
                "name": ep.hostname,
                "version": ep.os,
            },
        },
        "components": components,
        "vulnerabilities": cdx_vulns,
    }

    record_audit_event(
        db,
        ep.tenant_id,
        current_user.email,
        "CRA_SBOM_EXPORT",
        ep.id,
        "CRA_SBOM_OBLIGATION",
        {"hostname": ep.hostname, "component_count": len(components), "vuln_count": len(cdx_vulns)},
    )
    db.commit()

    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", ep.hostname)
    return Response(
        content=json.dumps(bom_dict, indent=2, ensure_ascii=False),
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="sbom-{safe_host}.cdx.json"'},
    )


@app.get("/api/compliance/report")
def get_compliance_report(
    tenant_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scoped_tenant = enforce_tenant_scope(current_user, tenant_id)

    ep_query = db.query(EndpointAsset)
    cve_query = db.query(VulnerabilityItem)
    job_query = db.query(PatchJob)
    if scoped_tenant:
        ep_query = ep_query.filter(EndpointAsset.tenant_id == scoped_tenant)
        cve_query = cve_query.filter(VulnerabilityItem.tenant_id == scoped_tenant)
        job_query = job_query.filter(PatchJob.tenant_id == scoped_tenant)

    endpoints = ep_query.all()
    cves = cve_query.all()
    jobs = job_query.all()
    audit_status = verify_audit_chain(current_user=current_user, db=db)

    open_cves = [c for c in cves if c.status != "verified"]
    compliant_eps = [
        e for e in endpoints if not any(c.hostname == e.hostname for c in open_cves)
    ]
    total_eps = len(endpoints)
    compliance_rate = round((len(compliant_eps) / total_eps) * 100) if total_eps > 0 else 100

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope_tenant_id": scoped_tenant or "ALL",
        "retention_policy_days": 180,
        "endpoints": {
            "total": total_eps,
            "online": sum(1 for e in endpoints if e.status == "online"),
            "isolated": sum(1 for e in endpoints if e.status == "isolated"),
            "reboot_required": sum(1 for e in endpoints if e.reboot_required),
            "eol_expired": sum(1 for e in endpoints if e.eol_status == "EOL Expirado"),
            "eol_soon": sum(1 for e in endpoints if e.eol_status == "EOL Próximo"),
            "compliant": len(compliant_eps),
            "compliance_rate_pct": compliance_rate,
        },
        "vulnerabilities": {
            "total": len(cves),
            "open": len(open_cves),
            "verified": sum(1 for c in cves if c.status == "verified"),
            "critical_high_open": sum(1 for c in open_cves if c.severity in {"CRITICAL", "HIGH"}),
            "kev_open": sum(1 for c in open_cves if c.is_kev),
        },
        "patching": {
            "total_jobs": len(jobs),
            "verified_jobs": sum(1 for j in jobs if j.status == "verified"),
            "failed_jobs": sum(1 for j in jobs if j.status == "failed"),
        },
        "audit_chain": {
            "valid": audit_status.valid,
            "checked_entries": audit_status.checked_entries,
        },
    }

    record_audit_event(
        db,
        scoped_tenant,
        current_user.email,
        "NIS2_COMPLIANCE_REPORT",
        scoped_tenant or "ALL",
        "NIS2_AUDIT_REPORTING",
        {"compliance_rate_pct": compliance_rate, "open_cves": len(open_cves)},
    )
    db.commit()
    return report

# --- STAGE 3: SECURE ENROLLMENT & GO AGENT HEARTBEAT ---

@app.post("/api/agents/enrollment-tokens")
def create_enrollment_token(
    payload: EnrollmentTokenCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scoped_tenant = enforce_tenant_scope(current_user, payload.tenant_id)
    target_tenant_id = scoped_tenant or payload.tenant_id

    tenant = db.query(Tenant).filter(Tenant.id == target_tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant inexistente")

    raw_token = f"aegis_enroll_{secrets.token_urlsafe(24)}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

    record = EnrollmentToken(
        token_hash=sha256_hex(raw_token),
        tenant_id=target_tenant_id,
        ring=payload.ring,
        expires_at=expires_at,
        used=False,
    )
    db.add(record)
    db.commit()

    return {
        "enrollment_token": raw_token,
        "tenant_id": target_tenant_id,
        "ring": payload.ring,
        "expires_in_minutes": 15,
    }

@app.post("/api/agents/enroll")
def enroll_agent(payload: AgentEnrollRequest, db: Session = Depends(get_db)):
    token_hash = sha256_hex(payload.enrollment_token)
    record = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == token_hash).first()

    if not record or record.used:
        raise HTTPException(status_code=401, detail="Token de registo inválido ou já utilizado")

    now_utc = datetime.now(timezone.utc)
    expires_aware = (
        record.expires_at.replace(tzinfo=timezone.utc)
        if record.expires_at.tzinfo is None
        else record.expires_at
    )
    if now_utc > expires_aware:
        raise HTTPException(status_code=401, detail="Token de registo expirado")

    # Atomically consume the one-time token to prevent concurrent replay races
    updated = (
        db.query(EnrollmentToken)
        .filter(EnrollmentToken.id == record.id, EnrollmentToken.used.is_(False))
        .update({"used": True}, synchronize_session=False)
    )
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=401, detail="Token de registo inválido ou já utilizado")

    agent_id = f"ep-{uuid.uuid4().hex[:8]}"
    agent_secret = f"aegis_key_{secrets.token_urlsafe(32)}"

    endpoint = EndpointAsset(
        id=agent_id,
        tenant_id=record.tenant_id,
        hostname=payload.hostname,
        os=payload.os,
        ip_address=payload.ip_address,
        status="online",
        ring=record.ring,
        agent_key_hash=sha256_hex(agent_secret),
        last_seen=now_utc,
    )
    db.add(endpoint)
    db.commit()

    return {
        "agent_id": agent_id,
        "agent_key": agent_secret,
        "tenant_id": record.tenant_id,
        "heartbeat_interval_sec": 15,
    }

def _authenticate_agent(x_agent_id: str, x_agent_key: str, db: Session) -> EndpointAsset:
    ep = db.query(EndpointAsset).filter(EndpointAsset.id == x_agent_id).first()
    if not ep or not ep.agent_key_hash:
        raise HTTPException(status_code=401, detail="Agente desconhecido")
    if not secrets.compare_digest(ep.agent_key_hash, sha256_hex(x_agent_key)):
        raise HTTPException(status_code=401, detail="Chave de autenticação do agente inválida")
    return ep

def _sign_containment(
    agent_key_hash: str,
    endpoint_id: str,
    isolated: bool,
    nonce: str,
    expires_at: str,
) -> str:
    canonical = f"{endpoint_id}|{str(isolated).lower()}|{nonce}|{expires_at}"
    return hmac.new(
        agent_key_hash.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@app.post("/api/agents/heartbeat")
def agent_heartbeat(
    payload: AgentHeartbeatRequest,
    x_agent_id: str = Header(..., alias="X-Agent-Id"),
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
    db: Session = Depends(get_db),
):
    ep = _authenticate_agent(x_agent_id, x_agent_key, db)

    now_utc = datetime.now(timezone.utc)
    ep.os = payload.os
    ep.ip_address = payload.ip_address
    if payload.os_pretty:
        ep.os_pretty = payload.os_pretty
    if payload.os_release:
        ep.os_release = payload.os_release
    if payload.cpu_model:
        ep.cpu_model = payload.cpu_model
    if payload.ram_mb is not None:
        ep.ram_mb = payload.ram_mb
    if payload.gpu_model:
        ep.gpu_model = payload.gpu_model
    if payload.machine_id:
        ep.machine_id = payload.machine_id
    refresh_endpoint_eol(db, ep)
    ep.last_seen = now_utc

    pending_job_payload = None
    candidate = (
        db.query(PatchJob)
        .filter(PatchJob.endpoint_id == ep.id, PatchJob.status == "pending")
        .order_by(PatchJob.created_at.asc())
        .first()
    )
    if candidate:
        exp_dt = datetime.fromisoformat(candidate.expires_at)
        if now_utc > exp_dt:
            candidate.status = "expired"
        else:
            updated = (
                db.query(PatchJob)
                .filter(PatchJob.id == candidate.id, PatchJob.status == "pending")
                .update({"status": "running"}, synchronize_session=False)
            )
            if updated == 1:
                pending_job_payload = {
                    "job_id": candidate.id,
                    "action": candidate.action,
                    "package_name": candidate.package_name,
                    "nonce": candidate.nonce,
                    "expires_at": candidate.expires_at,
                    "signature": candidate.signature,
                }

    c_nonce = secrets.token_hex(12)
    c_expires = (now_utc + timedelta(minutes=2)).isoformat()
    is_isolated = ep.status == "isolated"
    c_sig = _sign_containment(ep.agent_key_hash, ep.id, is_isolated, c_nonce, c_expires)

    db.commit()

    return {
        "status": ep.status,
        "isolated": is_isolated,
        "server_time": ep.last_seen.isoformat(),
        "pending_job": pending_job_payload,
        "containment": {
            "isolated": is_isolated,
            "nonce": c_nonce,
            "expires_at": c_expires,
            "signature": c_sig,
        },
    }


@app.post("/api/agents/jobs/{job_id}/result")
def agent_job_result(
    job_id: str,
    payload: AgentJobResultRequest,
    background_tasks: BackgroundTasks,
    x_agent_id: str = Header(..., alias="X-Agent-Id"),
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
    db: Session = Depends(get_db),
):
    ep = _authenticate_agent(x_agent_id, x_agent_key, db)
    job = db.query(PatchJob).filter(PatchJob.id == job_id, PatchJob.endpoint_id == ep.id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job não encontrado para este agente")

    now_utc = datetime.now(timezone.utc)
    verified = payload.exit_code == 0 and bool(payload.installed_version.strip())
    job.status = "verified" if verified else "failed"
    job.exit_code = payload.exit_code
    job.installed_version = payload.installed_version.strip()[:64]
    job.reboot_required = payload.reboot_required
    job.output_summary = payload.output_summary[:1000]
    job.completed_at = now_utc

    ep.reboot_required = payload.reboot_required

    cve = (
        db.query(VulnerabilityItem)
        .filter(VulnerabilityItem.cve_id == job.cve_id, VulnerabilityItem.endpoint_id == ep.id)
        .first()
    )
    if cve:
        cve.status = "verified" if verified else "open"
        if verified and job.installed_version:
            cve.current_version = job.installed_version

    record_audit_event(
        db,
        ep.tenant_id,
        ep.id,
        "PATCH_VERIFIED" if verified else "PATCH_FAILED",
        f"{ep.id}:{job.cve_id}",
        "NIS2_PATCH_REMEDIATION",
        {"job_id": job.id, "installed_version": job.installed_version, "reboot_required": ep.reboot_required},
    )
    db.commit()
    if verified:
        background_tasks.add_task(correlate_endpoint_packages, ep.id)

    return {"job_id": job.id, "status": job.status, "reboot_required": ep.reboot_required}

@app.post("/api/agents/inventory")
def agent_submit_inventory(
    payload: AgentInventoryRequest,
    background_tasks: BackgroundTasks,
    x_agent_id: str = Header(..., alias="X-Agent-Id"),
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
    db: Session = Depends(get_db),
):
    ep = _authenticate_agent(x_agent_id, x_agent_key, db)
    now_utc = datetime.now(timezone.utc)
    ep.last_seen = now_utc

    if ep.inventory_hash == payload.inventory_hash:
        db.commit()
        return {"status": "unchanged", "package_count": len(payload.packages), "scan_queued": False}

    db.query(InstalledPackage).filter(InstalledPackage.endpoint_id == ep.id).delete(synchronize_session=False)
    db.bulk_save_objects(
        [
            InstalledPackage(
                endpoint_id=ep.id,
                tenant_id=ep.tenant_id,
                ecosystem=pkg.ecosystem,
                package_name=pkg.package_name,
                version=pkg.version,
                architecture=pkg.architecture,
                collected_at=now_utc,
            )
            for pkg in payload.packages
        ]
    )
    ep.inventory_hash = payload.inventory_hash
    db.commit()

    background_tasks.add_task(correlate_endpoint_packages, ep.id)
    return {"status": "updated", "package_count": len(payload.packages), "scan_queued": True}

@app.get("/api/endpoints/{endpoint_id}/packages", response_model=list[InstalledPackageResponse])
def list_endpoint_packages(
    endpoint_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ep = db.query(EndpointAsset).filter(EndpointAsset.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Equipamento não encontrado")
    enforce_tenant_scope(current_user, ep.tenant_id)
    return (
        db.query(InstalledPackage)
        .filter(InstalledPackage.endpoint_id == ep.id)
        .order_by(InstalledPackage.package_name.asc())
        .all()
    )

@app.post("/api/endpoints/{endpoint_id}/scan")
def trigger_endpoint_scan(
    endpoint_id: str,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ep = db.query(EndpointAsset).filter(EndpointAsset.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Equipamento não encontrado")
    enforce_tenant_scope(current_user, ep.tenant_id)
    background_tasks.add_task(correlate_endpoint_packages, ep.id)
    return {"message": f"Análise CVE agendada para {ep.hostname}", "endpoint_id": ep.id}

@app.get("/api/agents/download/{platform}")
def download_agent_binary(platform: str):
    build_dir = os.getenv(
        "AGENT_BUILD_DIR",
        os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "agent",
            "build",
        ),
    )
    files = {
        "linux": os.path.join(build_dir, "aegis-agent-linux-amd64"),
        "windows": os.path.join(build_dir, "aegis-agent-windows-amd64.exe"),
    }
    path = files.get(platform)
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Binário não encontrado")
    return FileResponse(path, filename=os.path.basename(path))

@app.get("/install.sh", response_class=PlainTextResponse)
def get_linux_installer(
    token: str = Query(..., pattern=r"^aegis_enroll_[A-Za-z0-9_-]{16,128}$"),
    server: str = Query(
        default=os.getenv("DEFAULT_PUBLIC_SERVER_URL", "https://sentinel.example.com"),
        pattern=r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$",
    ),
):
    base_url = server.rstrip("/")
    safe_server = shlex.quote(base_url)
    safe_download_url = shlex.quote(f"{base_url}/api/agents/download/linux")
    safe_token = shlex.quote(token)
    return f"""#!/usr/bin/env bash
set -euo pipefail
apt-get update -qq && apt-get install -y -qq curl >/dev/null 2>&1 || true
systemctl stop aegis-agent 2>/dev/null || true
mkdir -p /opt/aegis-agent
curl -fsSL {safe_download_url} -o /opt/aegis-agent/aegis-agent
chmod 755 /opt/aegis-agent/aegis-agent
/opt/aegis-agent/aegis-agent -server {safe_server} -enroll {safe_token}
cat << 'UNIT' > /etc/systemd/system/aegis-agent.service
[Unit]
Description=Aegis Guard Endpoint Agent
After=network.target
[Service]
Type=simple
ExecStart=/opt/aegis-agent/aegis-agent
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable aegis-agent
systemctl restart aegis-agent
echo "[OK] Aegis Guard Agent instalado e ativo!"
"""
