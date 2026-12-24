import hashlib
import hmac
import http.client
import json
import logging
import secrets
import uuid
from datetime import date, datetime, timedelta, timezone
from sqlalchemy.orm import Session
from .database import SessionLocal
from .models import (
    EndpointAsset,
    InstalledPackage,
    VulnerabilityItem,
    CveCache,
    KevCache,
    EolCache,
    Tenant,
    PatchJob,
)

logger = logging.getLogger("aegis.cve_engine")

CACHE_TTL_HOURS = 24
EOL_CACHE_DAYS = 7
OSV_BATCH_SIZE = 100
OSV_HOST = "api.osv.dev"
CISA_KEV_HOST = "www.cisa.gov"
CISA_KEV_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EOL_HOST = "endoflife.date"


def _https_json_request(host: str, method: str, path: str, body: dict | None = None, timeout: int = 15) -> dict:
    """Perform an HTTPS JSON request using stdlib http.client (avoids shell/B310)."""
    conn = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        headers = {"Accept": "application/json", "User-Agent": "AegisGuard-MVP/0.10"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            raise RuntimeError(f"HTTPS {host}{path} returned {resp.status}")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _is_fresh(ts: datetime | None, hours: int = CACHE_TTL_HOURS) -> bool:
    if not ts:
        return False
    aware = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts
    return datetime.now(timezone.utc) - aware < timedelta(hours=hours)


def refresh_endpoint_eol(db: Session, endpoint: EndpointAsset) -> None:
    """Check OS End-of-Life status via endoflife.date using 7-day local SQLite cache."""
    if not endpoint.os_release:
        return
    os_lower = (endpoint.os_pretty or endpoint.os or "").lower()
    if "debian" in os_lower:
        product = "debian"
    elif "ubuntu" in os_lower:
        product = "ubuntu"
    else:
        return

    cycle = endpoint.os_release.strip()
    cache_key = f"{product}:{cycle}"
    cached = db.query(EolCache).filter(EolCache.cache_key == cache_key).first()

    if cached and _is_fresh(cached.fetched_at, hours=EOL_CACHE_DAYS * 24):
        endpoint.eol_date = cached.eol_date
        endpoint.eol_status = cached.eol_status
        return

    try:
        data = _https_json_request(EOL_HOST, "GET", f"/api/{product}/{cycle}.json", timeout=10)
        raw_eol = data.get("eol")
        eol_date_str = str(raw_eol) if isinstance(raw_eol, str) else None
        eol_status = "Supported"
        if raw_eol is True:
            eol_status = "EOL Expirado"
        elif eol_date_str:
            try:
                eol_dt = date.fromisoformat(eol_date_str)
                today = datetime.now(timezone.utc).date()
                if eol_dt < today:
                    eol_status = "EOL Expirado"
                elif (eol_dt - today).days <= 180:
                    eol_status = "EOL Próximo"
            except ValueError:
                pass

        now_utc = datetime.now(timezone.utc)
        if cached:
            cached.eol_date = eol_date_str
            cached.eol_status = eol_status
            cached.fetched_at = now_utc
        else:
            db.add(EolCache(cache_key=cache_key, eol_date=eol_date_str, eol_status=eol_status, fetched_at=now_utc))
        endpoint.eol_date = eol_date_str
        endpoint.eol_status = eol_status
        db.commit()
    except Exception as exc:
        logger.warning("EOL lookup skipped for %s (%s)", cache_key, exc)


def refresh_kev_cache(db: Session) -> set[str]:
    """Return cached CISA KEV CVE IDs, refreshing from CISA if stale (>24h)."""
    latest = db.query(KevCache).order_by(KevCache.fetched_at.desc()).first()
    if latest and _is_fresh(latest.fetched_at):
        return {row.cve_id for row in db.query(KevCache.cve_id).all()}

    try:
        data = _https_json_request(CISA_KEV_HOST, "GET", CISA_KEV_PATH, timeout=15)
        vulns = data.get("vulnerabilities", [])
        now_utc = datetime.now(timezone.utc)
        cve_ids = {v["cveID"] for v in vulns if isinstance(v.get("cveID"), str)}
        if cve_ids:
            db.query(KevCache).delete()
            db.bulk_save_objects([KevCache(cve_id=cid, fetched_at=now_utc) for cid in cve_ids])
            db.commit()
        return cve_ids
    except Exception as exc:
        logger.warning("CISA KEV refresh skipped (%s); using local cache", exc)
        return {row.cve_id for row in db.query(KevCache.cve_id).all()}


def _extract_osv_summary(vuln: dict, target_eco: str) -> dict:
    """Extract normalized CVE ID, severity, and release-specific fixed version."""
    aliases = vuln.get("aliases") or []
    cve_id = next((a for a in aliases if isinstance(a, str) and a.startswith("CVE-")), vuln.get("id", "UNKNOWN"))

    severity = "MEDIUM"
    db_specific = vuln.get("database_specific") or {}
    raw_sev = str(db_specific.get("severity", "")).upper()
    if raw_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        severity = raw_sev
    else:
        for sev_entry in vuln.get("severity") or []:
            score_str = str(sev_entry.get("score", ""))
            if score_str.startswith("CVSS:3"):
                severity = "HIGH"
                break

    fixed_version = f"Sem correção ({target_eco})"
    for aff in vuln.get("affected") or []:
        aff_eco = str((aff.get("package") or {}).get("ecosystem", ""))
        if ":" in target_eco and aff_eco and aff_eco != target_eco:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixed_version = str(ev["fixed"])[:64]
                    break

    return {"cve_id": cve_id[:32], "severity": severity, "fixed_version": fixed_version}


def _fetch_osv_details(vuln_id: str) -> dict | None:
    try:
        return _https_json_request(OSV_HOST, "GET", f"/v1/vulns/{vuln_id}", timeout=10)
    except Exception:
        return None


def _apply_auto_patch_policy(db: Session, endpoint: EndpointAsset) -> None:
    """Create signed PatchJobs automatically if tenant policy & Pilot ring allow."""
    if endpoint.ring != "Pilot (Canary)" or not endpoint.agent_key_hash:
        return
    tenant = db.query(Tenant).filter(Tenant.id == endpoint.tenant_id).first()
    if not tenant or tenant.auto_patch_policy == "manual":
        return

    open_cves = (
        db.query(VulnerabilityItem)
        .filter(
            VulnerabilityItem.endpoint_id == endpoint.id,
            VulnerabilityItem.status == "open",
        )
        .all()
    )
    now_utc = datetime.now(timezone.utc)
    expires_at = (now_utc + timedelta(minutes=10)).isoformat()

    for cve in open_cves:
        if cve.fixed_version.startswith("Sem correção"):
            continue
        if tenant.auto_patch_policy == "kev_only" and not cve.is_kev:
            continue
        if tenant.auto_patch_policy == "critical_kev" and not (cve.is_kev or cve.severity == "CRITICAL"):
            continue

        pkg_name = cve.package_name.split(" (")[0].strip()
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        nonce = secrets.token_hex(16)
        action = "apt_upgrade_pkg"
        canonical = f"{endpoint.id}|{job_id}|{action}|{pkg_name}|{nonce}|{expires_at}"
        sig = hmac.new(endpoint.agent_key_hash.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

        db.add(
            PatchJob(
                id=job_id,
                tenant_id=endpoint.tenant_id,
                endpoint_id=endpoint.id,
                cve_id=cve.cve_id,
                package_name=pkg_name,
                action=action,
                status="pending",
                nonce=nonce,
                signature=sig,
                expires_at=expires_at,
                force_now=True,
            )
        )
        cve.status = "patching"
    db.commit()


def correlate_endpoint_packages(endpoint_id: str) -> None:
    """Correlate an endpoint's installed packages against release-accurate OSV.dev + CISA KEV."""
    db = SessionLocal()
    try:
        endpoint = db.query(EndpointAsset).filter(EndpointAsset.id == endpoint_id).first()
        if not endpoint:
            return

        refresh_endpoint_eol(db, endpoint)

        packages = (
            db.query(InstalledPackage)
            .filter(InstalledPackage.endpoint_id == endpoint_id)
            .all()
        )
        if not packages:
            return

        kev_set = refresh_kev_cache(db)
        now_utc = datetime.now(timezone.utc)

        unique_pkgs: dict[str, tuple[str, str, str, str]] = {}
        for pkg in packages:
            if pkg.ecosystem not in {"Debian", "Ubuntu", "Alpine"}:
                continue
            target_eco = f"{pkg.ecosystem}:{endpoint.os_release}" if endpoint.os_release else pkg.ecosystem
            key = f"{target_eco}:{pkg.package_name}:{pkg.version}"
            unique_pkgs[key] = (target_eco, pkg.ecosystem, pkg.package_name, pkg.version)

        cached_rows = {
            row.cache_key: row
            for row in db.query(CveCache).filter(CveCache.cache_key.in_(list(unique_pkgs.keys()))).all()
        }

        pkg_vulns: dict[str, list[dict]] = {}
        to_query: list[tuple[str, str, str, str]] = []

        for key, (target_eco, _base_eco, name, ver) in unique_pkgs.items():
            cached = cached_rows.get(key)
            if cached and _is_fresh(cached.fetched_at):
                pkg_vulns[key] = json.loads(cached.vulns_json)
            else:
                to_query.append((key, target_eco, name, ver))

        for idx in range(0, len(to_query), OSV_BATCH_SIZE):
            batch = to_query[idx : idx + OSV_BATCH_SIZE]
            queries = [
                {"package": {"name": name, "ecosystem": target_eco}, "version": ver}
                for _, target_eco, name, ver in batch
            ]
            try:
                resp = _https_json_request(OSV_HOST, "POST", "/v1/querybatch", {"queries": queries}, timeout=20)
                results = resp.get("results", [])
            except Exception as exc:
                logger.warning("OSV batch query failed for %s: %s", endpoint_id, exc)
                results = []

            for item, res in zip(batch, results):
                key, target_eco, name, ver = item
                summaries: list[dict] = []
                for stub in (res.get("vulns") or [])[:5]:
                    vid = stub.get("id")
                    if not vid:
                        continue
                    detail = _fetch_osv_details(vid)
                    summaries.append(_extract_osv_summary(detail or stub, target_eco))

                pkg_vulns[key] = summaries
                existing_cache = db.query(CveCache).filter(CveCache.cache_key == key).first()
                serialized = json.dumps(summaries)
                if existing_cache:
                    existing_cache.vulns_json = serialized
                    existing_cache.fetched_at = now_utc
                else:
                    db.add(
                        CveCache(
                            cache_key=key,
                            ecosystem=target_eco,
                            package_name=name,
                            version=ver,
                            vulns_json=serialized,
                            fetched_at=now_utc,
                        )
                    )
            db.commit()

        existing_scanner = (
            db.query(VulnerabilityItem)
            .filter(VulnerabilityItem.endpoint_id == endpoint_id, VulnerabilityItem.source == "scanner")
            .all()
        )
        verified_keys = {
            (v.cve_id, v.package_name) for v in existing_scanner if v.status == "verified"
        }

        db.query(VulnerabilityItem).filter(
            VulnerabilityItem.endpoint_id == endpoint_id,
            VulnerabilityItem.source == "scanner",
            VulnerabilityItem.status != "verified",
        ).delete(synchronize_session=False)
        db.flush()
        db.expire_all()

        seen_pairs: set[tuple[str, str]] = set()
        for key, (_target_eco, base_eco, name, ver) in unique_pkgs.items():
            for summary in pkg_vulns.get(key, []):
                cve_id = summary["cve_id"]
                pkg_label = f"{name} ({base_eco.lower()})"
                pair = (cve_id, pkg_label)
                if pair in seen_pairs or pair in verified_keys:
                    continue
                seen_pairs.add(pair)
                db.add(
                    VulnerabilityItem(
                        cve_id=cve_id,
                        tenant_id=endpoint.tenant_id,
                        endpoint_id=endpoint.id,
                        hostname=endpoint.hostname,
                        package_name=pkg_label[:120],
                        current_version=ver[:64],
                        fixed_version=summary["fixed_version"][:64],
                        severity=summary["severity"],
                        is_kev=cve_id in kev_set,
                        status="open",
                        source="scanner",
                    )
                )
        db.commit()
        _apply_auto_patch_policy(db, endpoint)
        logger.info("CVE correlation completed for endpoint %s (%d scanner findings)", endpoint_id, len(seen_pairs))
    finally:
        db.close()
