import { useState, useEffect, useMemo, useCallback, type FormEvent } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  Lock,
  Unlock,
  RefreshCw,
  FileText,
  Server,
  CheckCircle2,
  ExternalLink,
  Package,
  Search,
  LogOut,
  X,
  Download,
  KeyRound,
  LayoutDashboard,
  History,
  FileCheck2,
  CalendarClock,
  Terminal,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Cpu,
} from 'lucide-react';

const API_BASE = import.meta.env.VITE_API_URL || window.location.origin;

type NavView = 'dashboard' | 'endpoints' | 'jobs' | 'audit';
type KpiFilter = 'none' | 'noncompliant' | 'critical';

interface TenantApi {
  id: string;
  name: string;
  sector: string;
  maintenance_window: string;
  auto_reboot_allowed: boolean;
  auto_patch_policy?: string;
}

interface EndpointApi {
  id: string;
  tenant_id: string;
  hostname: string;
  os: string;
  ip_address: string;
  status: string;
  ring: string;
  inventory_hash?: string | null;
  reboot_required?: boolean;
  os_pretty?: string | null;
  os_release?: string | null;
  cpu_model?: string | null;
  ram_mb?: number | null;
  gpu_model?: string | null;
  machine_id?: string | null;
  eol_date?: string | null;
  eol_status?: string | null;
  last_seen?: string | null;
}

interface VulnerabilityApi {
  id: number;
  cve_id: string;
  tenant_id: string;
  endpoint_id?: string | null;
  hostname: string;
  package_name: string;
  current_version: string;
  fixed_version: string;
  severity: string;
  is_kev: boolean;
  status: string;
  source: string;
}

interface InstalledPackageApi {
  id: number;
  endpoint_id: string;
  ecosystem: string;
  package_name: string;
  version: string;
  architecture: string;
  collected_at: string;
}

interface PatchJobApi {
  id: string;
  tenant_id: string;
  endpoint_id: string;
  cve_id: string;
  package_name: string;
  action: string;
  status: string;
  scheduled_for?: string | null;
  force_now: boolean;
  exit_code?: number | null;
  installed_version?: string | null;
  reboot_required: boolean;
  output_summary?: string | null;
  created_at: string;
  completed_at?: string | null;
}

interface AuditLogApi {
  id: number;
  tenant_id?: string | null;
  actor_id: string;
  action: string;
  target_id: string;
  legal_basis: string;
  details: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

interface AuditVerifyApi {
  valid: boolean;
  checked_entries: number;
  broken_at_id?: number | null;
}

interface ComplianceReportApi {
  generated_at: string;
  scope_tenant_id: string;
  retention_policy_days: number;
  endpoints: {
    total: number;
    online: number;
    isolated: number;
    reboot_required: number;
    compliant: number;
    compliance_rate_pct: number;
  };
  vulnerabilities: {
    total: number;
    open: number;
    verified: number;
    critical_high_open: number;
    kev_open: number;
  };
  patching: {
    total_jobs: number;
    verified_jobs: number;
    failed_jobs: number;
  };
  audit_chain: {
    valid: boolean;
    checked_entries: number;
  };
}

interface AuthSession {
  token: string;
  role: string;
  tenantId: string | null;
}

function cveExternalUrl(cveId: string): string {
  if (cveId.startsWith('CVE-')) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`;
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(cveId)}`;
}

function severityBadgeClass(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'bg-rose-100 text-rose-800';
    case 'HIGH':
      return 'bg-orange-100 text-orange-800';
    case 'MEDIUM':
      return 'bg-amber-100 text-amber-800';
    default:
      return 'bg-slate-100 text-slate-700';
  }
}

export function App() {
  const [session, setSession] = useState<AuthSession | null>(() => {
    const token = sessionStorage.getItem('aegis_token');
    const role = sessionStorage.getItem('aegis_role');
    const tenantId = sessionStorage.getItem('aegis_tenant_id');
    return token && role ? { token, role, tenantId } : null;
  });

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [loginLoading, setLoginLoading] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<NavView>('dashboard');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(
    () => localStorage.getItem('aegis_sidebar_collapsed') === 'true'
  );
  const [kpiFilter, setKpiFilter] = useState<KpiFilter>('none');
  const [selectedEndpointIds, setSelectedEndpointIds] = useState<string[]>([]);
  const [expandedHardwareIds, setExpandedHardwareIds] = useState<string[]>([]);
  const [bulkPatching, setBulkPatching] = useState(false);

  const [selectedTenantId, setSelectedTenantId] = useState<string>('ALL');
  const [tenants, setTenants] = useState<TenantApi[]>([]);
  const [endpoints, setEndpoints] = useState<EndpointApi[]>([]);
  const [cves, setCves] = useState<VulnerabilityApi[]>([]);
  const [jobs, setJobs] = useState<PatchJobApi[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogApi[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyApi | null>(null);
  const [verifyingAudit, setVerifyingAudit] = useState(false);

  const [loadingData, setLoadingData] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const [patchingCve, setPatchingCve] = useState<string | null>(null);
  const [isolatingId, setIsolatingId] = useState<string | null>(null);
  const [scanningId, setScanningId] = useState<string | null>(null);
  const [sbomDownloadingId, setSbomDownloadingId] = useState<string | null>(null);

  const [scheduleCve, setScheduleCve] = useState<VulnerabilityApi | null>(null);
  const [scheduleDateTime, setScheduleDateTime] = useState('');
  const [scheduleSubmitting, setScheduleSubmitting] = useState(false);
  const [selectedJobLog, setSelectedJobLog] = useState<PatchJobApi | null>(null);

  const [pkgModalEndpoint, setPkgModalEndpoint] = useState<EndpointApi | null>(null);
  const [packages, setPackages] = useState<InstalledPackageApi[]>([]);
  const [pkgLoading, setPkgLoading] = useState(false);
  const [pkgError, setPkgError] = useState<string | null>(null);
  const [pkgSearch, setPkgSearch] = useState('');

  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportData, setReportData] = useState<ComplianceReportApi | null>(null);

  const [mfaModalOpen, setMfaModalOpen] = useState(false);
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaQrUri, setMfaQrUri] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaLoading, setMfaLoading] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);

  const handleLogout = useCallback(() => {
    sessionStorage.removeItem('aegis_token');
    sessionStorage.removeItem('aegis_role');
    sessionStorage.removeItem('aegis_tenant_id');
    setSession(null);
    setTenants([]);
    setEndpoints([]);
    setCves([]);
    setJobs([]);
    setAuditLogs([]);
  }, []);

  const authFetch = useCallback(
    async (path: string, options: RequestInit = {}) => {
      if (!session) throw new Error('Sessão não iniciada');
      const res = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
          ...(options.headers || {}),
        },
      });
      if (res.status === 401) {
        handleLogout();
        throw new Error('Sessão expirada. Inicie sessão novamente.');
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `Erro HTTP ${res.status}`);
      }
      return res.json();
    },
    [session, handleLogout]
  );

  const loadDashboard = useCallback(async () => {
    if (!session) return;
    setLoadingData(true);
    setDataError(null);
    try {
      const tenantQuery =
        selectedTenantId !== 'ALL' ? `?tenant_id=${encodeURIComponent(selectedTenantId)}` : '';
      const [tData, eData, cData, jData, aData] = await Promise.all([
        authFetch('/api/tenants'),
        authFetch(`/api/endpoints${tenantQuery}`),
        authFetch(`/api/cves${tenantQuery}`),
        authFetch(`/api/jobs${tenantQuery}`),
        authFetch(`/api/audit-logs${tenantQuery}`),
      ]);
      setTenants(tData);
      setEndpoints(eData);
      setCves(cData);
      setJobs(jData);
      setAuditLogs(aData);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao carregar dados da API');
    } finally {
      setLoadingData(false);
    }
  }, [session, selectedTenantId, authFetch]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoginLoading(true);
    setLoginError(null);
    try {
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim(),
          password,
          totp_code: totpCode.trim() || null,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || 'Falha na autenticação');
      }
      sessionStorage.setItem('aegis_token', body.access_token);
      sessionStorage.setItem('aegis_role', body.role);
      if (body.tenant_id) {
        sessionStorage.setItem('aegis_tenant_id', body.tenant_id);
        setSelectedTenantId(body.tenant_id);
      } else {
        sessionStorage.removeItem('aegis_tenant_id');
        setSelectedTenantId('ALL');
      }
      setSession({
        token: body.access_token,
        role: body.role,
        tenantId: body.tenant_id || null,
      });
      setPassword('');
      setTotpCode('');
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : 'Erro de ligação ao servidor');
    } finally {
      setLoginLoading(false);
    }
  };

  const handleApplyPatch = async (cveId: string) => {
    setPatchingCve(cveId);
    setDataError(null);
    try {
      const res = await authFetch(`/api/cves/${encodeURIComponent(cveId)}/patch`, {
        method: 'POST',
        body: JSON.stringify({ force_now: true }),
      });
      setActionMessage(res.message);
      await loadDashboard();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao aplicar patch');
    } finally {
      setPatchingCve(null);
    }
  };

  const handleSchedulePatch = async (e: FormEvent) => {
    e.preventDefault();
    if (!scheduleCve || !scheduleDateTime) return;
    setScheduleSubmitting(true);
    setDataError(null);
    try {
      const isoUtc = new Date(scheduleDateTime).toISOString();
      const res = await authFetch(`/api/cves/${encodeURIComponent(scheduleCve.cve_id)}/patch`, {
        method: 'POST',
        body: JSON.stringify({ force_now: false, scheduled_for: isoUtc }),
      });
      setActionMessage(res.message);
      setScheduleCve(null);
      setScheduleDateTime('');
      await loadDashboard();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao agendar manutenção');
    } finally {
      setScheduleSubmitting(false);
    }
  };

  const handleToggleIsolation = async (endpointId: string) => {
    setIsolatingId(endpointId);
    setDataError(null);
    try {
      const res = await authFetch(`/api/endpoints/${encodeURIComponent(endpointId)}/isolate`, {
        method: 'POST',
      });
      setActionMessage(`Equipamento ${res.hostname} atualizado para estado: ${res.status}`);
      await loadDashboard();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao alterar isolamento');
    } finally {
      setIsolatingId(null);
    }
  };

  const handleTriggerScan = async (ep: EndpointApi) => {
    setScanningId(ep.id);
    setDataError(null);
    try {
      const res = await authFetch(`/api/endpoints/${encodeURIComponent(ep.id)}/scan`, {
        method: 'POST',
      });
      setActionMessage(res.message);
      setTimeout(() => {
        loadDashboard();
      }, 2500);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao agendar análise CVE');
    } finally {
      setScanningId(null);
    }
  };

  const handleOpenPackages = async (ep: EndpointApi) => {
    setPkgModalEndpoint(ep);
    setPkgLoading(true);
    setPkgError(null);
    setPkgSearch('');
    setPackages([]);
    try {
      const data = await authFetch(`/api/endpoints/${encodeURIComponent(ep.id)}/packages`);
      setPackages(data);
    } catch (err) {
      setPkgError(err instanceof Error ? err.message : 'Erro ao carregar inventário de pacotes');
    } finally {
      setPkgLoading(false);
    }
  };

  const handleVerifyAuditChain = async () => {
    setVerifyingAudit(true);
    setDataError(null);
    try {
      const res: AuditVerifyApi = await authFetch('/api/audit-logs/verify');
      setAuditVerify(res);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao verificar cadeia de auditoria');
    } finally {
      setVerifyingAudit(false);
    }
  };

  const handleDownloadSbom = async (ep: EndpointApi) => {
    setSbomDownloadingId(ep.id);
    setDataError(null);
    try {
      const data = await authFetch(`/api/endpoints/${encodeURIComponent(ep.id)}/sbom`);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sbom-${ep.hostname}.cdx.json`;
      a.click();
      URL.revokeObjectURL(url);
      setActionMessage(`SBOM CycloneDX 1.5 exportado para ${ep.hostname}`);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao exportar SBOM');
    } finally {
      setSbomDownloadingId(null);
    }
  };

  const handleOpenMfaSetup = async () => {
    setMfaModalOpen(true);
    setMfaLoading(true);
    setMfaError(null);
    setMfaCode('');
    try {
      const data = await authFetch('/api/auth/mfa/setup', { method: 'POST' });
      setMfaSecret(data.secret);
      setMfaUri(data.otpauth_uri);
      setMfaQrUri(data.qr_data_uri || null);
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : 'Erro ao iniciar MFA');
    } finally {
      setMfaLoading(false);
    }
  };

  const handleConfirmMfa = async (e: FormEvent) => {
    e.preventDefault();
    setMfaLoading(true);
    setMfaError(null);
    try {
      const data = await authFetch('/api/auth/mfa/confirm', {
        method: 'POST',
        body: JSON.stringify({ totp_code: mfaCode.trim() }),
      });
      setActionMessage(data.message);
      setMfaModalOpen(false);
      await loadDashboard();
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : 'Código TOTP inválido');
    } finally {
      setMfaLoading(false);
    }
  };

  const handleOpenComplianceReport = async () => {
    setReportModalOpen(true);
    setReportLoading(true);
    setDataError(null);
    try {
      const tenantQuery =
        selectedTenantId !== 'ALL' ? `?tenant_id=${encodeURIComponent(selectedTenantId)}` : '';
      const data: ComplianceReportApi = await authFetch(`/api/compliance/report${tenantQuery}`);
      setReportData(data);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao gerar relatório NIS2/CRA');
      setReportModalOpen(false);
    } finally {
      setReportLoading(false);
    }
  };

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      localStorage.setItem('aegis_sidebar_collapsed', String(next));
      return next;
    });
  };

  const handleBulkPatch = async (ids: string[]) => {
    if (ids.length === 0) return;
    setBulkPatching(true);
    setDataError(null);
    try {
      const res = await authFetch('/api/endpoints/bulk-patch', {
        method: 'POST',
        body: JSON.stringify({ endpoint_ids: ids, force_now: true }),
      });
      setActionMessage(res.message);
      setSelectedEndpointIds([]);
      await loadDashboard();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao executar atualização em massa');
    } finally {
      setBulkPatching(false);
    }
  };

  const handleUpdatePolicy = async (tenantId: string, policy: string) => {
    setDataError(null);
    try {
      await authFetch(`/api/tenants/${encodeURIComponent(tenantId)}/policy`, {
        method: 'PATCH',
        body: JSON.stringify({ auto_patch_policy: policy }),
      });
      setActionMessage(`Política de automação atualizada para: ${policy}`);
      await loadDashboard();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Erro ao atualizar política');
    }
  };

  const filteredPackages = useMemo(() => {
    const q = pkgSearch.trim().toLowerCase();
    if (!q) return packages;
    return packages.filter(
      (p) =>
        p.package_name.toLowerCase().includes(q) ||
        p.version.toLowerCase().includes(q) ||
        p.ecosystem.toLowerCase().includes(q)
    );
  }, [packages, pkgSearch]);

  const nonCompliantHostnames = useMemo(
    () => new Set(cves.filter((c) => c.status !== 'verified').map((c) => c.hostname)),
    [cves]
  );

  const visibleEndpoints = useMemo(() => {
    if (kpiFilter === 'noncompliant') {
      return endpoints.filter((e) => nonCompliantHostnames.has(e.hostname));
    }
    return endpoints;
  }, [endpoints, kpiFilter, nonCompliantHostnames]);

  const visibleCves = useMemo(() => {
    if (kpiFilter === 'critical') {
      return cves.filter(
        (c) => c.status !== 'verified' && (c.severity === 'CRITICAL' || c.severity === 'HIGH')
      );
    }
    if (kpiFilter === 'noncompliant') {
      return cves.filter((c) => c.status !== 'verified');
    }
    return cves;
  }, [cves, kpiFilter]);

  const openCriticalCount = cves.filter(
    (c) => c.status !== 'verified' && (c.severity === 'CRITICAL' || c.severity === 'HIGH')
  ).length;
  const kevCount = cves.filter((c) => c.status !== 'verified' && c.is_kev).length;
  const totalEndpoints = endpoints.length;
  const compliantEndpoints = endpoints.filter((e) => !nonCompliantHostnames.has(e.hostname)).length;
  const complianceRate =
    totalEndpoints > 0 ? Math.round((compliantEndpoints / totalEndpoints) * 100) : 100;

  if (!session) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6 font-sans">
        <div className="w-full max-w-md bg-white rounded-xl border border-slate-200 shadow-sm p-8 space-y-6">
          <div className="flex items-center gap-3">
            <div className="bg-emerald-600 text-white p-2.5 rounded-lg">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-slate-900">Aegis Guard</h1>
              <p className="text-xs text-slate-500">Control Tower — Acesso Autenticado (RGPD / NIS2)</p>
            </div>
          </div>

          {loginError && (
            <div className="bg-rose-50 border border-rose-200 text-rose-700 text-xs font-medium px-4 py-3 rounded-lg">
              {loginError}
            </div>
          )}

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="user@example.com"
                className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">Palavra-passe</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">
                Código MFA / 2FA (se ativo)
              </label>
              <input
                type="text"
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="000000"
                className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <button
              type="submit"
              disabled={loginLoading}
              className="w-full bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-sm font-semibold py-2.5 rounded-lg transition"
            >
              {loginLoading ? 'A autenticar...' : 'Entrar no Control Tower'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const navItems: { id: NavView; label: string; icon: typeof LayoutDashboard }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'endpoints', label: 'Equipamentos', icon: Server },
    { id: 'jobs', label: 'Histórico de Patching', icon: History },
    { id: 'audit', label: 'Auditoria NIS2', icon: FileCheck2 },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 font-sans flex">
      {/* Sidebar Desktop + Mobile */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 ${
          sidebarCollapsed ? 'lg:w-16' : 'lg:w-64'
        } w-64 bg-slate-900 text-slate-100 flex flex-col transition-all duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="px-4 py-5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3 overflow-hidden">
            <div className="bg-emerald-600 text-white p-2 rounded-lg shrink-0">
              <ShieldCheck className="w-5 h-5" />
            </div>
            {!sidebarCollapsed && (
              <div>
                <div className="text-sm font-bold tracking-tight">Aegis Guard</div>
                <div className="text-[11px] text-slate-400">v0.10 • Produção</div>
              </div>
            )}
          </div>
          <button
            onClick={toggleSidebar}
            className="hidden lg:inline-flex text-slate-400 hover:text-white p-1"
            aria-label="Recolher ou expandir barra lateral"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="w-4 h-4" />
            ) : (
              <PanelLeftClose className="w-4 h-4" />
            )}
          </button>
          <button
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden text-slate-400 hover:text-white"
            aria-label="Fechar menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-2.5 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                title={item.label}
                onClick={() => {
                  setActiveView(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center ${
                  sidebarCollapsed ? 'justify-center px-2' : 'gap-3 px-3'
                } py-2.5 rounded-lg text-sm font-medium transition ${
                  active
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {!sidebarCollapsed && <span>{item.label}</span>}
              </button>
            );
          })}
        </nav>

        {!sidebarCollapsed && (
          <div className="p-4 border-t border-slate-800 text-[11px] text-slate-400 space-y-1">
            <div>Perfil: <span className="font-mono text-slate-200">{session.role}</span></div>
            <div>Conformidade: RGPD • NIS2 • CRA</div>
          </div>
        )}
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="bg-white border-b border-slate-200 px-6 py-3.5 sticky top-0 z-10">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <button
                onClick={() => setMobileNavOpen(true)}
                className="lg:hidden p-2 rounded-lg border border-slate-200 text-slate-700"
                aria-label="Abrir menu"
              >
                <Menu className="w-5 h-5" />
              </button>
              <h1 className="text-base font-bold text-slate-900">
                {navItems.find((n) => n.id === activeView)?.label}
              </h1>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <select
                aria-label="Selecionar Cliente"
                value={selectedTenantId}
                onChange={(e) => setSelectedTenantId(e.target.value)}
                disabled={session.role !== 'msp_superadmin'}
                className="bg-white border border-slate-300 text-slate-800 text-xs rounded-lg px-3 py-2 font-medium focus:outline-none focus:ring-2 focus:ring-emerald-500 disabled:bg-slate-100"
              >
                {session.role === 'msp_superadmin' && (
                  <option value="ALL">Todos os Clientes (Visão MSP)</option>
                )}
                {tenants.map((tenant) => (
                  <option key={tenant.id} value={tenant.id}>
                    {tenant.name}
                  </option>
                ))}
              </select>

              <button
                onClick={loadDashboard}
                disabled={loadingData}
                className="inline-flex items-center gap-1.5 border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 text-xs font-medium px-3 py-2 rounded-lg transition"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingData ? 'animate-spin' : ''}`} />
                Atualizar
              </button>

              <button
                onClick={handleOpenComplianceReport}
                className="inline-flex items-center gap-1.5 bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium px-3 py-2 rounded-lg transition"
              >
                <FileText className="w-3.5 h-3.5" />
                Relatório NIS2 / CRA
              </button>

              <button
                onClick={handleOpenMfaSetup}
                className="inline-flex items-center gap-1.5 border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 text-xs font-medium px-3 py-2 rounded-lg transition"
              >
                <KeyRound className="w-3.5 h-3.5" />
                MFA (2FA)
              </button>

              <button
                onClick={handleLogout}
                className="inline-flex items-center gap-1 text-slate-600 hover:text-rose-700 text-xs font-medium px-2 py-2 rounded-lg transition"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sair
              </button>
            </div>
          </div>
        </header>

        <main className="p-6 space-y-6 max-w-7xl w-full mx-auto">
          {dataError && (
            <div className="bg-rose-50 border border-rose-200 text-rose-800 text-xs font-medium px-4 py-3 rounded-lg flex items-center justify-between">
              <span>{dataError}</span>
              <button onClick={loadDashboard} className="underline font-semibold">
                Tentar novamente
              </button>
            </div>
          )}

          {actionMessage && (
            <div className="bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-medium px-4 py-3 rounded-lg flex items-center justify-between">
              <span>{actionMessage}</span>
              <button onClick={() => setActionMessage(null)} className="underline font-semibold">
                Fechar
              </button>
            </div>
          )}

          {activeView === 'dashboard' && (
            <>
              <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <button
                  type="button"
                  onClick={() =>
                    setKpiFilter((prev) => (prev === 'noncompliant' ? 'none' : 'noncompliant'))
                  }
                  className={`text-left bg-white p-5 rounded-xl border shadow-sm transition hover:border-emerald-400 ${
                    kpiFilter === 'noncompliant'
                      ? 'ring-2 ring-emerald-500 border-emerald-500'
                      : 'border-slate-200'
                  }`}
                >
                  <div className="flex items-center justify-between text-slate-500 text-xs font-semibold uppercase">
                    <span>Conformidade Patching</span>
                    <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  </div>
                  <div className="mt-3 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-slate-900">{complianceRate}%</span>
                    <span className="text-xs font-medium px-2 py-0.5 rounded bg-slate-100 text-slate-700">
                      {kpiFilter === 'noncompliant' ? 'Filtro ativo' : 'Filtrar não conformes'}
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-500">
                    {compliantEndpoints} de {totalEndpoints} equipamentos sem CVEs abertos
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    setKpiFilter((prev) => (prev === 'critical' ? 'none' : 'critical'))
                  }
                  className={`text-left bg-white p-5 rounded-xl border shadow-sm transition hover:border-rose-400 ${
                    kpiFilter === 'critical'
                      ? 'ring-2 ring-emerald-500 border-emerald-500'
                      : 'border-slate-200'
                  }`}
                >
                  <div className="flex items-center justify-between text-slate-500 text-xs font-semibold uppercase">
                    <span>CVEs Críticos / Altos</span>
                    <AlertTriangle className="w-4 h-4 text-rose-600" />
                  </div>
                  <div className="mt-3 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-slate-900">{openCriticalCount}</span>
                    <span className="text-xs font-medium bg-rose-50 text-rose-700 px-2 py-0.5 rounded">
                      {kevCount} KEV
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-500">
                    {kpiFilter === 'critical' ? 'A filtrar críticos/altos' : 'Clique para filtrar'}
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() => setActiveView('endpoints')}
                  className="text-left bg-white p-5 rounded-xl border border-slate-200 shadow-sm transition hover:border-blue-400"
                >
                  <div className="flex items-center justify-between text-slate-500 text-xs font-semibold uppercase">
                    <span>Equipamentos Ativos</span>
                    <Server className="w-4 h-4 text-blue-600" />
                  </div>
                  <div className="mt-3 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-slate-900">{totalEndpoints}</span>
                    <span className="text-xs font-medium bg-blue-50 text-blue-700 px-2 py-0.5 rounded">
                      Ver ativos
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-500">Telemetria real isolada por cliente</p>
                </button>

                <button
                  type="button"
                  onClick={() => setKpiFilter('none')}
                  className={`text-left bg-white p-5 rounded-xl border shadow-sm transition hover:border-emerald-400 ${
                    kpiFilter === 'none'
                      ? 'ring-2 ring-emerald-500 border-emerald-500'
                      : 'border-slate-200'
                  }`}
                >
                  <div className="flex items-center justify-between text-slate-500 text-xs font-semibold uppercase">
                    <span>Total CVEs Detetados</span>
                    <ShieldCheck className="w-4 h-4 text-emerald-600" />
                  </div>
                  <div className="mt-3 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-slate-900">{cves.length}</span>
                    <span className="text-xs font-medium bg-emerald-50 text-emerald-700 px-2 py-0.5 rounded">
                      Limpar filtros
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-500">OSV.dev + CISA KEV em tempo real</p>
                </button>
              </section>
            </>
          )}

          {(activeView === 'dashboard' || activeView === 'endpoints') && (
            <section className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-bold text-slate-900">
                    Equipamentos Geridos ({visibleEndpoints.length})
                  </h2>
                  <p className="text-xs text-slate-500">
                    Inventário real, telemetria de hardware, estado EOL, SBOM (CRA) e ações em massa
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {tenants[0] && (
                    <select
                      aria-label="Política de Automação"
                      value={tenants[0].auto_patch_policy || 'manual'}
                      onChange={(e) => handleUpdatePolicy(tenants[0].id, e.target.value)}
                      className="border border-slate-300 rounded-lg px-2.5 py-1.5 text-xs font-medium bg-slate-50"
                    >
                      <option value="manual">Automação: Manual</option>
                      <option value="kev_only">Automação: KEV (Pilot)</option>
                      <option value="critical_kev">Automação: KEV + Críticos (Pilot)</option>
                    </select>
                  )}
                  {selectedEndpointIds.length > 0 && (
                    <button
                      onClick={() => handleBulkPatch(selectedEndpointIds)}
                      disabled={bulkPatching}
                      className="bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-xs font-semibold px-3 py-1.5 rounded-lg transition"
                    >
                      {bulkPatching
                        ? 'A enviar...'
                        : `Atualizar Selecionados (${selectedEndpointIds.length})`}
                    </button>
                  )}
                  {visibleEndpoints.length > 0 && (
                    <button
                      onClick={() => handleBulkPatch(visibleEndpoints.map((e) => e.id))}
                      disabled={bulkPatching}
                      className="border border-emerald-600 text-emerald-700 hover:bg-emerald-50 disabled:opacity-50 text-xs font-semibold px-3 py-1.5 rounded-lg transition"
                    >
                      Atualizar Tudo
                    </button>
                  )}
                  {kpiFilter !== 'none' && (
                    <button
                      onClick={() => setKpiFilter('none')}
                      className="text-xs font-semibold text-emerald-700 underline"
                    >
                      Limpar filtro
                    </button>
                  )}
                </div>
              </div>

              {visibleEndpoints.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  Nenhum equipamento corresponde ao filtro selecionado.
                </div>
              ) : (
                <div className="divide-y divide-slate-200">
                  {visibleEndpoints.map((ep) => {
                    const activeJobsCount = jobs.filter(
                      (j) =>
                        j.endpoint_id === ep.id &&
                        (j.status === 'pending' || j.status === 'running')
                    ).length;
                    const hwExpanded = expandedHardwareIds.includes(ep.id);
                    const checked = selectedEndpointIds.includes(ep.id);
                    return (
                      <div key={ep.id} className="px-6 py-4 space-y-3">
                        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                          <div className="flex items-start gap-3">
                            <input
                              type="checkbox"
                              aria-label={`Selecionar ${ep.hostname}`}
                              checked={checked}
                              onChange={(e) =>
                                setSelectedEndpointIds((prev) =>
                                  e.target.checked
                                    ? [...prev, ep.id]
                                    : prev.filter((id) => id !== ep.id)
                                )
                              }
                              className="mt-1 rounded text-emerald-600 focus:ring-emerald-500"
                            />
                            <Server className="w-5 h-5 text-slate-400 mt-0.5" />
                            <div>
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-sm font-bold text-slate-900">
                                  {ep.hostname}
                                </span>
                                <span className="text-[11px] bg-slate-100 text-slate-600 px-2 py-0.5 rounded font-medium">
                                  {ep.ring}
                                </span>
                                {ep.status === 'isolated' ? (
                                  <span className="text-[11px] bg-rose-600 text-white px-2 py-0.5 rounded font-bold">
                                    ISOLADO DA REDE
                                  </span>
                                ) : (
                                  <span className="text-[11px] bg-emerald-50 text-emerald-700 px-2 py-0.5 rounded font-medium">
                                    Online
                                  </span>
                                )}
                                {activeJobsCount > 0 && (
                                  <span className="inline-flex items-center gap-1 text-[11px] bg-amber-100 text-amber-800 px-2 py-0.5 rounded font-semibold">
                                    <RefreshCw className="w-3 h-3 animate-spin" />
                                    Em execução ({activeJobsCount})
                                  </span>
                                )}
                                {ep.eol_status && (
                                  <span
                                    className={`text-[11px] px-2 py-0.5 rounded font-semibold ${
                                      ep.eol_status === 'EOL Expirado'
                                        ? 'bg-rose-100 text-rose-800'
                                        : ep.eol_status === 'EOL Próximo'
                                          ? 'bg-amber-100 text-amber-800'
                                          : 'bg-blue-50 text-blue-700'
                                    }`}
                                  >
                                    {ep.eol_status}
                                    {ep.eol_date ? ` (${ep.eol_date})` : ''}
                                  </span>
                                )}
                                {ep.reboot_required && (
                                  <span className="text-[11px] bg-amber-100 text-amber-800 px-2 py-0.5 rounded font-bold">
                                    Reinício Pendente
                                  </span>
                                )}
                              </div>
                              <p className="text-xs text-slate-500 mt-0.5 font-mono">
                                {ep.os_pretty || ep.os} • {ep.ip_address} • ID: {ep.id}
                              </p>
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              onClick={() =>
                                setExpandedHardwareIds((prev) =>
                                  prev.includes(ep.id)
                                    ? prev.filter((id) => id !== ep.id)
                                    : [...prev, ep.id]
                                )
                              }
                              className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 transition"
                            >
                              <Cpu className="w-3.5 h-3.5" />
                              {hwExpanded ? 'Ocultar Sistema' : 'Hardware'}
                            </button>

                            <button
                              onClick={() => handleOpenPackages(ep)}
                              className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 transition"
                            >
                              <Package className="w-3.5 h-3.5" />
                              Ver Pacotes
                            </button>

                            <button
                              onClick={() => handleDownloadSbom(ep)}
                              disabled={sbomDownloadingId === ep.id}
                              className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 disabled:opacity-50 transition"
                            >
                              <Download className="w-3.5 h-3.5" />
                              {sbomDownloadingId === ep.id ? 'A exportar...' : 'SBOM (CRA)'}
                            </button>

                            <button
                              onClick={() => handleTriggerScan(ep)}
                              disabled={scanningId === ep.id}
                              className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg border border-blue-200 text-blue-700 hover:bg-blue-50 disabled:opacity-50 transition"
                            >
                              <RefreshCw
                                className={`w-3.5 h-3.5 ${scanningId === ep.id ? 'animate-spin' : ''}`}
                              />
                              {scanningId === ep.id ? 'A analisar...' : 'Analisar agora'}
                            </button>

                            <button
                              onClick={() => handleToggleIsolation(ep.id)}
                              disabled={isolatingId === ep.id}
                              className={`inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg border transition disabled:opacity-50 ${
                                ep.status === 'isolated'
                                  ? 'border-emerald-600 text-emerald-700 hover:bg-emerald-50'
                                  : 'border-rose-200 text-rose-700 hover:bg-rose-50'
                              }`}
                            >
                              {ep.status === 'isolated' ? (
                                <>
                                  <Unlock className="w-3.5 h-3.5" />
                                  Libertar Máquina
                                </>
                              ) : (
                                <>
                                  <Lock className="w-3.5 h-3.5" />
                                  Isolar Rede
                                </>
                              )}
                            </button>
                          </div>
                        </div>

                        {hwExpanded && (
                          <div className="ml-8 bg-slate-50 border border-slate-200 rounded-lg p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                            <div>
                              <span className="text-slate-500 block">Sistema Operativo</span>
                              <span className="font-mono font-semibold text-slate-800">
                                {ep.os_pretty || ep.os}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500 block">CPU</span>
                              <span className="font-mono font-semibold text-slate-800">
                                {ep.cpu_model || 'N/D'}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500 block">RAM / GPU</span>
                              <span className="font-mono font-semibold text-slate-800">
                                {ep.ram_mb ? `${ep.ram_mb} MB` : 'N/D'} • {ep.gpu_model || 'N/D'}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500 block">Machine ID</span>
                              <span className="font-mono font-semibold text-slate-800 break-all">
                                {ep.machine_id || 'N/D'}
                              </span>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          )}

          {activeView === 'dashboard' && (
            <section className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-bold text-slate-900">
                    Vulnerabilidades Detetadas ({visibleCves.length})
                  </h2>
                  <p className="text-xs text-slate-500">
                    Aplique de imediato ou agende uma janela de manutenção por equipamento
                  </p>
                </div>
              </div>

              {visibleCves.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  Nenhuma vulnerabilidade encontrada para os filtros selecionados.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-600 uppercase">
                        <th className="py-3 px-6">CVE / Severidade</th>
                        <th className="py-3 px-6">Equipamento</th>
                        <th className="py-3 px-6">Pacote</th>
                        <th className="py-3 px-6">Versão Atual → Correção</th>
                        <th className="py-3 px-6 text-right">Ações</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-sm">
                      {visibleCves.map((cve) => (
                        <tr key={`${cve.id}-${cve.cve_id}`} className="hover:bg-slate-50">
                          <td className="py-3.5 px-6 font-medium">
                            <div className="flex flex-wrap items-center gap-2">
                              <a
                                href={cveExternalUrl(cve.cve_id)}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-blue-600 hover:underline inline-flex items-center gap-1 font-mono text-xs"
                              >
                                {cve.cve_id}
                                <ExternalLink className="w-3 h-3" />
                              </a>
                              <span
                                className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${severityBadgeClass(
                                  cve.severity
                                )}`}
                              >
                                {cve.severity}
                              </span>
                              {cve.is_kev && (
                                <span className="bg-rose-600 text-white text-[10px] font-bold px-1.5 py-0.5 rounded">
                                  KEV ATIVO
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-3.5 px-6 font-mono text-xs text-slate-700">
                            {cve.hostname}
                          </td>
                          <td className="py-3.5 px-6 text-xs text-slate-700">{cve.package_name}</td>
                          <td className="py-3.5 px-6 font-mono text-xs text-slate-600">
                            {cve.current_version} →{' '}
                            <span className="text-emerald-700 font-semibold">
                              {cve.fixed_version}
                            </span>
                          </td>
                          <td className="py-3.5 px-6 text-right">
                            {cve.status === 'open' && (
                              <div className="inline-flex items-center gap-2">
                                <button
                                  onClick={() => handleApplyPatch(cve.cve_id)}
                                  disabled={patchingCve === cve.cve_id}
                                  className="bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-xs font-semibold px-3 py-1.5 rounded-lg transition"
                                >
                                  {patchingCve === cve.cve_id ? 'A agendar...' : 'Aplicar Agora'}
                                </button>
                                <button
                                  onClick={() => setScheduleCve(cve)}
                                  className="inline-flex items-center gap-1 border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-semibold px-2.5 py-1.5 rounded-lg transition"
                                >
                                  <CalendarClock className="w-3.5 h-3.5" />
                                  Agendar
                                </button>
                              </div>
                            )}
                            {cve.status === 'patching' && (
                              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 bg-amber-50 px-3 py-1.5 rounded-lg">
                                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                A executar no agente...
                              </span>
                            )}
                            {cve.status === 'verified' && (
                              <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 bg-emerald-50 px-3 py-1.5 rounded-lg">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                Corrigido
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {(activeView === 'dashboard' || activeView === 'jobs') && (
            <section className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200">
                <h2 className="text-base font-bold text-slate-900">
                  Histórico de Jobs de Patching Remoto ({jobs.length})
                </h2>
                <p className="text-xs text-slate-500">
                  Execuções assinadas HMAC-SHA256, agendamentos e logs reais pós-patch
                </p>
              </div>
              {jobs.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  Nenhum job de patching registado ainda.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 uppercase">
                        <th className="py-2.5 px-6">Job ID</th>
                        <th className="py-2.5 px-6">Equipamento</th>
                        <th className="py-2.5 px-6">Pacote / CVE</th>
                        <th className="py-2.5 px-6">Versão / Agendamento</th>
                        <th className="py-2.5 px-6">Estado</th>
                        <th className="py-2.5 px-6 text-right">Log</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200">
                      {jobs.map((job) => (
                        <tr key={job.id} className="hover:bg-slate-50">
                          <td className="py-2.5 px-6 font-mono text-slate-700">{job.id}</td>
                          <td className="py-2.5 px-6 font-mono text-slate-700">{job.endpoint_id}</td>
                          <td className="py-2.5 px-6">
                            <span className="font-semibold text-slate-800">{job.package_name}</span>{' '}
                            <span className="font-mono text-slate-500">({job.cve_id})</span>
                          </td>
                          <td className="py-2.5 px-6 font-mono text-slate-600">
                            {job.installed_version ||
                              (job.scheduled_for ? `Agendado: ${job.scheduled_for}` : '—')}
                            {job.reboot_required && (
                              <span className="ml-2 bg-amber-100 text-amber-800 px-1.5 py-0.5 rounded font-sans font-semibold">
                                Reboot
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-6 font-semibold uppercase">{job.status}</td>
                          <td className="py-2.5 px-6 text-right">
                            <button
                              onClick={() => setSelectedJobLog(job)}
                              className="inline-flex items-center gap-1 border border-slate-300 px-2.5 py-1 rounded hover:bg-slate-50 text-slate-700 font-semibold"
                            >
                              <Terminal className="w-3 h-3" />
                              Ver Log
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {(activeView === 'dashboard' || activeView === 'audit') && (
            <section className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-bold text-slate-900">
                    Auditoria Imutável — NIS2 / RGPD 180d ({auditLogs.length})
                  </h2>
                  <p className="text-xs text-slate-500">
                    Registos append-only encadeados por SHA-256 para conformidade legal
                  </p>
                </div>
                <button
                  onClick={handleVerifyAuditChain}
                  disabled={verifyingAudit}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg border border-emerald-600 text-emerald-700 hover:bg-emerald-50 disabled:opacity-50 transition"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  {verifyingAudit ? 'A verificar...' : 'Verificar Integridade (SHA-256)'}
                </button>
              </div>

              {auditVerify && (
                <div
                  className={`px-6 py-3 text-xs font-semibold border-b ${
                    auditVerify.valid
                      ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                      : 'bg-rose-50 text-rose-800 border-rose-200'
                  }`}
                >
                  {auditVerify.valid
                    ? `Cadeia SHA-256 íntegra: ${auditVerify.checked_entries} registos verificados sem adulteração.`
                    : `ALERTA DE INTEGRIDADE: quebra detetada no registo #${auditVerify.broken_at_id}.`}
                </div>
              )}

              {auditLogs.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  Nenhum evento de auditoria registado.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 uppercase">
                        <th className="py-2.5 px-6">Ação</th>
                        <th className="py-2.5 px-6">Ator</th>
                        <th className="py-2.5 px-6">Alvo</th>
                        <th className="py-2.5 px-6">Base Legal</th>
                        <th className="py-2.5 px-6">Hash SHA-256</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200">
                      {auditLogs.slice(0, 20).map((log) => (
                        <tr key={log.id} className="hover:bg-slate-50">
                          <td className="py-2.5 px-6 font-mono font-semibold text-slate-800">
                            {log.action}
                          </td>
                          <td className="py-2.5 px-6 text-slate-700">{log.actor_id}</td>
                          <td className="py-2.5 px-6 font-mono text-slate-600">{log.target_id}</td>
                          <td className="py-2.5 px-6">
                            <span className="bg-slate-100 text-slate-700 px-1.5 py-0.5 rounded font-medium">
                              {log.legal_basis}
                            </span>
                          </td>
                          <td className="py-2.5 px-6 font-mono text-slate-500">
                            {log.entry_hash.slice(0, 16)}…
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </main>
      </div>

      {scheduleCve && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-md p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-base font-bold text-slate-900">Agendar Manutenção</h3>
              <button
                onClick={() => setScheduleCve(null)}
                className="text-slate-400 hover:text-slate-700 p-1"
                aria-label="Fechar agendamento"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <p className="text-xs text-slate-600">
              Pacote <span className="font-mono font-semibold">{scheduleCve.package_name}</span> (
              <span className="font-mono">{scheduleCve.cve_id}</span>) em{' '}
              <span className="font-mono font-semibold">{scheduleCve.hostname}</span>.
            </p>
            <form onSubmit={handleSchedulePatch} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Data e Hora de Execução
                </label>
                <input
                  type="datetime-local"
                  required
                  value={scheduleDateTime}
                  onChange={(e) => setScheduleDateTime(e.target.value)}
                  className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>
              <button
                type="submit"
                disabled={scheduleSubmitting}
                className="w-full bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-sm font-semibold py-2 rounded-lg transition"
              >
                {scheduleSubmitting ? 'A agendar...' : 'Confirmar Agendamento'}
              </button>
            </form>
          </div>
        </div>
      )}

      {selectedJobLog && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  Log de Execução — <span className="font-mono">{selectedJobLog.id}</span>
                </h3>
                <p className="text-xs text-slate-500">
                  {selectedJobLog.package_name} ({selectedJobLog.cve_id}) • Estado:{' '}
                  <span className="font-semibold uppercase">{selectedJobLog.status}</span>
                </p>
              </div>
              <button
                onClick={() => setSelectedJobLog(null)}
                className="text-slate-400 hover:text-slate-700 p-1"
                aria-label="Fechar log"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <pre className="bg-slate-900 text-emerald-300 text-xs font-mono p-4 rounded-lg overflow-auto max-h-80 whitespace-pre-wrap">
              {selectedJobLog.output_summary || 'Sem saída registada (job pendente ou agendado).'}
            </pre>
          </div>
        </div>
      )}

      {pkgModalEndpoint && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-3xl max-h-[85vh] flex flex-col">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  Pacotes Instalados —{' '}
                  <span className="font-mono">{pkgModalEndpoint.hostname}</span>
                </h3>
                <p className="text-xs text-slate-500">
                  {packages.length} pacotes recolhidos no último inventário
                </p>
              </div>
              <button
                onClick={() => setPkgModalEndpoint(null)}
                className="text-slate-400 hover:text-slate-700 p-1"
                aria-label="Fechar janela de pacotes"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="px-6 py-3 border-b border-slate-200 bg-slate-50">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={pkgSearch}
                  onChange={(e) => setPkgSearch(e.target.value)}
                  placeholder="Filtrar por nome ou versão (ex: openssl, curl, apt)..."
                  className="w-full pl-9 pr-3 py-1.5 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>
            </div>

            <div className="overflow-y-auto flex-1">
              {pkgLoading && (
                <div className="p-8 text-center text-xs text-slate-500">
                  A carregar inventário de pacotes...
                </div>
              )}
              {pkgError && (
                <div className="p-6 text-center text-xs text-rose-700">{pkgError}</div>
              )}
              {!pkgLoading && !pkgError && filteredPackages.length === 0 && (
                <div className="p-8 text-center text-xs text-slate-500">
                  Nenhum pacote encontrado para este equipamento.
                </div>
              )}
              {!pkgLoading && !pkgError && filteredPackages.length > 0 && (
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 uppercase sticky top-0">
                    <tr>
                      <th className="py-2.5 px-6">Pacote</th>
                      <th className="py-2.5 px-6">Versão</th>
                      <th className="py-2.5 px-6">Ecossistema</th>
                      <th className="py-2.5 px-6">Arq.</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 font-mono">
                    {filteredPackages.map((pkg) => (
                      <tr key={pkg.id} className="hover:bg-slate-50">
                        <td className="py-2 px-6 font-semibold text-slate-800">
                          {pkg.package_name}
                        </td>
                        <td className="py-2 px-6 text-slate-600">{pkg.version}</td>
                        <td className="py-2 px-6 text-slate-500">{pkg.ecosystem}</td>
                        <td className="py-2 px-6 text-slate-500">{pkg.architecture}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}

      {reportModalOpen && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-2xl p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  Relatório Executivo de Conformidade NIS2 / CRA / RGPD
                </h3>
                <p className="text-xs text-slate-500">
                  Retenção de auditoria: {reportData?.retention_policy_days ?? 180} dias
                </p>
              </div>
              <button
                onClick={() => setReportModalOpen(false)}
                className="text-slate-400 hover:text-slate-700 p-1"
                aria-label="Fechar relatório"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {reportLoading && (
              <div className="py-8 text-center text-xs text-slate-500">
                A gerar relatório de conformidade...
              </div>
            )}

            {!reportLoading && reportData && (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                    <div className="text-slate-500">Conformidade</div>
                    <div className="text-xl font-bold text-slate-900 mt-1">
                      {reportData.endpoints.compliance_rate_pct}%
                    </div>
                  </div>
                  <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                    <div className="text-slate-500">CVEs Abertos</div>
                    <div className="text-xl font-bold text-rose-700 mt-1">
                      {reportData.vulnerabilities.open} ({reportData.vulnerabilities.kev_open} KEV)
                    </div>
                  </div>
                  <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                    <div className="text-slate-500">Patches Verificados</div>
                    <div className="text-xl font-bold text-emerald-700 mt-1">
                      {reportData.patching.verified_jobs}
                    </div>
                  </div>
                  <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                    <div className="text-slate-500">Cadeia SHA-256</div>
                    <div className="text-xl font-bold text-emerald-700 mt-1">
                      {reportData.audit_chain.valid ? 'Íntegra' : 'Quebrada'}
                    </div>
                  </div>
                </div>

                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button
                    onClick={() => {
                      const blob = new Blob([JSON.stringify(reportData, null, 2)], {
                        type: 'application/json',
                      });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `relatorio-nis2-${reportData.scope_tenant_id}.json`;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="inline-flex items-center gap-1.5 border border-slate-300 px-3 py-1.5 rounded-lg font-semibold text-slate-700 hover:bg-slate-50"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Descarregar JSON
                  </button>
                  <button
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-1.5 bg-slate-900 text-white px-3 py-1.5 rounded-lg font-semibold hover:bg-slate-800"
                  >
                    <FileText className="w-3.5 h-3.5" />
                    Imprimir / PDF
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {mfaModalOpen && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-md p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-base font-bold text-slate-900">Configurar MFA (TOTP 2FA)</h3>
              <button
                onClick={() => setMfaModalOpen(false)}
                className="text-slate-400 hover:text-slate-700 p-1"
                aria-label="Fechar janela MFA"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {mfaError && (
              <div className="bg-rose-50 border border-rose-200 text-rose-700 text-xs px-3 py-2 rounded-lg">
                {mfaError}
              </div>
            )}
            {mfaSecret && (
              <div className="space-y-3 text-xs">
                <p className="text-slate-600">
                  Leia o código QR ou adicione a chave secreta na sua app autenticadora (Google Authenticator / FreeOTP):
                </p>
                {mfaQrUri && (
                  <div className="flex justify-center">
                    <img
                      src={mfaQrUri}
                      alt="Código QR MFA"
                      className="w-44 h-44 border border-slate-200 rounded-lg bg-white p-2"
                    />
                  </div>
                )}
                <div className="font-mono bg-slate-100 p-2.5 rounded border border-slate-200 break-all select-all text-slate-900">
                  {mfaSecret}
                </div>
                {mfaUri && (
                  <p className="font-mono text-[11px] text-slate-500 break-all">{mfaUri}</p>
                )}
              </div>
            )}
            <form onSubmit={handleConfirmMfa} className="space-y-3">
              <input
                type="text"
                required
                maxLength={6}
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="Código de 6 dígitos"
                className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
              <button
                type="submit"
                disabled={mfaLoading}
                className="w-full bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-sm font-semibold py-2 rounded-lg transition"
              >
                {mfaLoading ? 'A confirmar...' : 'Ativar MFA (2FA)'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
