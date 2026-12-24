export interface Tenant {
  id: string;
  name: string;
  sector: string;
  maintenanceWindow: string;
  autoRebootAllowed: boolean;
}

export interface EndpointAsset {
  id: string;
  tenantId: string;
  hostname: string;
  os: 'Windows 11 Pro' | 'Windows Server 2022' | 'Ubuntu 24.04 LTS' | 'Debian 12';
  ipAddress: string;
  status: 'online' | 'offline' | 'isolated';
  pendingPatches: number;
  criticalCves: number;
  lastSeen: string;
  ring: 'Pilot (Canary)' | 'Production';
}

export interface VulnerabilityItem {
  cveId: string;
  tenantId: string;
  hostname: string;
  packageName: string;
  currentVersion: string;
  fixedVersion: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  isKev: boolean;
  status: 'open' | 'patching' | 'verified';
}

export interface SecurityAlert {
  id: string;
  tenantId: string;
  timestamp: string;
  hostname: string;
  ruleTitle: string;
  actionTaken: string;
  severity: 'critical' | 'high';
}
