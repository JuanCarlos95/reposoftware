// Formas das respostas de /api/v1/admin. Espelham os tipos do servidor central.

export interface Session {
  token: string;
  expires_at: string;
  username: string;
  tenant_id: string;
}

export interface Store {
  store_id: string;
  name: string;
  created_at: string;
}

export interface Employee {
  employee_id: string;
  username: string;
  display_name: string;
  status: "active" | "blocked";
  assignment: "active" | "removed";
  roles: string[];
  permissions: string[];
  discount_limit_bp: number;
  version: number;
}

export interface Device {
  device_id: string;
  label: string;
  status: "active" | "revoked";
  version: number;
  created_at: string;
  revoked_at: string | null;
}

export interface Gateway {
  gateway_id: string;
  status: "active" | "revoked";
  created_at: string;
  revoked_at: string | null;
}

export interface SyncSummary {
  latest_version: number;
  active_devices: number;
  active_gateways: number;
  active_employees: number;
}

export interface Role {
  role_id: string;
  name: string;
  max_discount_bp: number;
  permissions: string[];
}

export interface AuditRow {
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
}
