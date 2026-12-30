import { invoke } from "@tauri-apps/api/core";

// Tipos espelham as respostas dos comandos em src-tauri/src/main.rs.
export interface OperatorView {
  employee_id: string;
  expires_at: number;
}

export interface StationStatus {
  configured: boolean;
  has_credential: boolean;
  station_label: string | null;
  local_base_url: string | null;
  operator: OperatorView | null;
}

export interface StationConfigInput {
  local_base_url: string;
  ca_cert_pem: string | null;
  station_label: string;
}

/** Erros chegam do Rust como texto seguro, sem senha, token ou credencial. */
export async function stationStatus(): Promise<StationStatus> {
  return invoke<StationStatus>("station_status");
}

export async function saveStation(config: StationConfigInput, credential: string): Promise<void> {
  return invoke<void>("save_station", { config, credential });
}

export async function login(username: string, password: string): Promise<OperatorView> {
  return invoke<OperatorView>("login", { username, password });
}

export async function logout(): Promise<void> {
  return invoke<void>("logout");
}

export function errorText(error: unknown): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return "Ocorreu um erro inesperado.";
}
