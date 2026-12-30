// Cliente da API do painel. O token de sessão fica apenas em memória (não vai para localStorage).

export const API_BASE: string =
  (import.meta.env.VITE_API_URL as string | undefined) ?? "https://127.0.0.1:8081";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

interface RequestOptions {
  method?: "GET" | "POST";
  token?: string | null;
  body?: unknown;
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers["content-type"] = "application/json";
  if (options.token) headers["authorization"] = `Bearer ${options.token}`;

  const response = await fetch(`${API_BASE}/api/v1/admin${path}`, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  if (!response.ok) {
    const text = await response.text();
    throw new ApiError(response.status, text || response.statusText);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** Mensagem curta e segura para exibir ao administrador, por código de status. */
export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 401:
        return "Sessão inválida ou expirada. Entre novamente.";
      case 403:
        return "Acesso recusado.";
      case 404:
        return "Não encontrado nesta empresa.";
      case 400:
      case 409:
        // Mensagens de validação e de conflito vêm do servidor e não contêm dados sensíveis.
        return error.message || "Operação não permitida.";
      case 423:
        return "Muitas tentativas. Aguarde alguns minutos.";
      default:
        return "Não foi possível concluir a operação. Tente novamente.";
    }
  }
  return "Sem conexão com o servidor central.";
}
