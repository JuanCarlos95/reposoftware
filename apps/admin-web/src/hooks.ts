import { useEffect, useState } from "react";
import { api, ApiError, describeError } from "./api";

/**
 * Carrega dados de uma rota do painel. `version` força nova leitura após uma alteração.
 * Um 401 chama `onExpired` para encerrar a sessão local.
 */
export function useApi<T>(
  token: string,
  path: string | null,
  version: number,
  onExpired: () => void,
): { data: T | null; error: string | null; loading: boolean } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!path) return;
    let alive = true;
    setLoading(true);
    setError(null);
    api<T>(path, { token })
      .then((result) => {
        if (alive) setData(result);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        if (e instanceof ApiError && e.status === 401) onExpired();
        setError(describeError(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
    // onExpired é estável o bastante para este fluxo; não entra na dependência.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, path, version]);

  return { data, error, loading };
}
