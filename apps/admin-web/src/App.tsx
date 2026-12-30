import { FormEvent, useEffect, useState } from "react";
import { api, ApiError, describeError } from "./api";
import { AuditView, SyncView } from "./views";
import { Button, Field, Notice } from "./forms";
import { useApi } from "./hooks";
import { DevicesSection, EmployeesSection, GatewaysSection, RolesSection, StoresSection } from "./sections";
import type { AuditRow, Session, Store, SyncSummary } from "./types";

type Tab = "lojas" | "funcionarios" | "caixas" | "gateways" | "sincronizacao" | "funcoes" | "auditoria";

const TABS: { id: Tab; label: string; perStore: boolean }[] = [
  { id: "lojas", label: "Lojas", perStore: false },
  { id: "funcionarios", label: "Funcionários", perStore: true },
  { id: "caixas", label: "Caixas", perStore: true },
  { id: "gateways", label: "Gateways", perStore: true },
  { id: "sincronizacao", label: "Sincronização", perStore: true },
  { id: "funcoes", label: "Funções", perStore: false },
  { id: "auditoria", label: "Auditoria", perStore: false },
];

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  if (!session) return <Login onLogin={setSession} />;
  return <Panel session={session} onExpired={() => setSession(null)} />;
}

function Login({ onLogin }: { onLogin: (s: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const session = await api<Session>("/login", { method: "POST", body: { username, password } });
      setPassword("");
      onLogin(session);
    } catch (e) {
      setError(e instanceof ApiError && e.status === 401 ? "Usuário ou senha incorretos." : describeError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <h1>Loja SaaS</h1>
      <p className="muted">Administração da empresa</p>
      <form onSubmit={submit} className="card">
        <Field label="Usuário">
          <input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
        </Field>
        <Field label="Senha">
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </Field>
        {error && <Notice kind="error" text={error} />}
        <Button type="submit" busy={busy}>Entrar</Button>
      </form>
    </main>
  );
}

function Panel({ session, onExpired }: { session: Session; onExpired: () => void }) {
  const [version, setVersion] = useState(0);
  const [storeId, setStoreId] = useState("");
  const [tab, setTab] = useState<Tab>("lojas");
  const changed = () => setVersion((v) => v + 1);
  const current = TABS.find((t) => t.id === tab)!;

  const stores = useApi<Store[]>(session.token, "/stores", version, onExpired);
  const storeList = stores.data ?? [];

  // Seleciona a primeira loja quando as lojas chegam (ou quando a selecionada some).
  useEffect(() => {
    if (storeList.length > 0 && !storeList.some((s) => s.store_id === storeId)) {
      setStoreId(storeList[0].store_id);
    }
  }, [storeList, storeId]);

  const sync = useApi<SyncSummary>(
    session.token,
    tab === "sincronizacao" && storeId ? `/stores/${storeId}/sync` : null,
    version,
    onExpired,
  );
  const audit = useApi<AuditRow[]>(session.token, tab === "auditoria" ? "/audit?limit=100" : null, version, onExpired);

  async function logout() {
    try {
      await api<void>("/logout", { method: "POST", token: session.token });
    } catch {
      // Sem conexão, a sessão local ainda é encerrada.
    }
    onExpired();
  }

  const props = { token: session.token, storeId, version, changed, onExpired };

  return (
    <div className="shell">
      <header className="topbar">
        <strong>Loja SaaS</strong>
        <span className="muted">{session.username}</span>
        <Button variant="ghost" onClick={logout}>Sair</Button>
      </header>

      {current.perStore && (
        <div className="controls">
          <Field label="Loja">
            <select value={storeId} onChange={(e) => setStoreId(e.target.value)} disabled={storeList.length === 0}>
              {storeList.map((s) => (
                <option key={s.store_id} value={s.store_id}>{s.name}</option>
              ))}
            </select>
          </Field>
        </div>
      )}

      <nav className="tabs" aria-label="Seções">
        {TABS.map((t) => (
          <button
            key={t.id}
            className={t.id === tab ? "tab active" : "tab"}
            aria-current={t.id === tab ? "page" : undefined}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </nav>

      <main className="content">
        {tab === "lojas" && <StoresSection token={session.token} version={version} changed={changed} onExpired={onExpired} />}
        {tab === "funcionarios" && <EmployeesSection {...props} />}
        {tab === "caixas" && <DevicesSection {...props} />}
        {tab === "gateways" && <GatewaysSection {...props} />}
        {tab === "sincronizacao" && (
          <>
            {sync.error && <Notice kind="error" text={sync.error} />}
            {sync.loading && <p className="muted">Carregando…</p>}
            {sync.data && <SyncView summary={sync.data} />}
          </>
        )}
        {tab === "funcoes" && <RolesSection token={session.token} version={version} changed={changed} onExpired={onExpired} />}
        {tab === "auditoria" && (
          <>
            {audit.error && <Notice kind="error" text={audit.error} />}
            {audit.loading && <p className="muted">Carregando…</p>}
            {audit.data && <AuditView rows={audit.data} />}
          </>
        )}
        {current.perStore && storeList.length === 0 && stores.data && (
          <p className="muted">Crie uma loja na seção Lojas para começar.</p>
        )}
      </main>
    </div>
  );
}
