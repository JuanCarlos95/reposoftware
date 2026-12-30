import { FormEvent, useEffect, useState } from "react";
import { errorText, login, logout, saveStation, stationStatus, StationStatus } from "./api";
import { applyTheme, readTheme, ThemeChoice } from "./theme";

type Screen = "loading" | "setup" | "login" | "caixa";

export default function App() {
  const [status, setStatus] = useState<StationStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [theme, setTheme] = useState<ThemeChoice>(readTheme());

  async function refresh() {
    try {
      setStatus(await stationStatus());
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  function changeTheme(choice: ThemeChoice) {
    applyTheme(choice);
    setTheme(choice);
  }

  const screen: Screen = !status
    ? "loading"
    : !status.configured || !status.has_credential
      ? "setup"
      : status.operator
        ? "caixa"
        : "login";

  return (
    <div className="app">
      <header className="topbar">
        <strong>Loja SaaS Caixa</strong>
        {status?.station_label && <span className="muted">{status.station_label}</span>}
        <label className="theme">
          Tema
          <select value={theme} onChange={(e) => changeTheme(e.target.value as ThemeChoice)}>
            <option value="system">Sistema</option>
            <option value="light">Claro</option>
            <option value="dark">Escuro</option>
          </select>
        </label>
      </header>

      <main className="content">
        {error && <p className="notice error" role="alert">{error}</p>}
        {screen === "loading" && <p className="muted">Carregando…</p>}
        {screen === "setup" && <SetupScreen onDone={refresh} />}
        {screen === "login" && <LoginScreen onDone={refresh} />}
        {screen === "caixa" && status?.operator && (
          <CaixaScreen
            operatorId={status.operator.employee_id}
            expiresAt={status.operator.expires_at}
            onLogout={async () => {
              await logout();
              await refresh();
            }}
          />
        )}
      </main>
    </div>
  );
}

function SetupScreen({ onDone }: { onDone: () => Promise<void> }) {
  const [url, setUrl] = useState("https://");
  const [label, setLabel] = useState("Caixa 1");
  const [ca, setCa] = useState("");
  const [credential, setCredential] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await saveStation(
        { local_base_url: url.trim(), ca_cert_pem: ca.trim() || null, station_label: label.trim() },
        credential,
      );
      setCredential("");
      await onDone();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={submit}>
      <h1>Configuração do caixa</h1>
      <p className="muted">
        Informe o endereço do servidor local da loja e a credencial deste caixa, entregue pelo administrador.
        A credencial é guardada no cofre do Windows e não aparece novamente nesta tela.
      </p>
      <Field label="Endereço do servidor local (https://)">
        <input value={url} onChange={(e) => setUrl(e.target.value)} required />
      </Field>
      <Field label="Nome deste caixa">
        <input value={label} onChange={(e) => setLabel(e.target.value)} minLength={2} maxLength={60} required />
      </Field>
      <Field label="Certificado da loja (CA, opcional, em PEM)">
        <textarea rows={4} value={ca} onChange={(e) => setCa(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
      </Field>
      <Field label="Credencial do caixa">
        <input type="password" autoComplete="off" value={credential} onChange={(e) => setCredential(e.target.value)} required />
      </Field>
      {error && <p className="notice error" role="alert">{error}</p>}
      <button type="submit" disabled={busy}>{busy ? "Verificando servidor…" : "Salvar configuração"}</button>
    </form>
  );
}

function LoginScreen({ onDone }: { onDone: () => Promise<void> }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(username, password);
      setPassword("");
      await onDone();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card narrow" onSubmit={submit}>
      <h1>Entrar no caixa</h1>
      <Field label="Usuário">
        <input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
      </Field>
      <Field label="Senha">
        <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </Field>
      {error && <p className="notice error" role="alert">{error}</p>}
      <button type="submit" disabled={busy}>{busy ? "Entrando…" : "Entrar"}</button>
    </form>
  );
}

function CaixaScreen({
  operatorId,
  expiresAt,
  onLogout,
}: {
  operatorId: string;
  expiresAt: number;
  onLogout: () => Promise<void>;
}) {
  const [error, setError] = useState<string | null>(null);
  const until = new Date(expiresAt * 1000).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
  return (
    <section className="card">
      <div className="row between">
        <h1>Caixa aberto</h1>
        <button
          className="ghost"
          onClick={async () => {
            try {
              await onLogout();
            } catch (e) {
              setError(errorText(e));
            }
          }}
        >
          Sair
        </button>
      </div>
      <p className="muted">
        Operador <code>{operatorId.slice(0, 8)}</code> · sessão válida até {until}
      </p>
      {error && <p className="notice error" role="alert">{error}</p>}
      <div className="placeholder">
        <strong>Vendas</strong>
        <p className="muted">Venda, leitura de código de barras e pagamentos entram na próxima etapa.</p>
      </div>
    </section>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return <label className="field">{label}{children}</label>;
}
