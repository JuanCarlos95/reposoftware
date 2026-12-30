import { FormEvent, ReactNode, useState } from "react";

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      {label}
      {children}
    </label>
  );
}

export function Button({
  children,
  busy,
  variant = "primary",
  type = "button",
  onClick,
}: {
  children: ReactNode;
  busy?: boolean;
  variant?: "primary" | "danger" | "ghost";
  type?: "button" | "submit";
  onClick?: () => void;
}) {
  return (
    <button type={type} className={`btn btn-${variant}`} disabled={busy} onClick={onClick}>
      {busy ? "Aguarde…" : children}
    </button>
  );
}

/** Feedback de operação: sucesso ou erro, com aria-live para leitores de tela. */
export function Notice({ kind, text }: { kind: "ok" | "error"; text: string }) {
  return (
    <p className={kind === "ok" ? "notice ok" : "notice error"} role={kind === "error" ? "alert" : "status"}>
      {text}
    </p>
  );
}

/**
 * Credencial mostrada uma única vez (caixa, gateway). Não é guardada pelo painel:
 * ao fechar, some da tela e não pode ser recuperada.
 */
export function CredentialBox({
  title,
  value,
  onClose,
}: {
  title: string;
  value: string;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <section className="credential" aria-label={title}>
      <strong>{title}</strong>
      <p className="muted">
        Guarde agora. Esta credencial aparece somente nesta tela e não pode ser consultada depois.
      </p>
      <code className="secret">{value}</code>
      <div className="row">
        <Button variant="ghost" onClick={copy}>
          {copied ? "Copiado" : "Copiar"}
        </Button>
        <Button variant="ghost" onClick={onClose}>
          Já guardei, fechar
        </Button>
      </div>
    </section>
  );
}

/** Formulário simples: campos controlados e envio assíncrono. */
export function SimpleForm({
  title,
  submitLabel,
  busy,
  onSubmit,
  children,
}: {
  title: string;
  submitLabel: string;
  busy: boolean;
  onSubmit: (event: FormEvent) => void;
  children: ReactNode;
}) {
  return (
    <form className="panel-form" onSubmit={onSubmit}>
      <h3>{title}</h3>
      {children}
      <div className="row">
        <Button type="submit" busy={busy}>
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}
