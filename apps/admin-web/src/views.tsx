import type { ReactNode } from "react";
import type { AuditRow, Device, Employee, Gateway, Role, SyncSummary } from "./types";

/** Tabela que vira lista empilhada em telas pequenas (ver styles.css). */
export function Table({ headers, rows, empty }: { headers: string[]; rows: ReactNode[][]; empty: string }) {
  if (rows.length === 0) return <p className="muted">{empty}</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((cells, i) => (
            <tr key={i}>
              {cells.map((cell, j) => (
                <td key={j} data-label={headers[j]}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const statusLabel: Record<string, string> = {
  active: "ativo",
  blocked: "bloqueado",
  revoked: "revogado",
  removed: "removido",
};

export function Badge({ value }: { value: string }) {
  return <span className={`badge badge-${value}`}>{statusLabel[value] ?? value}</span>;
}

const bpToPercent = (bp: number) => `${(bp / 100).toFixed(bp % 100 === 0 ? 0 : 2)}%`;

export function EmployeesView({ rows }: { rows: Employee[] }) {
  return (
    <Table
      empty="Nenhum funcionário associado a esta loja."
      headers={["Usuário", "Nome", "Situação", "Funções", "Desconto máx.", "Permissões"]}
      rows={rows.map((e) => [
        e.username,
        e.display_name,
        <Badge value={e.assignment === "removed" ? "removed" : e.status} />,
        e.roles.join(", ") || "—",
        bpToPercent(e.discount_limit_bp),
        <span className="muted">{e.permissions.length} permissões</span>,
      ])}
    />
  );
}

export function DevicesView({ rows }: { rows: Device[] }) {
  return (
    <Table
      empty="Nenhum caixa cadastrado nesta loja."
      headers={["Caixa", "Situação", "Versão", "Cadastrado em", "Revogado em"]}
      rows={rows.map((d) => [
        d.label,
        <Badge value={d.status} />,
        String(d.version),
        new Date(d.created_at).toLocaleString("pt-BR"),
        d.revoked_at ? new Date(d.revoked_at).toLocaleString("pt-BR") : "—",
      ])}
    />
  );
}

export function GatewaysView({ rows }: { rows: Gateway[] }) {
  return (
    <Table
      empty="Nenhum gateway cadastrado nesta loja."
      headers={["Gateway", "Situação", "Criado em", "Revogado em"]}
      rows={rows.map((g) => [
        <code>{g.gateway_id.slice(0, 8)}</code>,
        <Badge value={g.status} />,
        new Date(g.created_at).toLocaleString("pt-BR"),
        g.revoked_at ? new Date(g.revoked_at).toLocaleString("pt-BR") : "—",
      ])}
    />
  );
}

export function SyncView({ summary }: { summary: SyncSummary }) {
  return (
    <dl className="summary">
      <div>
        <dt>Versão mais recente do cadastro</dt>
        <dd>{summary.latest_version}</dd>
      </div>
      <div>
        <dt>Caixas ativos</dt>
        <dd>{summary.active_devices}</dd>
      </div>
      <div>
        <dt>Gateways ativos</dt>
        <dd>{summary.active_gateways}</dd>
      </div>
      <div>
        <dt>Funcionários ativos nesta loja</dt>
        <dd>{summary.active_employees}</dd>
      </div>
      <p className="muted note">
        O central sabe quais alterações existem, mas não quando cada loja as recebeu. A conferência de
        recebimento depende do próximo pull de cada servidor local.
      </p>
    </dl>
  );
}

export function RolesView({ rows }: { rows: Role[] }) {
  return (
    <Table
      empty="Nenhuma função cadastrada."
      headers={["Função", "Desconto máx.", "Permissões"]}
      rows={rows.map((r) => [r.name, bpToPercent(r.max_discount_bp), r.permissions.join(", ")])}
    />
  );
}

export function AuditView({ rows }: { rows: AuditRow[] }) {
  return (
    <Table
      empty="Nenhuma alteração de acesso registrada."
      headers={["Quando", "Quem", "Ação", "Alvo", "Detalhe"]}
      rows={rows.map((a) => [
        new Date(a.at).toLocaleString("pt-BR"),
        <code>{a.actor === "host" ? "administrador de host" : a.actor.slice(0, 8)}</code>,
        a.action,
        <code>{a.target.slice(0, 8)}</code>,
        a.detail || "—",
      ])}
    />
  );
}
