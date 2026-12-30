import { FormEvent, useState } from "react";
import { api, ApiError, describeError } from "./api";
import { Badge, RolesView, Table } from "./views";
import { Button, CredentialBox, Field, Notice, SimpleForm } from "./forms";
import { useApi } from "./hooks";
import { PERMISSIONS, bpToPercent, percentToBp } from "./permissions";
import type { Device, Employee, Gateway, Role, Store } from "./types";

export interface SectionProps {
  token: string;
  storeId: string;
  version: number;
  changed: () => void;
  onExpired: () => void;
}

/** Estado de uma operação: texto de sucesso, erro e a operação em andamento. */
function useOperation(onExpired: () => void) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  async function run<T>(action: () => Promise<T>, success: string): Promise<T | undefined> {
    setBusy(true);
    setMessage(null);
    try {
      const result = await action();
      setMessage({ kind: "ok", text: success });
      return result;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onExpired();
      setMessage({ kind: "error", text: describeError(e) });
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, message, run, clear: () => setMessage(null) };
}

// ---------------------------------------------------------------- Lojas

export function StoresSection({ token, version, changed, onExpired }: Omit<SectionProps, "storeId">) {
  const { data, error } = useApi<Store[]>(token, "/stores", version, onExpired);
  const op = useOperation(onExpired);
  const [name, setName] = useState("");

  async function create(event: FormEvent) {
    event.preventDefault();
    const created = await op.run(() => api<unknown>("/stores", { method: "POST", token, body: { name } }), "Loja criada.");
    if (created !== undefined) {
      setName("");
      changed();
    }
  }

  return (
    <>
      <SimpleForm title="Nova loja" submitLabel="Criar loja" busy={op.busy} onSubmit={create}>
        <Field label="Nome da loja">
          <input value={name} onChange={(e) => setName(e.target.value)} minLength={2} maxLength={80} required />
        </Field>
      </SimpleForm>
      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}
      {error && <Notice kind="error" text={error} />}
      <Table
        empty="Nenhuma loja cadastrada."
        headers={["Loja", "Criada em"]}
        rows={(data ?? []).map((s) => [s.name, new Date(s.created_at).toLocaleDateString("pt-BR")])}
      />
    </>
  );
}

// ---------------------------------------------------------------- Funcionários

export function EmployeesSection(props: SectionProps) {
  const { token, storeId, version, changed, onExpired } = props;
  const employees = useApi<Employee[]>(token, storeId ? `/stores/${storeId}/employees` : null, version, onExpired);
  const roles = useApi<Role[]>(token, "/roles", version, onExpired);
  const op = useOperation(onExpired);
  const [selected, setSelected] = useState<string | null>(null);
  const [form, setForm] = useState({ username: "", display_name: "", password: "" });
  const current = (employees.data ?? []).find((e) => e.employee_id === selected) ?? null;

  async function create(event: FormEvent) {
    event.preventDefault();
    const done = await op.run(
      () => api<unknown>(`/stores/${storeId}/employees`, { method: "POST", token, body: form }),
      "Funcionário cadastrado.",
    );
    if (done !== undefined) {
      setForm({ username: "", display_name: "", password: "" });
      changed();
    }
  }

  return (
    <>
      <SimpleForm title="Novo funcionário" submitLabel="Cadastrar" busy={op.busy} onSubmit={create}>
        <div className="grid2">
          <Field label="Usuário">
            <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} minLength={3} maxLength={40} required />
          </Field>
          <Field label="Nome">
            <input value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} minLength={2} maxLength={80} required />
          </Field>
          <Field label="Senha inicial (mínimo 8)">
            <input type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} minLength={8} required />
          </Field>
        </div>
      </SimpleForm>

      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}
      {employees.error && <Notice kind="error" text={employees.error} />}

      <EmployeesTable
        rows={employees.data ?? []}
        onManage={(id) => {
          setSelected(id);
          op.clear();
        }}
      />

      {current && (
        <EmployeeDetail
          key={current.employee_id}
          employee={current}
          storeId={storeId}
          roles={roles.data ?? []}
          token={token}
          changed={changed}
          onExpired={onExpired}
          onClose={() => setSelected(null)}
        />
      )}
    </>
  );
}

function EmployeesTable({ rows, onManage }: { rows: Employee[]; onManage: (id: string) => void }) {
  return (
    <Table
      empty="Nenhum funcionário associado a esta loja."
      headers={["Usuário", "Nome", "Situação", "Funções", "Desconto máx.", "Ações"]}
      rows={rows.map((e) => [
        e.username,
        e.display_name,
        <Badge value={e.assignment === "removed" ? "removed" : e.status} />,
        e.roles.join(", ") || "—",
        bpToPercent(e.discount_limit_bp),
        <Button variant="ghost" onClick={() => onManage(e.employee_id)}>
          Gerenciar
        </Button>,
      ])}
    />
  );
}

function EmployeeDetail({
  employee,
  storeId,
  roles,
  token,
  changed,
  onExpired,
  onClose,
}: {
  employee: Employee;
  storeId: string;
  roles: Role[];
  token: string;
  changed: () => void;
  onExpired: () => void;
  onClose: () => void;
}) {
  const op = useOperation(onExpired);
  const [name, setName] = useState(employee.display_name);
  const [password, setPassword] = useState("");
  const [passwordAgain, setPasswordAgain] = useState("");
  const [roleId, setRoleId] = useState(roles[0]?.role_id ?? "");
  const [permission, setPermission] = useState(PERMISSIONS[0]);
  const [effect, setEffect] = useState<"allow" | "deny" | "none">("deny");
  const id = employee.employee_id;
  const blocked = employee.status === "blocked";

  async function act(action: () => Promise<unknown>, success: string) {
    const result = await op.run(action, success);
    if (result !== undefined) changed();
  }

  return (
    <section className="detail" aria-label={`Gerenciar ${employee.username}`}>
      <div className="row between">
        <h3>{employee.display_name} <span className="muted">({employee.username})</span></h3>
        <Button variant="ghost" onClick={onClose}>Fechar</Button>
      </div>
      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}

      <div className="row">
        <Button
          variant={blocked ? "primary" : "danger"}
          busy={op.busy}
          onClick={() => {
            if (!blocked && !window.confirm("Bloquear este funcionário? Ele perde o acesso ao caixa neste instante.")) return;
            void act(
              () => api(`/employees/${id}/blocked`, { method: "POST", token, body: { blocked: !blocked } }),
              blocked ? "Funcionário reativado." : "Funcionário bloqueado.",
            );
          }}
        >
          {blocked ? "Reativar" : "Bloquear"}
        </Button>
        <Button
          variant="danger"
          busy={op.busy}
          onClick={() => {
            if (!window.confirm("Remover o funcionário desta loja?")) return;
            void act(
              () => api(`/employees/${id}/assignment`, { method: "POST", token, body: { store: storeId, active: false } }),
              "Funcionário removido desta loja.",
            );
          }}
        >
          Remover desta loja
        </Button>
      </div>

      <SimpleForm
        title="Nome"
        submitLabel="Salvar nome"
        busy={op.busy}
        onSubmit={(e) => {
          e.preventDefault();
          void act(() => api(`/employees/${id}/name`, { method: "POST", token, body: { name } }), "Nome atualizado.");
        }}
      >
        <Field label="Nome de exibição">
          <input value={name} onChange={(e) => setName(e.target.value)} minLength={2} maxLength={80} required />
        </Field>
      </SimpleForm>

      <SimpleForm
        title="Trocar senha"
        submitLabel="Trocar senha"
        busy={op.busy}
        onSubmit={(e) => {
          e.preventDefault();
          if (password !== passwordAgain) {
            op.clear();
            return void window.alert("As senhas não coincidem.");
          }
          void act(
            async () => {
              await api(`/employees/${id}/password`, { method: "POST", token, body: { password } });
              setPassword("");
              setPasswordAgain("");
            },
            "Senha trocada. A nova senha vale na loja após a sincronização.",
          );
        }}
      >
        <div className="grid2">
          <Field label="Nova senha (mínimo 8)">
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={8} required />
          </Field>
          <Field label="Repita a senha">
            <input type="password" autoComplete="new-password" value={passwordAgain} onChange={(e) => setPasswordAgain(e.target.value)} minLength={8} required />
          </Field>
        </div>
      </SimpleForm>

      <div className="panel-form">
        <h3>Funções nesta loja</h3>
        <p className="muted">Atuais: {employee.roles.join(", ") || "nenhuma"}</p>
        <div className="row">
          <Field label="Função">
            <select value={roleId} onChange={(e) => setRoleId(e.target.value)}>
              {roles.map((r) => (
                <option key={r.role_id} value={r.role_id}>{r.name}</option>
              ))}
            </select>
          </Field>
          <Button busy={op.busy} onClick={() => void act(() => api(`/employees/${id}/roles`, { method: "POST", token, body: { store: storeId, role_id: roleId, assign: true } }), "Função atribuída.")}>
            Atribuir
          </Button>
          <Button variant="ghost" busy={op.busy} onClick={() => void act(() => api(`/employees/${id}/roles`, { method: "POST", token, body: { store: storeId, role_id: roleId, assign: false } }), "Função removida.")}>
            Remover
          </Button>
        </div>
      </div>

      <SimpleForm
        title="Exceção individual"
        submitLabel="Aplicar exceção"
        busy={op.busy}
        onSubmit={(e) => {
          e.preventDefault();
          void act(() => api(`/employees/${id}/overrides`, { method: "POST", token, body: { store: storeId, permission, effect } }), "Exceção aplicada.");
        }}
      >
        <div className="grid2">
          <Field label="Permissão">
            <select value={permission} onChange={(e) => setPermission(e.target.value)}>
              {PERMISSIONS.map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
          </Field>
          <Field label="Efeito">
            <select value={effect} onChange={(e) => setEffect(e.target.value as "allow" | "deny" | "none")}>
              <option value="deny">Negar (vence a função)</option>
              <option value="allow">Conceder</option>
              <option value="none">Remover exceção</option>
            </select>
          </Field>
        </div>
        <p className="muted">Permissões efetivas: {employee.permissions.length}. A negação vence qualquer função.</p>
      </SimpleForm>
    </section>
  );
}

// ---------------------------------------------------------------- Caixas

export function DevicesSection(props: SectionProps) {
  const { token, storeId, version, changed, onExpired } = props;
  const devices = useApi<Device[]>(token, storeId ? `/stores/${storeId}/devices` : null, version, onExpired);
  const op = useOperation(onExpired);
  const [label, setLabel] = useState("");
  const [credential, setCredential] = useState<{ title: string; value: string } | null>(null);

  async function authorize(event: FormEvent) {
    event.preventDefault();
    const result = await op.run(
      () => api<{ credential: string }>(`/stores/${storeId}/devices`, { method: "POST", token, body: { label } }),
      "Caixa autorizado.",
    );
    if (result) {
      setCredential({ title: `Credencial do caixa ${label}`, value: result.credential });
      setLabel("");
      changed();
    }
  }

  return (
    <>
      <SimpleForm title="Autorizar caixa" submitLabel="Autorizar" busy={op.busy} onSubmit={authorize}>
        <Field label="Identificação do caixa">
          <input value={label} onChange={(e) => setLabel(e.target.value)} minLength={2} maxLength={60} required />
        </Field>
      </SimpleForm>
      {credential && <CredentialBox title={credential.title} value={credential.value} onClose={() => setCredential(null)} />}
      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}
      {devices.error && <Notice kind="error" text={devices.error} />}
      <DeviceActions rows={devices.data ?? []} token={token} run={op.run} changed={changed} onCredential={setCredential} />
    </>
  );
}

function DeviceActions({
  rows,
  token,
  run,
  changed,
  onCredential,
}: {
  rows: Device[];
  token: string;
  run: <T>(action: () => Promise<T>, success: string) => Promise<T | undefined>;
  changed: () => void;
  onCredential: (c: { title: string; value: string }) => void;
}) {
  return (
    <Table
      empty="Nenhum caixa cadastrado nesta loja."
      headers={["Caixa", "Situação", "Versão", "Cadastrado em", "Ações"]}
      rows={rows.map((d) => [
        d.label,
        <Badge value={d.status} />,
        String(d.version),
        new Date(d.created_at).toLocaleDateString("pt-BR"),
        d.status === "active" ? (
          <div className="row">
            <Button
              variant="ghost"
              onClick={async () => {
                if (!window.confirm(`Gerar nova credencial para ${d.label}? A credencial atual deixa de funcionar após a sincronização.`)) return;
                const result = await run(
                  () => api<{ credential: string }>(`/devices/${d.device_id}/rotate`, { method: "POST", token, body: {} }),
                  "Credencial trocada.",
                );
                if (result) {
                  onCredential({ title: `Nova credencial do caixa ${d.label}`, value: result.credential });
                  changed();
                }
              }}
            >
              Trocar credencial
            </Button>
            <Button
              variant="danger"
              onClick={async () => {
                if (!window.confirm(`Revogar o caixa ${d.label}? Ele deixa de operar após a sincronização.`)) return;
                if ((await run(() => api(`/devices/${d.device_id}/revoke`, { method: "POST", token, body: {} }), "Caixa revogado.")) !== undefined) changed();
              }}
            >
              Revogar
            </Button>
          </div>
        ) : (
          "—"
        ),
      ])}
    />
  );
}

// ---------------------------------------------------------------- Gateways

export function GatewaysSection(props: SectionProps) {
  const { token, storeId, version, changed, onExpired } = props;
  const gateways = useApi<Gateway[]>(token, storeId ? `/stores/${storeId}/gateways` : null, version, onExpired);
  const op = useOperation(onExpired);
  const [credential, setCredential] = useState<{ title: string; value: string } | null>(null);

  async function emit() {
    const result = await op.run(
      () => api<{ token: string }>(`/stores/${storeId}/gateways`, { method: "POST", token, body: {} }),
      "Gateway emitido.",
    );
    if (result) {
      setCredential({ title: "Credencial do gateway desta loja", value: result.token });
      changed();
    }
  }

  return (
    <>
      <div className="row">
        <Button busy={op.busy} onClick={emit}>Emitir gateway</Button>
      </div>
      {credential && <CredentialBox title={credential.title} value={credential.value} onClose={() => setCredential(null)} />}
      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}
      {gateways.error && <Notice kind="error" text={gateways.error} />}
      <Table
        empty="Nenhum gateway emitido para esta loja."
        headers={["Gateway", "Situação", "Criado em", "Ações"]}
        rows={(gateways.data ?? []).map((g) => [
          <code>{g.gateway_id.slice(0, 8)}</code>,
          <Badge value={g.status} />,
          new Date(g.created_at).toLocaleDateString("pt-BR"),
          g.status === "active" ? (
            <Button
              variant="danger"
              onClick={async () => {
                if (!window.confirm("Revogar este gateway? A loja deixa de sincronizar com ele.")) return;
                if ((await op.run(() => api(`/gateways/${g.gateway_id}/revoke`, { method: "POST", token, body: {} }), "Gateway revogado.")) !== undefined) changed();
              }}
            >
              Revogar
            </Button>
          ) : (
            "—"
          ),
        ])}
      />
    </>
  );
}

// ---------------------------------------------------------------- Funções

export function RolesSection({ token, version, changed, onExpired }: Omit<SectionProps, "storeId">) {
  const roles = useApi<Role[]>(token, "/roles", version, onExpired);
  const op = useOperation(onExpired);
  const [name, setName] = useState("");
  const [percent, setPercent] = useState("5");
  const [chosen, setChosen] = useState<string[]>(["sales.perform"]);
  const [editing, setEditing] = useState<string | null>(null);

  async function create(event: FormEvent) {
    event.preventDefault();
    const bp = percentToBp(percent);
    if (bp === null) return void window.alert("Informe um percentual entre 0 e 100.");
    const done = await op.run(
      () => api<unknown>("/roles", { method: "POST", token, body: { name, max_discount_bp: bp, permissions: chosen } }),
      "Função criada.",
    );
    if (done !== undefined) {
      setName("");
      changed();
    }
  }

  return (
    <>
      <SimpleForm title="Nova função" submitLabel="Criar função" busy={op.busy} onSubmit={create}>
        <div className="grid2">
          <Field label="Nome da função">
            <input value={name} onChange={(e) => setName(e.target.value)} minLength={2} maxLength={60} required />
          </Field>
          <Field label="Desconto máximo (%)">
            <input inputMode="decimal" value={percent} onChange={(e) => setPercent(e.target.value)} required />
          </Field>
        </div>
        <PermissionPicker value={chosen} onChange={setChosen} />
      </SimpleForm>

      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}
      {roles.error && <Notice kind="error" text={roles.error} />}

      <RolesView rows={roles.data ?? []} />
      <div className="row wrap">
        {(roles.data ?? []).map((r) => (
          <div key={r.role_id} className="chip-row">
            <Button variant="ghost" onClick={() => setEditing(editing === r.role_id ? null : r.role_id)}>
              Editar {r.name}
            </Button>
            <Button
              variant="danger"
              onClick={async () => {
                if (!window.confirm(`Excluir a função ${r.name}? Só é possível se nenhum funcionário a usar.`)) return;
                if ((await op.run(() => api(`/roles/${r.role_id}/delete`, { method: "POST", token, body: {} }), "Função excluída.")) !== undefined) changed();
              }}
            >
              Excluir {r.name}
            </Button>
          </div>
        ))}
      </div>

      {editing && (roles.data ?? []).find((r) => r.role_id === editing) && (
        <RoleEditor
          key={editing}
          role={(roles.data ?? []).find((r) => r.role_id === editing)!}
          token={token}
          op={op}
          changed={changed}
        />
      )}
    </>
  );
}

function RoleEditor({
  role,
  token,
  op,
  changed,
}: {
  role: Role;
  token: string;
  op: ReturnType<typeof useOperation>;
  changed: () => void;
}) {
  const [permissions, setPermissions] = useState<string[]>(role.permissions);
  const [percent, setPercent] = useState(String(role.max_discount_bp / 100));

  return (
    <section className="detail" aria-label={`Editar ${role.name}`}>
      <h3>Editar {role.name}</h3>
      {op.message && <Notice kind={op.message.kind} text={op.message.text} />}
      <SimpleForm
        title="Permissões"
        submitLabel="Salvar permissões"
        busy={op.busy}
        onSubmit={async (e) => {
          e.preventDefault();
          if ((await op.run(() => api(`/roles/${role.role_id}/permissions`, { method: "POST", token, body: { permissions } }), "Permissões salvas.")) !== undefined) changed();
        }}
      >
        <PermissionPicker value={permissions} onChange={setPermissions} />
      </SimpleForm>
      <SimpleForm
        title="Desconto máximo"
        submitLabel="Salvar limite"
        busy={op.busy}
        onSubmit={async (e) => {
          e.preventDefault();
          const bp = percentToBp(percent);
          if (bp === null) return void window.alert("Informe um percentual entre 0 e 100.");
          if ((await op.run(() => api(`/roles/${role.role_id}/limit`, { method: "POST", token, body: { max_discount_bp: bp } }), "Limite salvo.")) !== undefined) changed();
        }}
      >
        <Field label="Desconto máximo (%)">
          <input inputMode="decimal" value={percent} onChange={(e) => setPercent(e.target.value)} required />
        </Field>
      </SimpleForm>
    </section>
  );
}

function PermissionPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  return (
    <fieldset className="perms">
      <legend>Permissões</legend>
      {PERMISSIONS.map((p) => (
        <label key={p} className="check">
          <input
            type="checkbox"
            checked={value.includes(p)}
            onChange={(e) => onChange(e.target.checked ? [...value, p] : value.filter((x) => x !== p))}
          />
          {p}
        </label>
      ))}
    </fieldset>
  );
}

