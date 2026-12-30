-- Etapa 2: RBAC. Funções, permissões por função, concessões individuais por loja e auditoria.

CREATE TABLE IF NOT EXISTS rbac_permissions (
    code TEXT PRIMARY KEY
);
INSERT INTO rbac_permissions (code) VALUES
    ('sales.perform'),
    ('sales.cancel'),
    ('sales.view_history'),
    ('sales.reprint'),
    ('discount.apply'),
    ('discount.apply_above_limit'),
    ('prices.change'),
    ('cash.open'),
    ('cash.close'),
    ('cash.withdraw'),
    ('cash.supply'),
    ('cash.view'),
    ('stock.view'),
    ('stock.adjust'),
    ('stock.transfer'),
    ('products.create'),
    ('products.edit'),
    ('products.deactivate'),
    ('employees.manage'),
    ('employees.permissions'),
    ('reports.sales'),
    ('reports.finance'),
    ('reports.export')
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS roles (
    role_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    name TEXT NOT NULL,
    max_discount_bp INTEGER NOT NULL DEFAULT 0 CHECK (max_discount_bp BETWEEN 0 AND 10000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (role_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id UUID NOT NULL REFERENCES roles (role_id) ON DELETE CASCADE,
    permission TEXT NOT NULL REFERENCES rbac_permissions (code),
    PRIMARY KEY (role_id, permission)
);

-- Função atribuída a um funcionário em uma loja. Exige associação existente.
CREATE TABLE IF NOT EXISTS employee_roles (
    employee_id UUID NOT NULL,
    store_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    role_id UUID NOT NULL,
    PRIMARY KEY (employee_id, store_id, role_id),
    FOREIGN KEY (employee_id, store_id) REFERENCES employee_store_assignments (employee_id, store_id),
    FOREIGN KEY (role_id, tenant_id) REFERENCES roles (role_id, tenant_id)
);

-- Exceções individuais por loja. `deny` vence `allow` e a função.
CREATE TABLE IF NOT EXISTS employee_overrides (
    employee_id UUID NOT NULL,
    store_id UUID NOT NULL,
    permission TEXT NOT NULL REFERENCES rbac_permissions (code),
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    PRIMARY KEY (employee_id, store_id, permission),
    FOREIGN KEY (employee_id, store_id) REFERENCES employee_store_assignments (employee_id, store_id)
);

-- Permissões efetivas e limite de desconto, calculados no central e replicados como lista final.
ALTER TABLE employee_store_assignments ADD COLUMN IF NOT EXISTS permissions TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE employee_store_assignments ADD COLUMN IF NOT EXISTS discount_limit_bp INTEGER NOT NULL DEFAULT 0;

-- Auditoria de alterações de acesso. Somente inserção: UPDATE e DELETE são bloqueados.
CREATE TABLE IF NOT EXISTS rbac_audit (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION rbac_audit_is_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'rbac_audit is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER rbac_audit_append_only
    BEFORE UPDATE OR DELETE ON rbac_audit
    FOR EACH ROW EXECUTE FUNCTION rbac_audit_is_append_only();
