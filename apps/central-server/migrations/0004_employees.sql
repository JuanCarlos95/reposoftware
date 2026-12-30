-- Etapa 1: funcionários. O central é a autoridade; a réplica local recebe o hash Argon2id.

-- Operador e momento de recebimento. `received_at` é a referência de ordem entre dispositivos.
ALTER TABLE sync_events ADD COLUMN IF NOT EXISTS operator_id UUID;
ALTER TABLE sync_events ADD COLUMN IF NOT EXISTS received_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE TABLE IF NOT EXISTS employees (
    employee_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    username TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'blocked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, username),
    UNIQUE (employee_id, tenant_id)
);

-- Associação funcionário ↔ loja. A versão é atribuída sob trava da loja, como em store_devices.
CREATE TABLE IF NOT EXISTS employee_store_assignments (
    employee_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    store_id UUID NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'removed')),
    version BIGINT NOT NULL,
    PRIMARY KEY (employee_id, store_id),
    FOREIGN KEY (employee_id, tenant_id) REFERENCES employees (employee_id, tenant_id),
    FOREIGN KEY (store_id, tenant_id) REFERENCES stores (store_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_assignments_store_version ON employee_store_assignments (store_id, version);
