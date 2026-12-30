-- Etapa 2: o central é a autoridade sobre empresas, lojas, gateways e caixas.
-- O spike anterior não tinha dados reais: a tabela `devices` (credencial de gateway) é substituída.
DROP TABLE IF EXISTS devices;

-- Versões de alteração do cadastro. Atribuídas sob trava por loja (ver admin.rs).
CREATE SEQUENCE IF NOT EXISTS sync_change_seq;

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS stores (
    store_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, tenant_id)
);

-- Credencial própria do gateway da loja. Apenas o hash é armazenado.
CREATE TABLE IF NOT EXISTS store_gateways (
    gateway_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    store_id UUID NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (store_id, tenant_id) REFERENCES stores (store_id, tenant_id)
);

-- Caixas autorizados pelo central. A chave pública verifica as assinaturas dos eventos.
CREATE TABLE IF NOT EXISTS store_devices (
    device_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    store_id UUID NOT NULL,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    version BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (store_id, tenant_id) REFERENCES stores (store_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_store_devices_store_version ON store_devices (store_id, version);

-- Auditoria: qual gateway entregou cada evento. A identidade do evento continua sendo a do caixa.
ALTER TABLE sync_events ADD COLUMN IF NOT EXISTS gateway_id UUID;
ALTER TABLE sync_events ADD COLUMN IF NOT EXISTS signature TEXT;
