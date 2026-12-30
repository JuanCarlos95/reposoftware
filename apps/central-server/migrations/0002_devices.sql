-- Dispositivos autenticados. Apenas o hash do token é armazenado.
-- Tenant e loja pertencem ao dispositivo: o central nunca os aceita do payload.
CREATE TABLE IF NOT EXISTS devices (
    device_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    store_id UUID NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
