-- Caixas autorizados a usar a API local. Apenas o hash do token é armazenado.
CREATE TABLE IF NOT EXISTS caixa_devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TEXT
);
