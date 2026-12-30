-- Etapa 2: o central é a autoridade sobre caixas. Esta tabela é uma réplica local
-- que permite operar offline. Nada aqui é criado localmente.
DROP TABLE IF EXISTS caixa_devices;

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL,
    store_id TEXT NOT NULL,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Estado da sincronização: loja da réplica, cursor confirmado pelo central e data do último pull.
CREATE TABLE IF NOT EXISTS sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tenant_id TEXT,
    store_id TEXT,
    devices_cursor INTEGER NOT NULL DEFAULT 0,
    devices_synced_at TEXT
);
INSERT OR IGNORE INTO sync_state (id, devices_cursor) VALUES (1, 0);

-- Assinatura do caixa, guardada junto ao evento para envio ao central.
ALTER TABLE outbox ADD COLUMN signature TEXT;
