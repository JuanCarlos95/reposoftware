-- Etapa 1 (local): réplica de funcionários, sessões de operador, tentativas de login e auditoria.
-- Tempos são segundos Unix (INTEGER): comparação simples e independente de formato de texto.

-- Operador de cada evento, incluído na assinatura do caixa.
ALTER TABLE outbox ADD COLUMN operator_id TEXT;

-- Réplica de funcionários da loja (hash Argon2id, nunca a senha).
CREATE TABLE IF NOT EXISTS employees (
    employee_id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL,
    store_id TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'blocked')),
    assignment TEXT NOT NULL CHECK (assignment IN ('active', 'removed')),
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Sessões de operador. Só o hash do token é guardado; cada sessão pertence a um caixa.
CREATE TABLE IF NOT EXISTS operator_sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    employee_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);

-- Tentativas de login por (usuário, caixa). Local: não sincronizado.
CREATE TABLE IF NOT EXISTS login_attempts (
    username TEXT NOT NULL,
    device_id TEXT NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    PRIMARY KEY (username, device_id)
);

-- Auditoria local de autenticação. Eventos de login não são sincronizados nesta etapa:
-- o servidor local não possui a chave do caixa para assiná-los.
CREATE TABLE IF NOT EXISTS auth_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    employee_id TEXT,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT
);

ALTER TABLE sync_state ADD COLUMN employees_cursor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_state ADD COLUMN employees_synced_at TEXT;
