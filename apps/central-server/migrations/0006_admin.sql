-- Etapa 3: administradores da empresa para o painel. Separados dos funcionários de loja.
-- Um administrador pertence a uma empresa e tem acesso total aos dados dessa empresa no painel.

CREATE TABLE IF NOT EXISTS admin_users (
    admin_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'blocked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Sessões do painel: só o hash do token é guardado.
CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id UUID NOT NULL REFERENCES admin_users (admin_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

-- Tentativas de login por usuário (bloqueio de força bruta).
CREATE TABLE IF NOT EXISTS admin_login_attempts (
    username TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ
);
