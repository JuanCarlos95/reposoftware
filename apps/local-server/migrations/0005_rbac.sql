-- Etapa 2 (local): permissões efetivas replicadas e autorizações especiais.

-- Permissões efetivas (JSON array) e limite de desconto da loja, calculados no central.
ALTER TABLE employees ADD COLUMN permissions TEXT NOT NULL DEFAULT '[]';
ALTER TABLE employees ADD COLUMN discount_limit_bp INTEGER NOT NULL DEFAULT 0;

-- Autorização especial: supervisor confirma, neste caixa, uma operação de um operador sem a permissão.
-- Uso único e com validade curta. Não sincronizada: o central confere apenas o autorizador do evento.
CREATE TABLE IF NOT EXISTS special_approvals (
    approval_id TEXT PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    authorizer_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
