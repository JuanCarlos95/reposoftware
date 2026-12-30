//! Autenticação de funcionários no servidor local, a partir da réplica.
//!
//! - Senha verificada com Argon2id contra o hash replicado (funciona offline).
//! - Usuário desconhecido e senha errada recebem a mesma resposta; ambos gastam o mesmo trabalho.
//! - Tentativas são limitadas por (usuário, caixa): 5 falhas bloqueiam por 15 minutos.
//! - Sessão vinculada ao caixa; expira; é revalidada a cada uso contra a réplica atual.
//! - Autorização especial: um supervisor autentica-se no caixa para liberar uma operação de outro
//!   funcionário. A aprovação é de uso único, vale poucos minutos e é vinculada ao solicitante.

use chrono::Utc;
use sqlx::SqlitePool;
use std::sync::OnceLock;
use sync_contract::{generate_secret, hash_password, token_hash, verify_password};
use uuid::Uuid;

pub const MAX_FAILURES: i64 = 5;
pub const LOCK_SECS: i64 = 15 * 60;
pub const DEFAULT_SESSION_TTL_SECS: i64 = 8 * 60 * 60;
pub const APPROVAL_TTL_SECS: i64 = 5 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidCredentials,
    /// Bloqueado por tentativas excessivas até `until` (segundos Unix).
    Locked {
        until: i64,
    },
    /// Funcionário bloqueado ou removido da loja. Só é revelado com senha correta.
    Blocked,
    /// Autorizador sem a permissão exigida.
    NotPermitted,
    /// Supervisor tentando autorizar a própria operação.
    SelfApproval,
    /// Solicitante sem sessão válida neste caixa.
    NoSession,
    Storage(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginOk {
    pub token: String,
    pub employee_id: Uuid,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAccess {
    pub employee_id: Uuid,
    pub permissions: Vec<String>,
    pub discount_limit_bp: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalOk {
    pub approval_id: Uuid,
    pub authorized_by: Uuid,
    pub expires_at: i64,
}

/// Aprovação consumida por uma venda. Guarda o que a venda precisa conferir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub authorizer: Uuid,
    pub permission: String,
}

/// Hash de referência para usuário inexistente: o tempo de resposta não revela a existência do usuário.
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("referencia-sem-usuario").expect("argon2 is available"))
}

/// Resultado da verificação de senha, comum a login e autorização especial.
struct Verified {
    employee_id: Uuid,
    permissions: Vec<String>,
}

/// Verifica usuário e senha neste caixa. Aplica bloqueio por tentativas e registra auditoria.
async fn check_credentials(
    db: &SqlitePool,
    device_id: Uuid,
    username: &str,
    password: &str,
) -> Result<Verified, AuthError> {
    let now = Utc::now().timestamp();
    let key = username.trim().to_lowercase();
    let device = device_id.to_string();

    let locked: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT locked_until FROM login_attempts WHERE username = ? AND device_id = ?",
    )
    .bind(&key)
    .bind(&device)
    .fetch_optional(db)
    .await
    .map_err(storage)?;
    if let Some(Some(until)) = locked {
        if until > now {
            audit(db, device_id, None, "login", "locked", None).await?;
            return Err(AuthError::Locked { until });
        }
    }

    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT employee_id, password_hash, status, assignment, permissions \
         FROM employees WHERE lower(username) = ?",
    )
    .bind(&key)
    .fetch_optional(db)
    .await
    .map_err(storage)?;
    let hash = row
        .as_ref()
        .map(|r| r.1.as_str())
        .unwrap_or_else(|| dummy_hash());
    let password_ok = verify_password(hash, password);

    match row {
        Some((employee, _, status, assignment, permissions)) if password_ok => {
            let employee_id =
                Uuid::parse_str(&employee).map_err(|e| AuthError::Storage(e.to_string()))?;
            if status != "active" || assignment != "active" {
                audit(db, device_id, Some(employee_id), "login", "blocked", None).await?;
                return Err(AuthError::Blocked);
            }
            sqlx::query("DELETE FROM login_attempts WHERE username = ? AND device_id = ?")
                .bind(&key)
                .bind(&device)
                .execute(db)
                .await
                .map_err(storage)?;
            let permissions: Vec<String> = serde_json::from_str(&permissions)
                .map_err(|e| AuthError::Storage(e.to_string()))?;
            Ok(Verified {
                employee_id,
                permissions,
            })
        }
        _ => {
            let until = now + LOCK_SECS;
            sqlx::query(
                "INSERT INTO login_attempts (username, device_id, failures, locked_until) VALUES (?, ?, 1, NULL) \
                 ON CONFLICT(username, device_id) DO UPDATE SET \
                    failures = CASE WHEN failures + 1 >= ? THEN 0 ELSE failures + 1 END, \
                    locked_until = CASE WHEN failures + 1 >= ? THEN ? ELSE locked_until END",
            )
            .bind(&key)
            .bind(&device)
            .bind(MAX_FAILURES)
            .bind(MAX_FAILURES)
            .bind(until)
            .execute(db)
            .await
            .map_err(storage)?;
            let locked_until: Option<i64> = sqlx::query_scalar(
                "SELECT locked_until FROM login_attempts WHERE username = ? AND device_id = ?",
            )
            .bind(&key)
            .bind(&device)
            .fetch_optional(db)
            .await
            .map_err(storage)?
            .flatten();
            audit(db, device_id, None, "login", "failed", None).await?;
            match locked_until {
                Some(until) if until > now => Err(AuthError::Locked { until }),
                _ => Err(AuthError::InvalidCredentials),
            }
        }
    }
}

pub async fn login(
    db: &SqlitePool,
    device_id: Uuid,
    username: &str,
    password: &str,
    ttl_secs: i64,
) -> Result<LoginOk, AuthError> {
    let verified = check_credentials(db, device_id, username, password).await?;
    let token = generate_secret();
    let now = Utc::now().timestamp();
    let expires_at = now + ttl_secs;
    sqlx::query(
        "INSERT INTO operator_sessions (token_hash, employee_id, device_id, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(token_hash(&token))
    .bind(verified.employee_id.to_string())
    .bind(device_id.to_string())
    .bind(now)
    .bind(expires_at)
    .execute(db)
    .await
    .map_err(storage)?;
    audit(
        db,
        device_id,
        Some(verified.employee_id),
        "login",
        "ok",
        None,
    )
    .await?;
    Ok(LoginOk {
        token,
        employee_id: verified.employee_id,
        expires_at,
    })
}

/// Encerra a sessão. Retorna `false` se o token não existia ou já estava encerrado.
pub async fn logout(db: &SqlitePool, device_id: Uuid, token: &str) -> Result<bool, AuthError> {
    let done = sqlx::query(
        "UPDATE operator_sessions SET revoked_at = ? WHERE token_hash = ? AND device_id = ? AND revoked_at IS NULL",
    )
    .bind(Utc::now().timestamp())
    .bind(token_hash(token))
    .bind(device_id.to_string())
    .execute(db)
    .await
    .map_err(storage)?;
    let closed = done.rows_affected() == 1;
    audit(
        db,
        device_id,
        None,
        "logout",
        if closed { "ok" } else { "unknown" },
        None,
    )
    .await?;
    Ok(closed)
}

/// Sessão válida agora: não encerrada, não expirada, do caixa informado, com funcionário ativo
/// e associado na réplica atual. Retorna funcionário, permissões e limite de desconto.
pub async fn session_access(
    db: &SqlitePool,
    token: &str,
    device_id: Uuid,
) -> Result<Option<SessionAccess>, AuthError> {
    let row: Option<(String, String, i32)> = sqlx::query_as(
        "SELECT s.employee_id, e.permissions, e.discount_limit_bp FROM operator_sessions s \
         JOIN employees e ON e.employee_id = s.employee_id \
         WHERE s.token_hash = ? AND s.device_id = ? AND s.revoked_at IS NULL AND s.expires_at > ? \
           AND e.status = 'active' AND e.assignment = 'active'",
    )
    .bind(token_hash(token))
    .bind(device_id.to_string())
    .bind(Utc::now().timestamp())
    .fetch_optional(db)
    .await
    .map_err(storage)?;
    row.map(|(id, permissions, limit)| {
        Ok(SessionAccess {
            employee_id: Uuid::parse_str(&id).map_err(|e| AuthError::Storage(e.to_string()))?,
            permissions: serde_json::from_str(&permissions)
                .map_err(|e| AuthError::Storage(e.to_string()))?,
            discount_limit_bp: limit,
        })
    })
    .transpose()
}

/// Funcionário da sessão, se válida agora.
pub async fn session_employee(
    db: &SqlitePool,
    token: &str,
    device_id: Uuid,
) -> Result<Option<Uuid>, AuthError> {
    Ok(session_access(db, token, device_id)
        .await?
        .map(|s| s.employee_id))
}

/// Autorização especial: um supervisor, autenticado neste caixa, libera `permission` para a sessão
/// do solicitante. Não pode ser o próprio solicitante, e precisa ter a permissão na loja.
pub async fn authorize_operation(
    db: &SqlitePool,
    device_id: Uuid,
    requester_token: &str,
    authorizer_username: &str,
    authorizer_password: &str,
    permission: &str,
) -> Result<ApprovalOk, AuthError> {
    let requester = session_access(db, requester_token, device_id)
        .await?
        .ok_or(AuthError::NoSession)?;
    let authorizer =
        check_credentials(db, device_id, authorizer_username, authorizer_password).await?;
    if authorizer.employee_id == requester.employee_id {
        return Err(AuthError::SelfApproval);
    }
    if !authorizer.permissions.iter().any(|p| p == permission) {
        return Err(AuthError::NotPermitted);
    }
    let now = Utc::now().timestamp();
    let approval_id = Uuid::now_v7();
    let expires_at = now + APPROVAL_TTL_SECS;
    sqlx::query(
        "INSERT INTO special_approvals (approval_id, device_id, requester_id, authorizer_id, permission, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(approval_id.to_string())
    .bind(device_id.to_string())
    .bind(requester.employee_id.to_string())
    .bind(authorizer.employee_id.to_string())
    .bind(permission)
    .bind(now)
    .bind(expires_at)
    .execute(db)
    .await
    .map_err(storage)?;
    audit(
        db,
        device_id,
        Some(authorizer.employee_id),
        "authorize",
        "ok",
        Some(permission),
    )
    .await?;
    Ok(ApprovalOk {
        approval_id,
        authorized_by: authorizer.employee_id,
        expires_at,
    })
}

/// Consome a aprovação para a venda: uso único, do caixa, do solicitante, dentro da validade.
pub async fn consume_approval(
    db: &SqlitePool,
    approval_id: Uuid,
    device_id: Uuid,
    requester: Uuid,
) -> Result<Option<Approval>, AuthError> {
    let now = Utc::now().timestamp();
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT authorizer_id, permission FROM special_approvals \
         WHERE approval_id = ? AND device_id = ? AND requester_id = ? AND used_at IS NULL AND expires_at > ?",
    )
    .bind(approval_id.to_string())
    .bind(device_id.to_string())
    .bind(requester.to_string())
    .bind(now)
    .fetch_optional(db)
    .await
    .map_err(storage)?;
    let Some((authorizer, permission)) = row else {
        return Ok(None);
    };
    let done = sqlx::query(
        "UPDATE special_approvals SET used_at = ? WHERE approval_id = ? AND used_at IS NULL",
    )
    .bind(now)
    .bind(approval_id.to_string())
    .execute(db)
    .await
    .map_err(storage)?;
    if done.rows_affected() != 1 {
        return Ok(None);
    }
    Ok(Some(Approval {
        authorizer: Uuid::parse_str(&authorizer).map_err(|e| AuthError::Storage(e.to_string()))?,
        permission,
    }))
}

/// Devolve uma aprovação consumida que não chegou a gerar evento (falha posterior na venda).
pub async fn release_approval(db: &SqlitePool, approval_id: Uuid) -> Result<(), AuthError> {
    sqlx::query("UPDATE special_approvals SET used_at = NULL WHERE approval_id = ?")
        .bind(approval_id.to_string())
        .execute(db)
        .await
        .map_err(storage)?;
    Ok(())
}

async fn audit(
    db: &SqlitePool,
    device_id: Uuid,
    employee_id: Option<Uuid>,
    action: &str,
    outcome: &str,
    detail: Option<&str>,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO auth_audit (at, device_id, employee_id, action, outcome, detail) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(Utc::now().timestamp())
    .bind(device_id.to_string())
    .bind(employee_id.map(|id| id.to_string()))
    .bind(action)
    .bind(outcome)
    .bind(detail)
    .execute(db)
    .await
    .map_err(storage)?;
    Ok(())
}

fn storage(error: sqlx::Error) -> AuthError {
    AuthError::Storage(error.to_string())
}
