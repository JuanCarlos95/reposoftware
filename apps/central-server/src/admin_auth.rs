//! Autenticação de administradores do painel: senha Argon2id, sessão com validade,
//! bloqueio após 5 falhas por 15 minutos, e escopo de empresa derivado da sessão.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use sync_contract::{generate_secret, hash_password, token_hash, verify_password};
use uuid::Uuid;

pub const MAX_FAILURES: i32 = 5;
pub const MIN_PASSWORD_BYTES: usize = 8;
pub const LOCK_MINUTES: i64 = 15;
pub const SESSION_HOURS: i64 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminAuthError {
    InvalidCredentials,
    Locked,
    Blocked,
    /// Senha abaixo do mínimo. Não revela nem ecoa a senha.
    PasswordTooShort,
    Storage(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSession {
    pub token: String,
    pub admin_id: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub expires_at: DateTime<Utc>,
}

/// Contexto de um administrador autenticado. Todo acesso do painel é restrito ao `tenant_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminContext {
    pub admin_id: Uuid,
    pub tenant_id: Uuid,
}

pub async fn create_admin(
    db: &PgPool,
    tenant_id: Uuid,
    username: &str,
    password: &str,
) -> Result<Uuid, AdminAuthError> {
    if password.len() < MIN_PASSWORD_BYTES {
        return Err(AdminAuthError::PasswordTooShort);
    }
    let hash = hash_password(password).map_err(|e| AdminAuthError::Storage(e.to_string()))?;
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO admin_users (admin_id, tenant_id, username, password_hash) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(tenant_id)
        .bind(username.trim().to_lowercase())
        .bind(hash)
        .execute(db)
        .await
        .map_err(|e| AdminAuthError::Storage(e.to_string()))?;
    Ok(id)
}

pub async fn login(
    db: &PgPool,
    username: &str,
    password: &str,
) -> Result<AdminSession, AdminAuthError> {
    let key = username.trim().to_lowercase();
    let storage = |e: sqlx::Error| AdminAuthError::Storage(e.to_string());

    let attempt: Option<(i32, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT failures, locked_until FROM admin_login_attempts WHERE username = $1",
    )
    .bind(&key)
    .fetch_optional(db)
    .await
    .map_err(storage)?;
    if let Some((_, Some(until))) = attempt {
        if until > Utc::now() {
            return Err(AdminAuthError::Locked);
        }
    }

    let row: Option<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT admin_id, tenant_id, password_hash, status FROM admin_users WHERE username = $1",
    )
    .bind(&key)
    .fetch_optional(db)
    .await
    .map_err(storage)?;

    // Usuário inexistente gasta o mesmo trabalho de verificação, sem revelar a existência.
    let hash = row
        .as_ref()
        .map(|r| r.2.clone())
        .unwrap_or_else(|| hash_password("referencia-sem-administrador").unwrap_or_default());
    let password_ok = verify_password(&hash, password);

    match row {
        Some((admin_id, tenant_id, _, status)) if password_ok => {
            if status != "active" {
                return Err(AdminAuthError::Blocked);
            }
            sqlx::query("DELETE FROM admin_login_attempts WHERE username = $1")
                .bind(&key)
                .execute(db)
                .await
                .map_err(storage)?;
            let token = generate_secret();
            let expires_at = Utc::now() + Duration::hours(SESSION_HOURS);
            sqlx::query(
                "INSERT INTO admin_sessions (token_hash, admin_id, expires_at) VALUES ($1, $2, $3)",
            )
            .bind(token_hash(&token))
            .bind(admin_id)
            .bind(expires_at)
            .execute(db)
            .await
            .map_err(storage)?;
            Ok(AdminSession {
                token,
                admin_id,
                tenant_id,
                username: key,
                expires_at,
            })
        }
        _ => {
            sqlx::query(
                "INSERT INTO admin_login_attempts (username, failures) VALUES ($1, 1) \
                 ON CONFLICT (username) DO UPDATE SET \
                    failures = CASE WHEN admin_login_attempts.failures + 1 >= $2 THEN 0 ELSE admin_login_attempts.failures + 1 END, \
                    locked_until = CASE WHEN admin_login_attempts.failures + 1 >= $2 THEN now() + make_interval(mins => $3::int) ELSE admin_login_attempts.locked_until END",
            )
            .bind(&key)
            .bind(MAX_FAILURES)
            .bind(LOCK_MINUTES as i32)
            .execute(db)
            .await
            .map_err(storage)?;
            let locked: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
                "SELECT locked_until FROM admin_login_attempts WHERE username = $1",
            )
            .bind(&key)
            .fetch_optional(db)
            .await
            .map_err(storage)?;
            match locked.flatten() {
                Some(until) if until > Utc::now() => Err(AdminAuthError::Locked),
                _ => Err(AdminAuthError::InvalidCredentials),
            }
        }
    }
}

/// Contexto da sessão, se o token for válido agora.
pub async fn authenticate(
    db: &PgPool,
    token: &str,
) -> Result<Option<AdminContext>, AdminAuthError> {
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT u.admin_id, u.tenant_id FROM admin_sessions s JOIN admin_users u ON u.admin_id = s.admin_id \
         WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND u.status = 'active'",
    )
    .bind(token_hash(token))
    .fetch_optional(db)
    .await
    .map_err(|e| AdminAuthError::Storage(e.to_string()))?;
    Ok(row.map(|(admin_id, tenant_id)| AdminContext {
        admin_id,
        tenant_id,
    }))
}

pub async fn logout(db: &PgPool, token: &str) -> Result<bool, AdminAuthError> {
    let done = sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(token_hash(token))
    .execute(db)
    .await
    .map_err(|e| AdminAuthError::Storage(e.to_string()))?;
    Ok(done.rows_affected() == 1)
}

/// Bloqueia um administrador e encerra as sessões dele.
pub async fn set_admin_blocked(
    db: &PgPool,
    admin_id: Uuid,
    blocked: bool,
) -> Result<bool, sqlx::Error> {
    let status = if blocked { "blocked" } else { "active" };
    let done = sqlx::query("UPDATE admin_users SET status = $2 WHERE admin_id = $1")
        .bind(admin_id)
        .bind(status)
        .execute(db)
        .await?;
    if blocked {
        sqlx::query("UPDATE admin_sessions SET revoked_at = now() WHERE admin_id = $1 AND revoked_at IS NULL")
            .bind(admin_id)
            .execute(db)
            .await?;
    }
    Ok(done.rows_affected() == 1)
}

/// Redefine a senha de um administrador. Tudo em uma única transação:
/// 1. troca o hash da senha;
/// 2. revoga todas as sessões ativas do administrador;
/// 3. remove as tentativas e bloqueios anteriores do usuário.
///
/// Ou tudo é confirmado, ou nada é. Retorna `false` se o usuário não existe (nada é alterado).
pub async fn reset_admin_password(
    db: &PgPool,
    username: &str,
    password: &str,
) -> Result<bool, AdminAuthError> {
    if password.len() < MIN_PASSWORD_BYTES {
        return Err(AdminAuthError::PasswordTooShort);
    }
    let key = username.trim().to_lowercase();
    let storage = |e: sqlx::Error| AdminAuthError::Storage(e.to_string());
    let hash = hash_password(password).map_err(|e| AdminAuthError::Storage(e.to_string()))?;

    let mut tx = db.begin().await.map_err(storage)?;
    let admin: Option<Uuid> =
        sqlx::query_scalar("SELECT admin_id FROM admin_users WHERE username = $1 FOR UPDATE")
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage)?;
    let Some(admin_id) = admin else {
        tx.rollback().await.map_err(storage)?;
        return Ok(false);
    };

    sqlx::query("UPDATE admin_users SET password_hash = $2 WHERE admin_id = $1")
        .bind(admin_id)
        .bind(hash)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now() WHERE admin_id = $1 AND revoked_at IS NULL",
    )
    .bind(admin_id)
    .execute(&mut *tx)
    .await
    .map_err(storage)?;
    sqlx::query("DELETE FROM admin_login_attempts WHERE username = $1")
        .bind(&key)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;

    tx.commit().await.map_err(storage)?;
    Ok(true)
}
