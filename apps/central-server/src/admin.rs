//! Administração central: empresas, lojas, gateways e caixas autorizados.
//!
//! Toda alteração de caixa atribui uma nova `version` sob trava da loja (`SELECT ... FOR UPDATE`).
//! Assim, as versões de uma loja são confirmadas em ordem, e um leitor que vê a versão N
//! já vê todas as anteriores.

use sqlx::PgPool;
use sync_contract::token_hash;
use sync_contract::{generate_secret, hash_password, public_key_for_device};
use uuid::Uuid;

#[derive(Debug)]
pub enum AdminError {
    NotFound(&'static str),
    Invalid(&'static str),
    Forbidden(&'static str),
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for AdminError {
    fn from(error: sqlx::Error) -> Self {
        AdminError::Storage(error)
    }
}

pub async fn create_tenant(db: &PgPool, name: &str) -> Result<Uuid, AdminError> {
    let id = Uuid::now_v7();
    let mut tx = db.begin().await?;
    sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    crate::rbac::ensure_default_roles(&mut tx, id).await?;
    tx.commit().await?;
    Ok(id)
}

pub async fn create_store(db: &PgPool, tenant_id: Uuid, name: &str) -> Result<Uuid, AdminError> {
    let id = Uuid::now_v7();
    let result = sqlx::query("INSERT INTO stores (store_id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(tenant_id)
        .bind(name)
        .execute(db)
        .await;
    match result {
        Ok(_) => Ok(id),
        Err(e) if is_foreign_key_violation(&e) => Err(AdminError::NotFound("tenant")),
        Err(e) => Err(e.into()),
    }
}

/// Emite a credencial do gateway. O token é retornado uma única vez.
pub async fn enroll_gateway(
    db: &PgPool,
    tenant_id: Uuid,
    store_id: Uuid,
) -> Result<(Uuid, String), AdminError> {
    let gateway_id = Uuid::now_v7();
    let token = generate_secret();
    let result = sqlx::query(
        "INSERT INTO store_gateways (gateway_id, tenant_id, store_id, token_hash) VALUES ($1, $2, $3, $4)",
    )
    .bind(gateway_id)
    .bind(tenant_id)
    .bind(store_id)
    .bind(token_hash(&token))
    .execute(db)
    .await;
    match result {
        Ok(_) => Ok((gateway_id, token)),
        Err(e) if is_foreign_key_violation(&e) => {
            Err(AdminError::Invalid("store does not belong to tenant"))
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn revoke_gateway(db: &PgPool, gateway_id: Uuid) -> Result<bool, AdminError> {
    let done = sqlx::query(
        "UPDATE store_gateways SET status = 'revoked', revoked_at = now() \
         WHERE gateway_id = $1 AND status = 'active'",
    )
    .bind(gateway_id)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Autoriza um caixa na loja. Retorna o identificador e a credencial (exibida uma única vez).
/// A credencial também é a semente da assinatura do caixa; o central guarda só a chave pública.
pub async fn authorize_device(
    db: &PgPool,
    tenant_id: Uuid,
    store_id: Uuid,
    label: &str,
) -> Result<(Uuid, String), AdminError> {
    let device_id = Uuid::now_v7();
    let secret = generate_secret();
    let public_key = public_key_for_device(&secret, device_id)
        .map_err(|_| AdminError::Invalid("bad credential"))?;

    let mut tx = db.begin().await?;
    lock_store(&mut tx, store_id, tenant_id).await?;
    let version: i64 = sqlx::query_scalar("SELECT nextval('sync_change_seq')")
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO store_devices \
         (device_id, tenant_id, store_id, label, token_hash, public_key, status, version) \
         VALUES ($1, $2, $3, $4, $5, $6, 'active', $7)",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(store_id)
    .bind(label)
    .bind(token_hash(&secret))
    .bind(public_key)
    .bind(version)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((device_id, secret))
}

/// Revoga um caixa. A nova versão faz a revogação chegar às réplicas no próximo pull.
pub async fn revoke_device(db: &PgPool, device_id: Uuid) -> Result<bool, AdminError> {
    let mut tx = db.begin().await?;
    let owner: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT store_id, tenant_id FROM store_devices WHERE device_id = $1")
            .bind(device_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((store_id, tenant_id)) = owner else {
        return Ok(false);
    };
    lock_store(&mut tx, store_id, tenant_id).await?;

    let version: i64 = sqlx::query_scalar("SELECT nextval('sync_change_seq')")
        .fetch_one(&mut *tx)
        .await?;
    let done = sqlx::query(
        "UPDATE store_devices SET status = 'revoked', revoked_at = now(), version = $2 \
         WHERE device_id = $1 AND status = 'active'",
    )
    .bind(device_id)
    .bind(version)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(done.rows_affected() == 1)
}

pub async fn lock_store_pub(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    store_id: Uuid,
    tenant_id: Uuid,
) -> Result<(), AdminError> {
    lock_store(tx, store_id, tenant_id).await
}

async fn lock_store(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    store_id: Uuid,
    tenant_id: Uuid,
) -> Result<(), AdminError> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT store_id FROM stores WHERE store_id = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(store_id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    found.map(|_| ()).ok_or(AdminError::NotFound("store"))
}

fn is_foreign_key_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.is_foreign_key_violation())
}

/// Rotaciona a credencial de um caixa ativo. Retorna a nova credencial (exibida uma única vez).
///
/// Efeitos:
/// - a credencial antiga deixa de servir como bearer na réplica após o próximo pull;
/// - a chave Ed25519 derivada da credencial antiga deixa de verificar eventos novos;
/// - eventos já aceitos continuam sendo duplicatas (idempotência não depende da chave atual).
///
/// Eventos pendentes assinados com a chave antiga serão rejeitados com `BAD_SIGNATURE`.
/// Por isso, o procedimento operacional é sincronizar a outbox antes de rotacionar.
pub async fn rotate_device(db: &PgPool, device_id: Uuid) -> Result<Option<String>, AdminError> {
    let mut tx = db.begin().await?;
    let owner: Option<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT store_id, tenant_id, status FROM store_devices WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((store_id, tenant_id, status)) = owner else {
        return Ok(None);
    };
    lock_store(&mut tx, store_id, tenant_id).await?;
    if status != "active" {
        return Ok(None);
    }

    let secret = generate_secret();
    let public_key = public_key_for_device(&secret, device_id)
        .map_err(|_| AdminError::Invalid("bad credential"))?;
    let version: i64 = sqlx::query_scalar("SELECT nextval('sync_change_seq')")
        .fetch_one(&mut *tx)
        .await?;
    let done = sqlx::query(
        "UPDATE store_devices SET token_hash = $2, public_key = $3, version = $4 \
         WHERE device_id = $1 AND status = 'active'",
    )
    .bind(device_id)
    .bind(token_hash(&secret))
    .bind(public_key)
    .bind(version)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((done.rows_affected() == 1).then_some(secret))
}

pub const MIN_PASSWORD_LENGTH: usize = 8;

/// Cadastra um funcionário associado a uma ou mais lojas do mesmo tenant.
pub async fn create_employee(
    db: &PgPool,
    tenant_id: Uuid,
    username: &str,
    display_name: &str,
    password: &str,
    store_ids: &[Uuid],
) -> Result<Uuid, AdminError> {
    if store_ids.is_empty() {
        return Err(AdminError::Invalid("employee needs at least one store"));
    }
    if password.len() < MIN_PASSWORD_LENGTH {
        return Err(AdminError::Invalid(
            "password must have at least 8 characters",
        ));
    }
    let hash =
        hash_password(password).map_err(|_| AdminError::Invalid("password hashing failed"))?;
    let employee_id = Uuid::now_v7();

    let mut tx = db.begin().await?;
    crate::rbac::ensure_default_roles(&mut tx, tenant_id).await?;
    let inserted = sqlx::query(
        "INSERT INTO employees (employee_id, tenant_id, username, display_name, password_hash) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(employee_id)
    .bind(tenant_id)
    .bind(username)
    .bind(display_name)
    .bind(hash)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(e) if is_unique_violation(&e) => {
            return Err(AdminError::Invalid("username already exists"))
        }
        Err(e) if is_foreign_key_violation(&e) => return Err(AdminError::NotFound("tenant")),
        Err(e) => return Err(e.into()),
    }

    // Travas em ordem crescente de loja: evita deadlock entre cadastros simultâneos.
    let mut stores = store_ids.to_vec();
    stores.sort();
    stores.dedup();
    let operator_role = crate::rbac::role_id_by_name(&mut tx, tenant_id, "operador")
        .await?
        .ok_or(AdminError::NotFound("default role"))?;
    for store in stores {
        lock_store(&mut tx, store, tenant_id).await?;
        assign_in_tx(&mut tx, employee_id, tenant_id, store, "active").await?;
        // Função padrão de operador; gerentes ajustam depois com `assign-role`.
        sqlx::query(
            "INSERT INTO employee_roles (employee_id, store_id, tenant_id, role_id) VALUES ($1, $2, $3, $4)",
        )
        .bind(employee_id)
        .bind(store)
        .bind(tenant_id)
        .bind(operator_role)
        .execute(&mut *tx)
        .await?;
        crate::rbac::recompute_store_access(&mut tx, employee_id, store).await?;
    }
    tx.commit().await?;
    Ok(employee_id)
}

/// Troca a senha. Todas as lojas onde o funcionário está associado recebem nova versão.
pub async fn set_employee_password(
    db: &PgPool,
    employee_id: Uuid,
    password: &str,
) -> Result<bool, AdminError> {
    if password.len() < MIN_PASSWORD_LENGTH {
        return Err(AdminError::Invalid(
            "password must have at least 8 characters",
        ));
    }
    let hash =
        hash_password(password).map_err(|_| AdminError::Invalid("password hashing failed"))?;
    let mut tx = db.begin().await?;
    let Some(tenant_id) = lock_employee_stores(&mut tx, employee_id).await? else {
        return Ok(false);
    };
    sqlx::query(
        "UPDATE employees SET password_hash = $2 WHERE employee_id = $1 AND tenant_id = $3",
    )
    .bind(employee_id)
    .bind(hash)
    .bind(tenant_id)
    .execute(&mut *tx)
    .await?;
    bump_employee_versions(&mut tx, employee_id).await?;
    tx.commit().await?;
    Ok(true)
}

/// Bloqueia ou reativa o funcionário em todas as lojas.
pub async fn set_employee_blocked(
    db: &PgPool,
    employee_id: Uuid,
    blocked: bool,
) -> Result<bool, AdminError> {
    let status = if blocked { "blocked" } else { "active" };
    let mut tx = db.begin().await?;
    let Some(tenant_id) = lock_employee_stores(&mut tx, employee_id).await? else {
        return Ok(false);
    };
    sqlx::query("UPDATE employees SET status = $2 WHERE employee_id = $1 AND tenant_id = $3")
        .bind(employee_id)
        .bind(status)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    bump_employee_versions(&mut tx, employee_id).await?;
    tx.commit().await?;
    Ok(true)
}

/// Associa ou remove o funcionário de uma loja.
pub async fn set_employee_assignment(
    db: &PgPool,
    employee_id: Uuid,
    store_id: Uuid,
    active: bool,
) -> Result<bool, AdminError> {
    let mut tx = db.begin().await?;
    let tenant: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM employees WHERE employee_id = $1")
            .bind(employee_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(tenant_id) = tenant else {
        return Ok(false);
    };
    lock_store(&mut tx, store_id, tenant_id).await?;
    let status = if active { "active" } else { "removed" };
    if !active {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM employee_store_assignments WHERE employee_id = $1 AND store_id = $2",
        )
        .bind(employee_id)
        .bind(store_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Ok(false);
        }
    }
    assign_in_tx(&mut tx, employee_id, tenant_id, store_id, status).await?;
    if active {
        let has_role: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM employee_roles WHERE employee_id = $1 AND store_id = $2 LIMIT 1",
        )
        .bind(employee_id)
        .bind(store_id)
        .fetch_optional(&mut *tx)
        .await?;
        if has_role.is_none() {
            crate::rbac::ensure_default_roles(&mut tx, tenant_id).await?;
            let operator_role = crate::rbac::role_id_by_name(&mut tx, tenant_id, "operador")
                .await?
                .ok_or(AdminError::NotFound("default role"))?;
            sqlx::query(
                "INSERT INTO employee_roles (employee_id, store_id, tenant_id, role_id) VALUES ($1, $2, $3, $4)",
            )
            .bind(employee_id)
            .bind(store_id)
            .bind(tenant_id)
            .bind(operator_role)
            .execute(&mut *tx)
            .await?;
        }
    }
    crate::rbac::recompute_store_access(&mut tx, employee_id, store_id).await?;
    tx.commit().await?;
    Ok(true)
}

/// Trava as lojas do funcionário (ordem crescente) e devolve o tenant, ou `None` se não existir.
async fn lock_employee_stores(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    employee_id: Uuid,
) -> Result<Option<Uuid>, AdminError> {
    let tenant: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM employees WHERE employee_id = $1")
            .bind(employee_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(tenant_id) = tenant else {
        return Ok(None);
    };
    let stores: Vec<Uuid> = sqlx::query_scalar(
        "SELECT store_id FROM employee_store_assignments WHERE employee_id = $1 ORDER BY store_id",
    )
    .bind(employee_id)
    .fetch_all(&mut **tx)
    .await?;
    for store in stores {
        lock_store(tx, store, tenant_id).await?;
    }
    Ok(Some(tenant_id))
}

/// Uma versão nova por associação: a mudança do funcionário chega a todas as réplicas das lojas dele.
async fn bump_employee_versions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    employee_id: Uuid,
) -> Result<(), AdminError> {
    sqlx::query(
        "UPDATE employee_store_assignments SET version = nextval('sync_change_seq') WHERE employee_id = $1",
    )
    .bind(employee_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn assign_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    employee_id: Uuid,
    tenant_id: Uuid,
    store_id: Uuid,
    status: &str,
) -> Result<(), AdminError> {
    let version: i64 = sqlx::query_scalar("SELECT nextval('sync_change_seq')")
        .fetch_one(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO employee_store_assignments (employee_id, tenant_id, store_id, status, version) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (employee_id, store_id) DO UPDATE SET status = excluded.status, version = excluded.version",
    )
    .bind(employee_id)
    .bind(tenant_id)
    .bind(store_id)
    .bind(status)
    .bind(version)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
}

/// Edita o nome de exibição. Como as demais mudanças de funcionário, gera nova versão em cada loja.
pub async fn set_employee_display_name(
    db: &PgPool,
    employee_id: Uuid,
    display_name: &str,
) -> Result<bool, AdminError> {
    let name = display_name.trim();
    if name.is_empty() {
        return Err(AdminError::Invalid("display name is required"));
    }
    let mut tx = db.begin().await?;
    let Some(tenant_id) = lock_employee_stores(&mut tx, employee_id).await? else {
        return Ok(false);
    };
    sqlx::query("UPDATE employees SET display_name = $2 WHERE employee_id = $1 AND tenant_id = $3")
        .bind(employee_id)
        .bind(name)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    bump_employee_versions(&mut tx, employee_id).await?;
    tx.commit().await?;
    Ok(true)
}
