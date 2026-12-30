//! Administração de acesso: funções, permissões, concessões e auditoria.
//!
//! Regras aplicadas no backend (não na interface):
//! - Ator ausente = administrador de host (acesso ao banco e ao CLI). Ator presente = funcionário.
//! - Ator sem `employees.permissions` na loja não altera acesso.
//! - Ator não altera o próprio acesso.
//! - Ator não concede permissão que não possui.
//! - Toda alteração gera um registro em `rbac_audit`.

use crate::admin::AdminError;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::BTreeSet;
use sync_contract::rbac::{default_roles, is_known};
use uuid::Uuid;

pub type Tx<'a> = Transaction<'a, Postgres>;

/// Quem executa uma alteração de acesso. Define se as regras de ator se aplicam e como a auditoria registra.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// Administrador de host (banco e CLI). Ignora as regras de ator; registrado como `host`.
    Host,
    /// Funcionário de loja. Sujeito às regras de ator.
    Employee(Uuid),
    /// Administrador do painel. Atua como administrador da empresa; registrado como `panel:<id>`.
    Panel(Uuid),
}

impl From<Option<Uuid>> for Actor {
    fn from(value: Option<Uuid>) -> Self {
        match value {
            Some(id) => Actor::Employee(id),
            None => Actor::Host,
        }
    }
}

impl Actor {
    fn label(self) -> String {
        match self {
            Actor::Host => "host".into(),
            Actor::Employee(id) => id.to_string(),
            Actor::Panel(id) => format!("panel:{id}"),
        }
    }
}

/// Cria as funções padrão de uma empresa, se ainda não existirem. Idempotente.
pub async fn ensure_default_roles(tx: &mut Tx<'_>, tenant_id: Uuid) -> Result<(), AdminError> {
    for role in default_roles() {
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT role_id FROM roles WHERE tenant_id = $1 AND name = $2")
                .bind(tenant_id)
                .bind(role.name)
                .fetch_optional(&mut **tx)
                .await?;
        if existing.is_some() {
            continue;
        }
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (role_id, tenant_id, name, max_discount_bp) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(role.name)
        .bind(role.max_discount_bp)
        .execute(&mut **tx)
        .await?;
        for permission in role.permissions {
            sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)")
                .bind(id)
                .bind(permission)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}

pub async fn role_id_by_name(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, AdminError> {
    Ok(
        sqlx::query_scalar("SELECT role_id FROM roles WHERE tenant_id = $1 AND name = $2")
            .bind(tenant_id)
            .bind(name)
            .fetch_optional(&mut **tx)
            .await?,
    )
}

/// Permissões que o ator possui em alguma loja onde é gestor de acesso. Usado para checar concessões.
async fn actor_holds(
    tx: &mut Tx<'_>,
    actor: Uuid,
    tenant_id: Uuid,
    needed: &[String],
) -> Result<bool, AdminError> {
    let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT a.store_id::text, a.permissions FROM employee_store_assignments a \
         JOIN employees e ON e.employee_id = a.employee_id \
         WHERE a.employee_id = $1 AND a.tenant_id = $2 AND a.status = 'active' AND e.status = 'active'",
    )
    .bind(actor)
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.iter().any(|(_, perms)| {
        perms.iter().any(|p| p == "employees.permissions")
            && needed.iter().all(|n| perms.contains(n))
    }))
}

/// Ator precisa gerenciar permissões na loja e possuir todas as permissões concedidas.
async fn check_grant_in_store(
    tx: &mut Tx<'_>,
    actor: Actor,
    tenant_id: Uuid,
    store_id: Uuid,
    target: Option<Uuid>,
    granted: &[String],
) -> Result<(), AdminError> {
    let Actor::Employee(actor) = actor else {
        return Ok(());
    };
    if target == Some(actor) {
        return Err(AdminError::Forbidden(
            "an employee cannot change their own access",
        ));
    }
    let perms: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT permissions FROM employee_store_assignments \
         WHERE employee_id = $1 AND store_id = $2 AND tenant_id = $3 AND status = 'active'",
    )
    .bind(actor)
    .bind(store_id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    let perms = perms.ok_or(AdminError::Forbidden("actor is not assigned to this store"))?;
    if !perms.iter().any(|p| p == "employees.permissions") {
        return Err(AdminError::Forbidden(
            "actor cannot manage permissions in this store",
        ));
    }
    if granted.iter().any(|p| !perms.contains(p)) {
        return Err(AdminError::Forbidden(
            "actor cannot grant permissions it does not hold",
        ));
    }
    Ok(())
}

/// Para alterações que valem em todas as lojas (função): o ator precisa de gestão de permissões
/// em alguma loja e possuir todas as permissões envolvidas.
async fn check_grant_tenant(
    tx: &mut Tx<'_>,
    actor: Actor,
    tenant_id: Uuid,
    granted: &[String],
) -> Result<(), AdminError> {
    let Actor::Employee(actor) = actor else {
        return Ok(());
    };
    if !actor_holds(tx, actor, tenant_id, granted).await? {
        return Err(AdminError::Forbidden(
            "actor cannot grant these permissions",
        ));
    }
    Ok(())
}

async fn audit(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    actor: Actor,
    action: &str,
    target: &str,
    detail: &str,
) -> Result<(), AdminError> {
    let actor_text = actor.label();
    sqlx::query(
        "INSERT INTO rbac_audit (tenant_id, actor, action, target, detail) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(tenant_id)
    .bind(actor_text)
    .bind(action)
    .bind(target)
    .bind(detail)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn validate_permissions(permissions: &[String]) -> Result<(), AdminError> {
    if permissions.iter().any(|p| !is_known(p)) {
        return Err(AdminError::Invalid("unknown permission"));
    }
    Ok(())
}

/// Recalcula permissões efetivas e limite de desconto de um funcionário em uma loja.
/// Efetivas = união das funções − negações + concessões. Associação removida não tem acesso.
pub async fn recompute_store_access(
    tx: &mut Tx<'_>,
    employee_id: Uuid,
    store_id: Uuid,
) -> Result<(), AdminError> {
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM employee_store_assignments WHERE employee_id = $1 AND store_id = $2",
    )
    .bind(employee_id)
    .bind(store_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(status) = status else {
        return Ok(());
    };

    let mut effective: BTreeSet<String> = BTreeSet::new();
    let mut limit: i32 = 0;
    if status == "active" {
        let granted: Vec<String> = sqlx::query_scalar(
            "SELECT rp.permission FROM employee_roles er \
             JOIN role_permissions rp ON rp.role_id = er.role_id \
             WHERE er.employee_id = $1 AND er.store_id = $2",
        )
        .bind(employee_id)
        .bind(store_id)
        .fetch_all(&mut **tx)
        .await?;
        effective.extend(granted);
        limit = sqlx::query_scalar(
            "SELECT COALESCE(MAX(r.max_discount_bp), 0) FROM employee_roles er \
             JOIN roles r ON r.role_id = er.role_id WHERE er.employee_id = $1 AND er.store_id = $2",
        )
        .bind(employee_id)
        .bind(store_id)
        .fetch_one(&mut **tx)
        .await?;
        let overrides: Vec<(String, String)> = sqlx::query_as(
            "SELECT permission, effect FROM employee_overrides WHERE employee_id = $1 AND store_id = $2",
        )
        .bind(employee_id)
        .bind(store_id)
        .fetch_all(&mut **tx)
        .await?;
        for (permission, effect) in overrides {
            if effect == "allow" {
                effective.insert(permission);
            } else {
                effective.remove(&permission);
            }
        }
    }

    let permissions: Vec<String> = effective.into_iter().collect();
    sqlx::query(
        "UPDATE employee_store_assignments SET permissions = $3, discount_limit_bp = $4, \
         version = nextval('sync_change_seq') WHERE employee_id = $1 AND store_id = $2",
    )
    .bind(employee_id)
    .bind(store_id)
    .bind(permissions)
    .bind(limit)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Lojas onde o funcionário está associado, em ordem (para travar na mesma ordem sempre).
async fn stores_of(tx: &mut Tx<'_>, employee_id: Uuid) -> Result<Vec<Uuid>, AdminError> {
    Ok(sqlx::query_scalar(
        "SELECT store_id FROM employee_store_assignments WHERE employee_id = $1 ORDER BY store_id",
    )
    .bind(employee_id)
    .fetch_all(&mut **tx)
    .await?)
}

pub async fn create_role(
    db: &PgPool,
    tenant_id: Uuid,
    name: &str,
    max_discount_bp: i32,
    permissions: &[String],
    actor: impl Into<Actor>,
) -> Result<Uuid, AdminError> {
    let actor: Actor = actor.into();
    validate_permissions(permissions)?;
    if !(0..=10_000).contains(&max_discount_bp) {
        return Err(AdminError::Invalid(
            "discount limit must be between 0 and 10000",
        ));
    }
    let mut tx = db.begin().await?;
    check_grant_tenant(&mut tx, actor, tenant_id, permissions).await?;
    let id = Uuid::now_v7();
    let inserted = sqlx::query(
        "INSERT INTO roles (role_id, tenant_id, name, max_discount_bp) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name.trim())
    .bind(max_discount_bp)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            return Err(AdminError::Invalid("role name already exists"));
        }
        Err(e) => return Err(e.into()),
    }
    for permission in permissions {
        sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)")
            .bind(id)
            .bind(permission)
            .execute(&mut *tx)
            .await?;
    }
    audit(
        &mut tx,
        tenant_id,
        actor,
        "role.create",
        &id.to_string(),
        &format!("{name}:{max_discount_bp}:{}", permissions.join(",")),
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Substitui as permissões de uma função. Só pode adicionar permissões que o ator possui.
pub async fn set_role_permissions(
    db: &PgPool,
    role_id: Uuid,
    permissions: &[String],
    actor: impl Into<Actor>,
) -> Result<bool, AdminError> {
    let actor: Actor = actor.into();
    validate_permissions(permissions)?;
    let mut tx = db.begin().await?;
    let Some((tenant_id,)) =
        sqlx::query_as::<_, (Uuid,)>("SELECT tenant_id FROM roles WHERE role_id = $1")
            .bind(role_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Ok(false);
    };
    let current: Vec<String> =
        sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .fetch_all(&mut *tx)
            .await?;
    let added: Vec<String> = permissions
        .iter()
        .filter(|p| !current.contains(p))
        .cloned()
        .collect();
    check_grant_tenant(&mut tx, actor, tenant_id, &added).await?;

    // Trava as lojas afetadas em ordem crescente, antes de recalcular.
    let stores: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT er.store_id FROM employee_roles er WHERE er.role_id = $1 ORDER BY er.store_id",
    )
    .bind(role_id)
    .fetch_all(&mut *tx)
    .await?;
    for store in &stores {
        crate::admin::lock_store_pub(&mut tx, *store, tenant_id).await?;
    }
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
    for permission in permissions {
        sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)")
            .bind(role_id)
            .bind(permission)
            .execute(&mut *tx)
            .await?;
    }
    let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT employee_id, store_id FROM employee_roles WHERE role_id = $1",
    )
    .bind(role_id)
    .fetch_all(&mut *tx)
    .await?;
    for (employee, store) in pairs {
        recompute_store_access(&mut tx, employee, store).await?;
    }
    audit(
        &mut tx,
        tenant_id,
        actor,
        "role.permissions",
        &role_id.to_string(),
        &permissions.join(","),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Altera o limite de desconto de uma função. Aumentar exige `discount.apply_above_limit` do ator.
pub async fn set_role_discount_limit(
    db: &PgPool,
    role_id: Uuid,
    max_discount_bp: i32,
    actor: impl Into<Actor>,
) -> Result<bool, AdminError> {
    let actor: Actor = actor.into();
    if !(0..=10_000).contains(&max_discount_bp) {
        return Err(AdminError::Invalid(
            "discount limit must be between 0 and 10000",
        ));
    }
    let mut tx = db.begin().await?;
    let Some((tenant_id, current)) = sqlx::query_as::<_, (Uuid, i32)>(
        "SELECT tenant_id, max_discount_bp FROM roles WHERE role_id = $1",
    )
    .bind(role_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    if max_discount_bp > current {
        check_grant_tenant(
            &mut tx,
            actor,
            tenant_id,
            &["discount.apply_above_limit".to_string()],
        )
        .await?;
    }
    let stores: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT store_id FROM employee_roles WHERE role_id = $1 ORDER BY store_id",
    )
    .bind(role_id)
    .fetch_all(&mut *tx)
    .await?;
    for store in &stores {
        crate::admin::lock_store_pub(&mut tx, *store, tenant_id).await?;
    }
    sqlx::query("UPDATE roles SET max_discount_bp = $2 WHERE role_id = $1")
        .bind(role_id)
        .bind(max_discount_bp)
        .execute(&mut *tx)
        .await?;
    let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT employee_id, store_id FROM employee_roles WHERE role_id = $1",
    )
    .bind(role_id)
    .fetch_all(&mut *tx)
    .await?;
    for (employee, store) in pairs {
        recompute_store_access(&mut tx, employee, store).await?;
    }
    audit(
        &mut tx,
        tenant_id,
        actor,
        "role.discount_limit",
        &role_id.to_string(),
        &max_discount_bp.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Remove uma função que não está atribuída a nenhum funcionário.
pub async fn delete_role(
    db: &PgPool,
    role_id: Uuid,
    actor: impl Into<Actor>,
) -> Result<bool, AdminError> {
    let actor: Actor = actor.into();
    let mut tx = db.begin().await?;
    let Some((tenant_id,)) =
        sqlx::query_as::<_, (Uuid,)>("SELECT tenant_id FROM roles WHERE role_id = $1")
            .bind(role_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Ok(false);
    };
    let granted: Vec<String> =
        sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .fetch_all(&mut *tx)
            .await?;
    check_grant_tenant(&mut tx, actor, tenant_id, &granted).await?;
    let in_use: i64 = sqlx::query_scalar("SELECT count(*) FROM employee_roles WHERE role_id = $1")
        .bind(role_id)
        .fetch_one(&mut *tx)
        .await?;
    if in_use > 0 {
        return Err(AdminError::Invalid(
            "role is assigned to employees; unassign it first",
        ));
    }
    sqlx::query("DELETE FROM roles WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        tenant_id,
        actor,
        "role.delete",
        &role_id.to_string(),
        "",
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Atribui uma função a um funcionário em uma loja.
pub async fn assign_role(
    db: &PgPool,
    employee_id: Uuid,
    store_id: Uuid,
    role_id: Uuid,
    actor: impl Into<Actor>,
) -> Result<bool, AdminError> {
    let actor: Actor = actor.into();
    let mut tx = db.begin().await?;
    let Some((tenant_id, role_tenant)) = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT r.tenant_id, e.tenant_id FROM roles r, employees e WHERE r.role_id = $1 AND e.employee_id = $2",
    )
    .bind(role_id)
    .bind(employee_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    if tenant_id != role_tenant {
        return Err(AdminError::Invalid("role belongs to another company"));
    }
    crate::admin::lock_store_pub(&mut tx, store_id, tenant_id).await?;
    let granted: Vec<String> =
        sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .fetch_all(&mut *tx)
            .await?;
    check_grant_in_store(
        &mut tx,
        actor,
        tenant_id,
        store_id,
        Some(employee_id),
        &granted,
    )
    .await?;
    let assigned = stores_of(&mut tx, employee_id).await?;
    if !assigned.contains(&store_id) {
        return Err(AdminError::NotFound(
            "employee is not assigned to this store",
        ));
    }
    sqlx::query("INSERT INTO employee_roles (employee_id, store_id, tenant_id, role_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
        .bind(employee_id)
        .bind(store_id)
        .bind(tenant_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
    recompute_store_access(&mut tx, employee_id, store_id).await?;
    audit(
        &mut tx,
        tenant_id,
        actor,
        "employee.role.assign",
        &employee_id.to_string(),
        &format!("{store_id}:{role_id}"),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

pub async fn unassign_role(
    db: &PgPool,
    employee_id: Uuid,
    store_id: Uuid,
    role_id: Uuid,
    actor: impl Into<Actor>,
) -> Result<bool, AdminError> {
    let actor: Actor = actor.into();
    let mut tx = db.begin().await?;
    let Some((tenant_id,)) = sqlx::query_as::<_, (Uuid,)>(
        "SELECT tenant_id FROM employee_roles WHERE employee_id = $1 AND store_id = $2 AND role_id = $3",
    )
    .bind(employee_id)
    .bind(store_id)
    .bind(role_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    crate::admin::lock_store_pub(&mut tx, store_id, tenant_id).await?;
    let granted: Vec<String> =
        sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .fetch_all(&mut *tx)
            .await?;
    check_grant_in_store(
        &mut tx,
        actor,
        tenant_id,
        store_id,
        Some(employee_id),
        &granted,
    )
    .await?;
    sqlx::query(
        "DELETE FROM employee_roles WHERE employee_id = $1 AND store_id = $2 AND role_id = $3",
    )
    .bind(employee_id)
    .bind(store_id)
    .bind(role_id)
    .execute(&mut *tx)
    .await?;
    recompute_store_access(&mut tx, employee_id, store_id).await?;
    audit(
        &mut tx,
        tenant_id,
        actor,
        "employee.role.unassign",
        &employee_id.to_string(),
        &format!("{store_id}:{role_id}"),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Exceção individual: `Some("allow"|"deny")` define; `None` remove a exceção.
pub async fn set_override(
    db: &PgPool,
    employee_id: Uuid,
    store_id: Uuid,
    permission: &str,
    effect: Option<&str>,
    actor: impl Into<Actor>,
) -> Result<bool, AdminError> {
    let actor: Actor = actor.into();
    if !is_known(permission) {
        return Err(AdminError::Invalid("unknown permission"));
    }
    if let Some(effect) = effect {
        if effect != "allow" && effect != "deny" {
            return Err(AdminError::Invalid("effect must be allow or deny"));
        }
    }
    let mut tx = db.begin().await?;
    let Some((tenant_id,)) = sqlx::query_as::<_, (Uuid,)>(
        "SELECT tenant_id FROM employee_store_assignments WHERE employee_id = $1 AND store_id = $2",
    )
    .bind(employee_id)
    .bind(store_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    crate::admin::lock_store_pub(&mut tx, store_id, tenant_id).await?;
    // Conceder (allow) exige possuir a permissão; negar (deny) só reduz acesso.
    if effect == Some("allow") {
        check_grant_in_store(
            &mut tx,
            actor,
            tenant_id,
            store_id,
            Some(employee_id),
            &[permission.to_string()],
        )
        .await?;
    } else {
        check_grant_in_store(&mut tx, actor, tenant_id, store_id, Some(employee_id), &[]).await?;
    }
    match effect {
        Some(effect) => {
            sqlx::query(
                "INSERT INTO employee_overrides (employee_id, store_id, permission, effect) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (employee_id, store_id, permission) DO UPDATE SET effect = excluded.effect",
            )
            .bind(employee_id)
            .bind(store_id)
            .bind(permission)
            .bind(effect)
            .execute(&mut *tx)
            .await?;
        }
        None => {
            sqlx::query(
                "DELETE FROM employee_overrides WHERE employee_id = $1 AND store_id = $2 AND permission = $3",
            )
            .bind(employee_id)
            .bind(store_id)
            .bind(permission)
            .execute(&mut *tx)
            .await?;
        }
    }
    recompute_store_access(&mut tx, employee_id, store_id).await?;
    audit(
        &mut tx,
        tenant_id,
        actor,
        "employee.override",
        &employee_id.to_string(),
        &format!("{store_id}:{permission}:{}", effect.unwrap_or("removed")),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Registra uma operação administrativa que não altera acesso (cadastro, bloqueio, credencial).
pub async fn record_audit(
    db: &PgPool,
    tenant_id: Uuid,
    actor: Actor,
    action: &str,
    target: &str,
    detail: &str,
) -> Result<(), AdminError> {
    let mut tx = db.begin().await?;
    audit(&mut tx, tenant_id, actor, action, target, detail).await?;
    tx.commit().await?;
    Ok(())
}
