//! API HTTP do painel administrativo. Todas as rotas, exceto login, exigem sessão de administrador
//! e respondem apenas com dados da empresa do administrador.

use crate::{admin_auth, AppState};
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const MAX_AUDIT_ROWS: i64 = 200;

/// Linhas das consultas do painel (nomeadas para manter as assinaturas legíveis).
type EmployeeRowView = (Uuid, String, String, String, String, Vec<String>, i32, i64);
type DeviceRowView = (
    Uuid,
    String,
    String,
    i64,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);
type GatewayRowView = (Uuid, String, DateTime<Utc>, Option<DateTime<Utc>>);
type AuditRowView = (DateTime<Utc>, String, String, String, String);

/// Rotas do painel, montadas sob `/api/v1/admin`.
pub fn admin_router(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/me", get(me))
        .route("/logout", post(logout))
        .route("/stores", get(stores))
        .route("/stores/{store}/employees", get(employees))
        .route("/stores/{store}/devices", get(devices))
        .route("/stores/{store}/gateways", get(gateways))
        .route("/stores/{store}/sync", get(sync_status))
        .route("/roles", get(roles))
        .route("/audit", get(audit))
        .route("/stores", post(create_store))
        .route("/stores/{store}/employees", post(create_employee))
        .route("/employees/{employee}/blocked", post(set_blocked))
        .route("/employees/{employee}/password", post(set_password))
        .route("/employees/{employee}/name", post(set_name))
        .route("/employees/{employee}/assignment", post(set_assignment))
        .route("/employees/{employee}/roles", post(set_role))
        .route("/employees/{employee}/overrides", post(set_override))
        .route("/stores/{store}/devices", post(authorize_device))
        .route("/devices/{device}/revoke", post(revoke_device))
        .route("/devices/{device}/rotate", post(rotate_device))
        .route("/stores/{store}/gateways", post(enroll_gateway))
        .route("/gateways/{gateway}/revoke", post(revoke_gateway))
        .route("/roles", post(create_role))
        .route("/roles/{role}/permissions", post(set_role_permissions))
        .route("/roles/{role}/limit", post(set_role_limit))
        .route("/roles/{role}/delete", post(delete_role))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));

    let inner = Router::new()
        .route("/login", post(login))
        .merge(protected)
        .with_state(state);
    // Estado já aplicado: o roteador pode ser mesclado a qualquer aplicação.
    Router::new().nest("/api/v1/admin", inner)
}

/// Libera a origem do painel (ex.: http://localhost:5173) para chamadas do navegador.
/// Sem origem configurada, nenhuma origem externa é liberada.
pub fn with_admin_cors(router: Router, origin: &str) -> Result<Router, String> {
    // Valida o formato da origem antes de liberá-la.
    HeaderValue::from_str(origin).map_err(|e| e.to_string())?;
    let allowed = origin.to_string();
    // Só ecoa a origem quando ela é exatamente a configurada: origens estranhas não recebem cabeçalho.
    let allow = tower_http::cors::AllowOrigin::predicate(move |requested, _| {
        requested.as_bytes() == allowed.as_bytes()
    });
    let cors = tower_http::cors::CorsLayer::new()
        .allow_origin(allow)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
    Ok(router.layer(cors))
}

async fn require_admin(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    let token = bearer(request.headers())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let context = admin_auth::authenticate(&state.db, &token)
        .await
        .map_err(|e| internal(format!("{e:?}")))?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "invalid or expired session".into(),
        ))?;
    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    expires_at: DateTime<Utc>,
    username: String,
    tenant_id: Uuid,
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(body): Json<LoginBody>,
) -> Result<Json<LoginResponse>, (StatusCode, String)> {
    match admin_auth::login(&state.db, &body.username, &body.password).await {
        Ok(session) => Ok(Json(LoginResponse {
            token: session.token,
            expires_at: session.expires_at,
            username: session.username,
            tenant_id: session.tenant_id,
        })),
        Err(admin_auth::AdminAuthError::InvalidCredentials) => {
            Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()))
        }
        Err(admin_auth::AdminAuthError::Locked) => Err((
            StatusCode::LOCKED,
            "too many failed attempts; try again later".into(),
        )),
        Err(admin_auth::AdminAuthError::Blocked) => {
            Err((StatusCode::FORBIDDEN, "administrator is blocked".into()))
        }
        Err(admin_auth::AdminAuthError::PasswordTooShort) => {
            Err((StatusCode::BAD_REQUEST, "password is too short".into()))
        }
        Err(admin_auth::AdminAuthError::Storage(m)) => Err(internal(m)),
    }
}

#[derive(Serialize)]
struct Me {
    admin_id: Uuid,
    tenant_id: Uuid,
}

async fn me(Extension(ctx): Extension<admin_auth::AdminContext>) -> Json<Me> {
    Json(Me {
        admin_id: ctx.admin_id,
        tenant_id: ctx.tenant_id,
    })
}

async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    let token =
        bearer(&headers).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    admin_auth::logout(&state.db, &token)
        .await
        .map_err(|e| internal(format!("{e:?}")))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
struct StoreView {
    store_id: Uuid,
    name: String,
    created_at: DateTime<Utc>,
}

async fn stores(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
) -> Result<Json<Vec<StoreView>>, (StatusCode, String)> {
    let rows: Vec<StoreView> = sqlx::query_as(
        "SELECT store_id, name, created_at FROM stores WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(ctx.tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    Ok(Json(rows))
}

/// Confirma que a loja pertence à empresa do administrador. Loja de outra empresa vira 404.
async fn own_store(
    state: &AppState,
    ctx: admin_auth::AdminContext,
    store: Uuid,
) -> Result<(), (StatusCode, String)> {
    let found: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM stores WHERE store_id = $1 AND tenant_id = $2")
            .bind(store)
            .bind(ctx.tenant_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal(e.to_string()))?;
    found
        .map(|_| ())
        .ok_or((StatusCode::NOT_FOUND, "store not found".into()))
}

#[derive(Serialize)]
struct EmployeeView {
    employee_id: Uuid,
    username: String,
    display_name: String,
    status: String,
    assignment: String,
    roles: Vec<String>,
    permissions: Vec<String>,
    discount_limit_bp: i32,
    version: i64,
}

async fn employees(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
) -> Result<Json<Vec<EmployeeView>>, (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let rows: Vec<EmployeeRowView> = sqlx::query_as(
        "SELECT e.employee_id, e.username, e.display_name, e.status, a.status, a.permissions, \
                a.discount_limit_bp, a.version \
         FROM employee_store_assignments a JOIN employees e ON e.employee_id = a.employee_id \
         WHERE a.store_id = $1 AND a.tenant_id = $2 ORDER BY e.username",
    )
    .bind(store)
    .bind(ctx.tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    let role_rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT er.employee_id, r.name FROM employee_roles er JOIN roles r ON r.role_id = er.role_id \
         WHERE er.store_id = $1 AND er.tenant_id = $2",
    )
    .bind(store)
    .bind(ctx.tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    let view = rows
        .into_iter()
        .map(
            |(id, username, display_name, status, assignment, permissions, limit, version)| {
                EmployeeView {
                    employee_id: id,
                    username,
                    display_name,
                    status,
                    assignment,
                    roles: role_rows
                        .iter()
                        .filter(|(e, _)| *e == id)
                        .map(|(_, r)| r.clone())
                        .collect(),
                    permissions,
                    discount_limit_bp: limit,
                    version,
                }
            },
        )
        .collect();
    Ok(Json(view))
}

#[derive(Serialize)]
struct DeviceView {
    device_id: Uuid,
    label: String,
    status: String,
    version: i64,
    created_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

async fn devices(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
) -> Result<Json<Vec<DeviceView>>, (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let rows: Vec<DeviceRowView> = sqlx::query_as(
        "SELECT device_id, label, status, version, created_at, revoked_at FROM store_devices \
         WHERE store_id = $1 AND tenant_id = $2 ORDER BY label",
    )
    .bind(store)
    .bind(ctx.tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(device_id, label, status, version, created_at, revoked_at)| DeviceView {
                    device_id,
                    label,
                    status,
                    version,
                    created_at,
                    revoked_at,
                },
            )
            .collect(),
    ))
}

#[derive(Serialize)]
struct GatewayView {
    gateway_id: Uuid,
    status: String,
    created_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

async fn gateways(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
) -> Result<Json<Vec<GatewayView>>, (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let rows: Vec<GatewayRowView> = sqlx::query_as(
        "SELECT gateway_id, status, created_at, revoked_at FROM store_gateways \
         WHERE store_id = $1 AND tenant_id = $2 ORDER BY created_at",
    )
    .bind(store)
    .bind(ctx.tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|(gateway_id, status, created_at, revoked_at)| GatewayView {
                gateway_id,
                status,
                created_at,
                revoked_at,
            })
            .collect(),
    ))
}

/// Situação da sincronização vista pelo central: versão mais recente de cadastro da loja e
/// contagem de caixas e gateways ativos. O central não sabe quando cada loja puxou as alterações.
#[derive(Serialize)]
struct SyncView {
    latest_version: i64,
    active_devices: i64,
    active_gateways: i64,
    active_employees: i64,
}

async fn sync_status(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
) -> Result<Json<SyncView>, (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let latest: i64 = sqlx::query_scalar(
        "SELECT GREATEST(COALESCE((SELECT MAX(version) FROM store_devices WHERE store_id = $1), 0), \
                COALESCE((SELECT MAX(version) FROM employee_store_assignments WHERE store_id = $1), 0))",
    )
    .bind(store)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    let active_devices: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store_devices WHERE store_id = $1 AND status = 'active'",
    )
    .bind(store)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    let active_gateways: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store_gateways WHERE store_id = $1 AND status = 'active'",
    )
    .bind(store)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    let active_employees: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM employee_store_assignments a JOIN employees e ON e.employee_id = a.employee_id \
         WHERE a.store_id = $1 AND a.status = 'active' AND e.status = 'active'",
    )
    .bind(store)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    Ok(Json(SyncView {
        latest_version: latest,
        active_devices,
        active_gateways,
        active_employees,
    }))
}

#[derive(Serialize)]
struct RoleView {
    role_id: Uuid,
    name: String,
    max_discount_bp: i32,
    permissions: Vec<String>,
}

async fn roles(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
) -> Result<Json<Vec<RoleView>>, (StatusCode, String)> {
    let rows: Vec<(Uuid, String, i32)> = sqlx::query_as(
        "SELECT role_id, name, max_discount_bp FROM roles WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(ctx.tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    let mut out = Vec::new();
    for (role_id, name, max_discount_bp) in rows {
        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT permission FROM role_permissions WHERE role_id = $1 ORDER BY permission",
        )
        .bind(role_id)
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal(e.to_string()))?;
        out.push(RoleView {
            role_id,
            name,
            max_discount_bp,
            permissions,
        });
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<i64>,
}

#[derive(Serialize)]
struct AuditView {
    at: DateTime<Utc>,
    actor: String,
    action: String,
    target: String,
    detail: String,
}

async fn audit(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Vec<AuditView>>, (StatusCode, String)> {
    let limit = query.limit.unwrap_or(50).clamp(1, MAX_AUDIT_ROWS);
    let rows: Vec<AuditRowView> = sqlx::query_as(
        "SELECT at, actor, action, target, detail FROM rbac_audit WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(ctx.tenant_id)
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|(at, actor, action, target, detail)| AuditView {
                at,
                actor,
                action,
                target,
                detail,
            })
            .collect(),
    ))
}

fn internal(message: String) -> (StatusCode, String) {
    tracing::error!(%message, "admin request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
}

// ---------------------------------------------------------------------------------------------
// Operações de alteração. Cada uma confere que o recurso é da empresa do administrador (senão 404),
// valida a entrada e registra a operação com o administrador como ator.
// ---------------------------------------------------------------------------------------------

use crate::admin::AdminError;
use crate::rbac::{self, Actor};

fn admin_err(error: AdminError) -> (StatusCode, String) {
    match error {
        AdminError::NotFound(what) => (StatusCode::NOT_FOUND, format!("{what} not found")),
        AdminError::Invalid(why) => (StatusCode::BAD_REQUEST, why.to_string()),
        AdminError::Forbidden(why) => (StatusCode::FORBIDDEN, why.to_string()),
        AdminError::Storage(e) => internal(e.to_string()),
    }
}

fn actor(ctx: admin_auth::AdminContext) -> Actor {
    Actor::Panel(ctx.admin_id)
}

/// Dono (empresa) de um recurso, ou 404 se não existir.
async fn owner_tenant(
    db: &sqlx::PgPool,
    sql: &str,
    id: Uuid,
) -> Result<Uuid, (StatusCode, String)> {
    let tenant: Option<Uuid> = sqlx::query_scalar(sql)
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(|e| internal(e.to_string()))?;
    tenant.ok_or((StatusCode::NOT_FOUND, "not found".into()))
}

async fn require_own(
    db: &sqlx::PgPool,
    ctx: admin_auth::AdminContext,
    sql: &str,
    id: Uuid,
) -> Result<(), (StatusCode, String)> {
    if owner_tenant(db, sql, id).await? == ctx.tenant_id {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "not found".into()))
    }
}

fn check_text(
    value: &str,
    min: usize,
    max: usize,
    what: &str,
) -> Result<String, (StatusCode, String)> {
    let trimmed = value.trim();
    if trimmed.len() < min || trimmed.len() > max {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{what} must have between {min} and {max} characters"),
        ));
    }
    Ok(trimmed.to_string())
}

async fn audit_panel(
    db: &sqlx::PgPool,
    ctx: admin_auth::AdminContext,
    action: &str,
    target: Uuid,
    detail: &str,
) -> Result<(), (StatusCode, String)> {
    rbac::record_audit(
        db,
        ctx.tenant_id,
        actor(ctx),
        action,
        &target.to_string(),
        detail,
    )
    .await
    .map_err(admin_err)
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn create_store(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Json(body): Json<NameBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let name = check_text(&body.name, 2, 80, "store name")?;
    let id = crate::admin::create_store(&state.db, ctx.tenant_id, &name)
        .await
        .map_err(admin_err)?;
    audit_panel(&state.db, ctx, "store.create", id, &name).await?;
    Ok((StatusCode::CREATED, Json(json!({"store_id": id}))))
}

#[derive(Deserialize)]
struct CreateEmployeeBody {
    username: String,
    display_name: String,
    password: String,
}

async fn create_employee(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
    Json(body): Json<CreateEmployeeBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let username = check_text(&body.username, 3, 40, "username")?;
    let display_name = check_text(&body.display_name, 2, 80, "display name")?;
    let id = crate::admin::create_employee(
        &state.db,
        ctx.tenant_id,
        &username,
        &display_name,
        &body.password,
        &[store],
    )
    .await
    .map_err(admin_err)?;
    audit_panel(&state.db, ctx, "employee.create", id, &username).await?;
    Ok((StatusCode::CREATED, Json(json!({"employee_id": id}))))
}

#[derive(Deserialize)]
struct BlockedBody {
    blocked: bool,
}

async fn set_blocked(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(employee): Path<Uuid>,
    Json(body): Json<BlockedBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM employees WHERE employee_id = $1",
        employee,
    )
    .await?;
    crate::admin::set_employee_blocked(&state.db, employee, body.blocked)
        .await
        .map_err(admin_err)?;
    audit_panel(
        &state.db,
        ctx,
        if body.blocked {
            "employee.block"
        } else {
            "employee.unblock"
        },
        employee,
        "",
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
}

async fn set_password(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(employee): Path<Uuid>,
    Json(body): Json<PasswordBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM employees WHERE employee_id = $1",
        employee,
    )
    .await?;
    crate::admin::set_employee_password(&state.db, employee, &body.password)
        .await
        .map_err(admin_err)?;
    // A senha nunca vai para a auditoria.
    audit_panel(&state.db, ctx, "employee.password", employee, "").await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_name(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(employee): Path<Uuid>,
    Json(body): Json<NameBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM employees WHERE employee_id = $1",
        employee,
    )
    .await?;
    let name = check_text(&body.name, 2, 80, "display name")?;
    crate::admin::set_employee_display_name(&state.db, employee, &name)
        .await
        .map_err(admin_err)?;
    audit_panel(&state.db, ctx, "employee.rename", employee, &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AssignmentBody {
    store: Uuid,
    active: bool,
}

async fn set_assignment(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(employee): Path<Uuid>,
    Json(body): Json<AssignmentBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM employees WHERE employee_id = $1",
        employee,
    )
    .await?;
    own_store(&state, ctx, body.store).await?;
    crate::admin::set_employee_assignment(&state.db, employee, body.store, body.active)
        .await
        .map_err(admin_err)?;
    audit_panel(
        &state.db,
        ctx,
        if body.active {
            "employee.assign"
        } else {
            "employee.unassign"
        },
        employee,
        &body.store.to_string(),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RoleBody {
    store: Uuid,
    role_id: Uuid,
    assign: bool,
}

async fn set_role(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(employee): Path<Uuid>,
    Json(body): Json<RoleBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM employees WHERE employee_id = $1",
        employee,
    )
    .await?;
    own_store(&state, ctx, body.store).await?;
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM roles WHERE role_id = $1",
        body.role_id,
    )
    .await?;
    let done = if body.assign {
        rbac::assign_role(&state.db, employee, body.store, body.role_id, actor(ctx)).await
    } else {
        rbac::unassign_role(&state.db, employee, body.store, body.role_id, actor(ctx)).await
    }
    .map_err(admin_err)?;
    if done {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "assignment not found".into()))
    }
}

#[derive(Deserialize)]
struct OverrideBody {
    store: Uuid,
    permission: String,
    /// "allow", "deny" ou "none" (remove a exceção).
    effect: String,
}

async fn set_override(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(employee): Path<Uuid>,
    Json(body): Json<OverrideBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM employees WHERE employee_id = $1",
        employee,
    )
    .await?;
    own_store(&state, ctx, body.store).await?;
    let effect = match body.effect.as_str() {
        "allow" | "deny" => Some(body.effect.as_str()),
        "none" => None,
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "effect must be allow, deny or none".into(),
            ))
        }
    };
    let done = rbac::set_override(
        &state.db,
        employee,
        body.store,
        &body.permission,
        effect,
        actor(ctx),
    )
    .await
    .map_err(admin_err)?;
    if done {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "assignment not found".into()))
    }
}

#[derive(Deserialize)]
struct LabelBody {
    label: String,
}

async fn authorize_device(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
    Json(body): Json<LabelBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let label = check_text(&body.label, 2, 60, "device label")?;
    let (device_id, credential) =
        crate::admin::authorize_device(&state.db, ctx.tenant_id, store, &label)
            .await
            .map_err(admin_err)?;
    audit_panel(&state.db, ctx, "device.authorize", device_id, &label).await?;
    // A credencial aparece somente nesta resposta. Não é armazenada nem registrada na auditoria.
    Ok((
        StatusCode::CREATED,
        Json(json!({"device_id": device_id, "credential": credential})),
    ))
}

async fn revoke_device(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(device): Path<Uuid>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM store_devices WHERE device_id = $1",
        device,
    )
    .await?;
    let done = crate::admin::revoke_device(&state.db, device)
        .await
        .map_err(admin_err)?;
    if !done {
        return Err((StatusCode::CONFLICT, "device is already revoked".into()));
    }
    audit_panel(&state.db, ctx, "device.revoke", device, "").await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_device(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(device): Path<Uuid>,
) -> Result<Json<Value>, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM store_devices WHERE device_id = $1",
        device,
    )
    .await?;
    let credential = crate::admin::rotate_device(&state.db, device)
        .await
        .map_err(admin_err)?
        .ok_or((StatusCode::CONFLICT, "device is not active".into()))?;
    audit_panel(&state.db, ctx, "device.rotate", device, "").await?;
    Ok(Json(json!({"device_id": device, "credential": credential})))
}

async fn enroll_gateway(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(store): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    own_store(&state, ctx, store).await?;
    let (gateway_id, token) = crate::admin::enroll_gateway(&state.db, ctx.tenant_id, store)
        .await
        .map_err(admin_err)?;
    audit_panel(
        &state.db,
        ctx,
        "gateway.enroll",
        gateway_id,
        &store.to_string(),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"gateway_id": gateway_id, "token": token})),
    ))
}

async fn revoke_gateway(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(gateway): Path<Uuid>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM store_gateways WHERE gateway_id = $1",
        gateway,
    )
    .await?;
    let done = crate::admin::revoke_gateway(&state.db, gateway)
        .await
        .map_err(admin_err)?;
    if !done {
        return Err((StatusCode::CONFLICT, "gateway is already revoked".into()));
    }
    audit_panel(&state.db, ctx, "gateway.revoke", gateway, "").await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateRoleBody {
    name: String,
    max_discount_bp: i32,
    permissions: Vec<String>,
}

async fn create_role(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Json(body): Json<CreateRoleBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let name = check_text(&body.name, 2, 60, "role name")?;
    let id = rbac::create_role(
        &state.db,
        ctx.tenant_id,
        &name,
        body.max_discount_bp,
        &body.permissions,
        actor(ctx),
    )
    .await
    .map_err(admin_err)?;
    Ok((StatusCode::CREATED, Json(json!({"role_id": id}))))
}

#[derive(Deserialize)]
struct PermissionsBody {
    permissions: Vec<String>,
}

async fn set_role_permissions(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(role): Path<Uuid>,
    Json(body): Json<PermissionsBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM roles WHERE role_id = $1",
        role,
    )
    .await?;
    rbac::set_role_permissions(&state.db, role, &body.permissions, actor(ctx))
        .await
        .map_err(admin_err)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct LimitBody {
    max_discount_bp: i32,
}

async fn set_role_limit(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(role): Path<Uuid>,
    Json(body): Json<LimitBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM roles WHERE role_id = $1",
        role,
    )
    .await?;
    rbac::set_role_discount_limit(&state.db, role, body.max_discount_bp, actor(ctx))
        .await
        .map_err(admin_err)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_role(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<admin_auth::AdminContext>,
    Path(role): Path<Uuid>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_own(
        &state.db,
        ctx,
        "SELECT tenant_id FROM roles WHERE role_id = $1",
        role,
    )
    .await?;
    rbac::delete_role(&state.db, role, actor(ctx))
        .await
        .map_err(admin_err)?;
    Ok(StatusCode::NO_CONTENT)
}
