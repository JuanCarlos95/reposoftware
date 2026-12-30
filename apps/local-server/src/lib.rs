//! Servidor local da loja: Outbox em SQLite, réplica de caixas e funcionários, autenticação de
//! operadores e envio ao central pelo gateway. Opera offline com a última réplica sincronizada.

pub mod auth;
pub mod replica;

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{
    sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow, SqliteSynchronous,
    },
    Row, SqlitePool,
};
use std::{str::FromStr, sync::Arc, time::Duration};
use sync_contract::{
    rbac::{authorizer, is_known, required_permissions},
    registry, PushRequest, PushResponse, SyncEvent, PROTOCOL_VERSION,
};
use tokio::sync::Mutex;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

use uuid::Uuid;

pub use auth::{
    authorize_operation, login, logout, session_access, session_employee, AuthError, LoginOk,
    SessionAccess, DEFAULT_SESSION_TTL_SECS,
};
pub use replica::{
    apply_device_changes, apply_employee_changes, apply_employee_record, apply_record,
    device_status, sync_devices, sync_employees, DeviceSyncReport, EmployeeSyncReport, SyncError,
};

pub const PUSH_BATCH_SIZE: i64 = 100;
const PUSH_PATH: &str = "/api/v1/sync/push";
/// Cabeçalho com a sessão do operador. Obrigatório para tipos de evento que exigem operador.
pub const OPERATOR_SESSION_HEADER: &str = "x-operator-session";
/// Cabeçalho com a aprovação de uso único de um supervisor, para operações sem permissão do operador.
pub const APPROVAL_HEADER: &str = "x-approval";

const INSERT_OUTBOX_SQL: &str = r#"
INSERT INTO outbox
    (event_id, tenant_id, store_id, device_id, device_sequence, event_type,
     schema_version, aggregate_type, aggregate_id, occurred_at, payload, operator_id, signature)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"#;

pub struct AppState {
    pub db: SqlitePool,
    /// Base HTTPS do central, ex.: https://192.168.0.20:8081
    pub central_base: String,
    /// Credencial do gateway desta loja junto ao central.
    pub gateway_token: String,
    /// Validade das sessões de operador, em segundos.
    pub session_ttl_secs: i64,
    pub(crate) http: reqwest::Client,
    /// Serializa envios: duas chamadas simultâneas não reenviam os mesmos eventos.
    pub(crate) push_lock: Mutex<()>,
}

impl AppState {
    /// Falha se a base não for HTTPS: a credencial do gateway nunca viaja em texto claro.
    pub fn new(
        db: SqlitePool,
        central_base: String,
        gateway_token: String,
        http: reqwest::Client,
    ) -> anyhow::Result<Self> {
        transport::require_https(&central_base)?;
        Ok(Self {
            db,
            central_base: central_base.trim_end_matches('/').to_string(),
            gateway_token,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            http,
            push_lock: Mutex::new(()),
        })
    }
}

#[derive(Debug)]
pub enum PushError {
    /// Falha de rede, resposta inválida ou recusa do gateway. Os eventos permanecem pendentes.
    Central(String),
    /// Falha local. Nada foi confirmado.
    Local(String),
}

#[derive(Debug)]
pub enum EnqueueError {
    Invalid(&'static str),
    Conflict,
    Storage(String),
}

/// Caixa autenticado pela réplica local.
#[derive(Debug, Clone)]
pub struct CaixaDevice {
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    pub store_id: Uuid,
    pub public_key: String,
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    service: &'static str,
}

#[derive(Serialize)]
struct EventAccepted {
    event_id: Uuid,
    status: &'static str,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub employee_id: Uuid,
    pub expires_at: i64,
}

pub async fn open_db(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    // Um único escritor: serializa as escritas.
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    migrate(&db).await?;
    Ok(db)
}

const MIGRATIONS: &[(&str, &str)] = &[
    ("0001_outbox", include_str!("../migrations/0001_outbox.sql")),
    (
        "0002_caixa_devices",
        include_str!("../migrations/0002_caixa_devices.sql"),
    ),
    (
        "0003_device_replica",
        include_str!("../migrations/0003_device_replica.sql"),
    ),
    (
        "0004_employees_sessions",
        include_str!("../migrations/0004_employees_sessions.sql"),
    ),
    ("0005_rbac", include_str!("../migrations/0005_rbac.sql")),
];

async fn migrate(db: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
    )
    .execute(db)
    .await?;
    for (name, sql) in MIGRATIONS {
        let applied: Option<String> =
            sqlx::query_scalar("SELECT name FROM schema_migrations WHERE name = ?")
                .bind(name)
                .fetch_optional(db)
                .await?;
        if applied.is_none() {
            let mut tx = db.begin().await?;
            sqlx::raw_sql(sql).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO schema_migrations (name) VALUES (?)")
                .bind(name)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

pub fn build_router(state: Arc<AppState>) -> Router {
    // Só /health é público. O restante exige credencial de caixa presente na réplica.
    let protected = Router::new()
        .route("/api/v1/events", post(create_event))
        .route("/api/v1/sync/push", post(push_handler))
        .route("/api/v1/sync/devices", post(devices_handler))
        .route("/api/v1/sync/employees", post(employees_handler))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/logout", post(logout_handler))
        .route("/api/v1/auth/approve", post(approve_handler))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_caixa));

    Router::new()
        .route("/health", get(health))
        .merge(protected)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

async fn require_caixa(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;

    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT device_id, tenant_id, store_id, public_key FROM devices \
         WHERE token_hash = ? AND status = 'active'",
    )
    .bind(sync_contract::token_hash(token))
    .fetch_optional(&state.db)
    .await
    .map_err(internal_error)?;

    let caixa = row
        .and_then(|(device, tenant, store, key)| {
            Some(CaixaDevice {
                device_id: Uuid::parse_str(&device).ok()?,
                tenant_id: Uuid::parse_str(&tenant).ok()?,
                store_id: Uuid::parse_str(&store).ok()?,
                public_key: key,
            })
        })
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "unknown or revoked device".to_string(),
        ))?;

    request.extensions_mut().insert(caixa);
    Ok(next.run(request).await)
}

/// Grava um evento já assinado pelo caixa como pendente. Valida o registro de tipos, não a assinatura.
pub async fn enqueue(db: &SqlitePool, event: &SyncEvent) -> Result<(), EnqueueError> {
    if event.device_sequence <= 0 {
        return Err(EnqueueError::Invalid("device_sequence must be positive"));
    }
    if event.signature.is_empty() {
        return Err(EnqueueError::Invalid("event must be signed by its device"));
    }
    if let Err(error) = registry::validate(event) {
        return Err(EnqueueError::Invalid(error.message));
    }

    let payload =
        serde_json::to_string(&event.payload).map_err(|e| EnqueueError::Storage(e.to_string()))?;

    sqlx::query(INSERT_OUTBOX_SQL)
        .bind(event.event_id.to_string())
        .bind(event.tenant_id.to_string())
        .bind(event.store_id.to_string())
        .bind(event.device_id.to_string())
        .bind(event.device_sequence)
        .bind(&event.event_type)
        .bind(event.schema_version as i64)
        .bind(&event.aggregate_type)
        .bind(event.aggregate_id.to_string())
        .bind(event.occurred_at.to_rfc3339())
        .bind(payload)
        .bind(event.operator_id.map(|id| id.to_string()))
        .bind(&event.signature)
        .execute(db)
        .await
        .map_err(|e| {
            if e.as_database_error()
                .is_some_and(|db| db.is_unique_violation())
            {
                EnqueueError::Conflict
            } else {
                EnqueueError::Storage(e.to_string())
            }
        })?;
    Ok(())
}

/// Envia até `PUSH_BATCH_SIZE` eventos pendentes (lote com vários caixas) e aplica a resposta
/// somente depois de validá-la contra o lote enviado.
pub async fn push_outbox(state: &AppState) -> Result<PushResponse, PushError> {
    let _guard = state.push_lock.lock().await;

    let events = load_pending(&state.db).await.map_err(PushError::Local)?;
    if events.is_empty() {
        return Ok(PushResponse {
            protocol_version: PROTOCOL_VERSION,
            accepted: vec![],
            duplicates: vec![],
            rejected: vec![],
        });
    }
    let batch_ids: Vec<Uuid> = events.iter().map(|e| e.event_id).collect();
    let request = PushRequest {
        protocol_version: PROTOCOL_VERSION,
        events,
    };

    let url = format!("{}{}", state.central_base, PUSH_PATH);
    let result: Result<PushResponse, String> = match state
        .http
        .post(&url)
        .bearer_auth(&state.gateway_token)
        .json(&request)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response
            .json::<PushResponse>()
            .await
            .map_err(|e| format!("invalid central response: {e}")),
        Ok(response) => Err(format!("central returned {}", response.status())),
        Err(e) => Err(format!("central unavailable: {e}")),
    };

    let response = match result.and_then(|r| validate_response(&r, &batch_ids).map(|_| r)) {
        Ok(response) => response,
        Err(message) => {
            warn!(%message, "push failed; events stay pending");
            record_failure(&state.db, &batch_ids, &message)
                .await
                .map_err(|e| PushError::Local(e.to_string()))?;
            return Err(PushError::Central(message));
        }
    };

    apply_result(&state.db, &response)
        .await
        .map_err(|e| PushError::Local(e.to_string()))?;
    Ok(response)
}

/// A resposta só vale se refletir exatamente o lote: sem ids estranhos, sem repetição,
/// sem o mesmo id em duas categorias e com a versão do protocolo esperada.
pub fn validate_response(response: &PushResponse, batch: &[Uuid]) -> Result<(), String> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err("central answered with a different protocol_version".into());
    }
    let mut seen = std::collections::HashSet::new();
    let answered = response
        .accepted
        .iter()
        .chain(&response.duplicates)
        .chain(response.rejected.iter().map(|r| &r.event_id));
    for id in answered {
        if !batch.contains(id) {
            return Err(format!(
                "central answered for an event that was not sent: {id}"
            ));
        }
        if !seen.insert(*id) {
            return Err(format!("central answered twice for event {id}"));
        }
    }
    Ok(())
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        service: "local-server",
    })
}

async fn create_event(
    State(state): State<Arc<AppState>>,
    Extension(caixa): Extension<CaixaDevice>,
    headers: HeaderMap,
    Json(event): Json<SyncEvent>,
) -> Result<(StatusCode, Json<EventAccepted>), (StatusCode, String)> {
    // Identidade do caixa: o evento precisa declarar o próprio caixa, sua loja e seu tenant.
    if event.device_id != caixa.device_id {
        return Err((
            StatusCode::FORBIDDEN,
            "event device_id differs from caixa credential".into(),
        ));
    }
    if event.tenant_id != caixa.tenant_id || event.store_id != caixa.store_id {
        return Err((
            StatusCode::FORBIDDEN,
            "event tenant or store differs from caixa".into(),
        ));
    }
    if event.verify(&caixa.public_key).is_err() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid event signature".into(),
        ));
    }

    // Operação comercial: funcionário identificado por sessão válida, com as permissões exigidas.
    let mut consumed: Option<Uuid> = None;
    let requires_operator = registry::spec_for(&event.event_type)
        .map(|spec| spec.requires_operator)
        .unwrap_or(false);
    if requires_operator || event.operator_id.is_some() {
        let token = headers
            .get(OPERATOR_SESSION_HEADER)
            .and_then(|value| value.to_str().ok())
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "operator session required".to_string(),
            ))?;
        let access = session_access(&state.db, token, caixa.device_id)
            .await
            .map_err(|e| internal_error(format!("{e:?}")))?
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "operator session is invalid or expired".to_string(),
            ))?;
        if event.operator_id != Some(access.employee_id) {
            return Err((
                StatusCode::FORBIDDEN,
                "event operator differs from the authenticated session".into(),
            ));
        }

        let missing: Vec<&str> = required_permissions(&event, access.discount_limit_bp)
            .into_iter()
            .filter(|p| !access.permissions.iter().any(|held| held == p))
            .collect();
        if !missing.is_empty() {
            let approval_id = headers
                .get(APPROVAL_HEADER)
                .and_then(|value| value.to_str().ok())
                .and_then(|text| Uuid::parse_str(text).ok())
                .ok_or((
                    StatusCode::FORBIDDEN,
                    "PERMISSION_DENIED: operator lacks a required permission".to_string(),
                ))?;
            if missing.len() != 1 {
                return Err((
                    StatusCode::FORBIDDEN,
                    "PERMISSION_DENIED: one approval covers one permission".into(),
                ));
            }
            let approval =
                auth::consume_approval(&state.db, approval_id, caixa.device_id, access.employee_id)
                    .await
                    .map_err(|e| internal_error(format!("{e:?}")))?
                    .ok_or((
                        StatusCode::FORBIDDEN,
                        "approval is invalid, used or expired".to_string(),
                    ))?;
            if approval.permission != missing[0] || authorizer(&event) != Some(approval.authorizer)
            {
                auth::release_approval(&state.db, approval_id)
                    .await
                    .map_err(|e| internal_error(format!("{e:?}")))?;
                return Err((
                    StatusCode::FORBIDDEN,
                    "approval does not match this operation".into(),
                ));
            }
            consumed = Some(approval_id);
        }
    }

    if let Err(e) = enqueue(&state.db, &event).await {
        if let Some(approval_id) = consumed {
            auth::release_approval(&state.db, approval_id)
                .await
                .map_err(|e| internal_error(format!("{e:?}")))?;
        }
        return Err(match e {
            EnqueueError::Invalid(message) => (StatusCode::BAD_REQUEST, message.to_string()),
            EnqueueError::Conflict => (
                StatusCode::CONFLICT,
                "event_id or device_sequence already exists".to_string(),
            ),
            EnqueueError::Storage(message) => internal_error(message),
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(EventAccepted {
            event_id: event.event_id,
            status: "pending",
        }),
    ))
}

#[derive(Deserialize)]
pub struct ApproveRequest {
    pub username: String,
    pub password: String,
    pub permission: String,
}

#[derive(Serialize)]
pub struct ApproveResponse {
    pub approval_id: Uuid,
    pub authorized_by: Uuid,
    pub expires_at: i64,
}

/// Supervisor autentica-se neste caixa para liberar uma permissão ao operador em sessão.
async fn approve_handler(
    State(state): State<Arc<AppState>>,
    Extension(caixa): Extension<CaixaDevice>,
    headers: HeaderMap,
    Json(request): Json<ApproveRequest>,
) -> Result<(StatusCode, Json<ApproveResponse>), (StatusCode, String)> {
    if !is_known(&request.permission) {
        return Err((StatusCode::BAD_REQUEST, "unknown permission".into()));
    }
    let token = headers
        .get(OPERATOR_SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "operator session required".to_string(),
        ))?;
    match authorize_operation(
        &state.db,
        caixa.device_id,
        token,
        &request.username,
        &request.password,
        &request.permission,
    )
    .await
    {
        Ok(ok) => Ok((
            StatusCode::CREATED,
            Json(ApproveResponse {
                approval_id: ok.approval_id,
                authorized_by: ok.authorized_by,
                expires_at: ok.expires_at,
            }),
        )),
        Err(AuthError::InvalidCredentials) | Err(AuthError::NoSession) => Err((
            StatusCode::UNAUTHORIZED,
            "invalid credentials or session".into(),
        )),
        Err(AuthError::Locked { until }) => Err((
            StatusCode::LOCKED,
            format!("too many failed attempts; locked until {until}"),
        )),
        Err(AuthError::Blocked) => Err((StatusCode::FORBIDDEN, "authorizer is blocked".into())),
        Err(AuthError::NotPermitted) => Err((
            StatusCode::FORBIDDEN,
            "authorizer lacks this permission".into(),
        )),
        Err(AuthError::SelfApproval) => Err((
            StatusCode::FORBIDDEN,
            "an operator cannot authorize itself".into(),
        )),
        Err(AuthError::Storage(message)) => Err(internal_error(message)),
    }
}

async fn login_handler(
    State(state): State<Arc<AppState>>,
    Extension(caixa): Extension<CaixaDevice>,
    Json(request): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, (StatusCode, String)> {
    match login(
        &state.db,
        caixa.device_id,
        &request.username,
        &request.password,
        state.session_ttl_secs,
    )
    .await
    {
        Ok(ok) => Ok(Json(LoginResponse {
            token: ok.token,
            employee_id: ok.employee_id,
            expires_at: ok.expires_at,
        })),
        Err(AuthError::InvalidCredentials) => {
            Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()))
        }
        Err(AuthError::Locked { until }) => Err((
            StatusCode::LOCKED,
            format!("too many failed attempts; locked until {until}"),
        )),
        Err(AuthError::Blocked) => Err((StatusCode::FORBIDDEN, "employee is blocked".into())),
        Err(AuthError::Storage(message)) => Err(internal_error(message)),
        Err(other) => Err(internal_error(format!("{other:?}"))),
    }
}

async fn logout_handler(
    State(state): State<Arc<AppState>>,
    Extension(caixa): Extension<CaixaDevice>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    let token = headers
        .get(OPERATOR_SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "operator session required".to_string(),
        ))?;
    match logout(&state.db, caixa.device_id, token).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((StatusCode::UNAUTHORIZED, "session is not active".into())),
        Err(AuthError::Storage(message)) => Err(internal_error(message)),
        Err(other) => Err(internal_error(format!("{other:?}"))),
    }
}

async fn push_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<PushResponse>, (StatusCode, String)> {
    match push_outbox(&state).await {
        Ok(response) => Ok(Json(response)),
        Err(PushError::Central(message)) => Err((StatusCode::BAD_GATEWAY, message)),
        Err(PushError::Local(message)) => Err(internal_error(message)),
    }
}

async fn devices_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<DeviceSyncReport>, (StatusCode, String)> {
    sync_devices(&state)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
}

async fn employees_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<EmployeeSyncReport>, (StatusCode, String)> {
    sync_employees(&state)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
}

/// Executa pull de caixas e funcionários e envio de eventos em intervalos regulares.
/// Falhas são registradas; a operação local nunca depende deste laço.
pub async fn run_sync_loop(state: Arc<AppState>, interval: Duration) {
    loop {
        match sync_devices(&state).await {
            Ok(report) => info!(?report, "device replica synced"),
            Err(error) => warn!(%error, "device sync failed; keeping last replica"),
        }
        match sync_employees(&state).await {
            Ok(report) => info!(?report, "employee replica synced"),
            Err(error) => warn!(%error, "employee sync failed; keeping last replica"),
        }
        if let Err(error) = push_outbox(&state).await {
            warn!(?error, "outbox push did not complete");
        }
        tokio::time::sleep(interval).await;
    }
}

async fn load_pending(db: &SqlitePool) -> Result<Vec<SyncEvent>, String> {
    let rows = sqlx::query(
        "SELECT event_id, tenant_id, store_id, device_id, device_sequence, event_type, \
         schema_version, aggregate_type, aggregate_id, occurred_at, payload, operator_id, signature \
         FROM outbox WHERE status = 'pending' ORDER BY rowid LIMIT ?",
    )
    .bind(PUSH_BATCH_SIZE)
    .fetch_all(db)
    .await
    .map_err(|e| e.to_string())?;
    rows.iter().map(row_to_event).collect()
}

fn row_to_event(row: &SqliteRow) -> Result<SyncEvent, String> {
    let occurred: String = column(row, "occurred_at")?;
    let payload: String = column(row, "payload")?;
    let schema_version: i64 = column(row, "schema_version")?;
    let operator: Option<String> = column(row, "operator_id")?;
    Ok(SyncEvent {
        event_id: uuid_column(row, "event_id")?,
        tenant_id: uuid_column(row, "tenant_id")?,
        store_id: uuid_column(row, "store_id")?,
        device_id: uuid_column(row, "device_id")?,
        device_sequence: column(row, "device_sequence")?,
        event_type: column(row, "event_type")?,
        schema_version: u16::try_from(schema_version).map_err(|e| e.to_string())?,
        aggregate_type: column(row, "aggregate_type")?,
        aggregate_id: uuid_column(row, "aggregate_id")?,
        occurred_at: DateTime::parse_from_rfc3339(&occurred)
            .map_err(|e| e.to_string())?
            .with_timezone(&Utc),
        payload: serde_json::from_str(&payload).map_err(|e| e.to_string())?,
        operator_id: operator
            .map(|text| Uuid::parse_str(&text).map_err(|e| format!("operator_id: {e}")))
            .transpose()?,
        signature: column(row, "signature")?,
    })
}

fn column<'r, T>(row: &'r SqliteRow, name: &str) -> Result<T, String>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(name).map_err(|e| format!("{name}: {e}"))
}

fn uuid_column(row: &SqliteRow, name: &str) -> Result<Uuid, String> {
    let text: String = column(row, name)?;
    Uuid::parse_str(&text).map_err(|e| format!("{name}: {e}"))
}

async fn apply_result(db: &SqlitePool, result: &PushResponse) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    for id in result.accepted.iter().chain(&result.duplicates) {
        sqlx::query(
            "UPDATE outbox SET status = 'synced', synced_at = CURRENT_TIMESTAMP, last_error = NULL \
             WHERE event_id = ?",
        )
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
    }
    for rejected in &result.rejected {
        sqlx::query("UPDATE outbox SET status = 'rejected', last_error = ? WHERE event_id = ?")
            .bind(format!("{}: {}", rejected.code, rejected.message))
            .bind(rejected.event_id.to_string())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

async fn record_failure(db: &SqlitePool, ids: &[Uuid], message: &str) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    for id in ids {
        sqlx::query(
            "UPDATE outbox SET attempts = attempts + 1, last_error = ? \
             WHERE event_id = ? AND status = 'pending'",
        )
        .bind(message)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

fn internal_error<E: std::fmt::Display>(error: E) -> (StatusCode, String) {
    error!(%error, "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
}
