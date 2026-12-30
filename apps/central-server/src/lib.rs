//! Servidor central: autoridade sobre empresas, lojas, gateways, caixas e funcionários.
//!
//! - Gateway autentica-se com credencial própria; o escopo (empresa e loja) vem dela.
//! - Cada evento é validado individualmente: registro de tipo, tempo, caixa autorizado,
//!   assinatura, operador autorizado e identidade preservada. Um evento rejeitado não bloqueia os demais.

pub mod admin;
pub mod admin_api;
pub mod admin_auth;
pub mod input;
pub mod migrations;
pub mod rbac;

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::sync::Arc;
use sync_contract::{
    AssignmentStatus, DeviceRecord, DeviceStatus, DevicesPage, EmployeeRecord, EmployeeStatus,
    EmployeesPage, PushRequest, PushResponse, RejectedEvent, SyncEvent, PROTOCOL_VERSION,
};
use tower_http::trace::TraceLayer;
use tracing::error;
use uuid::Uuid;

pub use migrations::migrate;

pub const MAX_BATCH_SIZE: usize = 100;
pub const MAX_PAGE_SIZE: i64 = 500;
/// Tolerância para relógio de caixa adiantado. Acima disso, o evento é recusado.
pub const MAX_FUTURE_SKEW_MINUTES: i64 = 5;
const SEQUENCE_CONSTRAINT: &str = "sync_events_device_id_device_sequence_key";

const INSERT_EVENT_SQL: &str = r#"
INSERT INTO sync_events
    (event_id, tenant_id, store_id, device_id, device_sequence,
     event_type, schema_version, aggregate_type, aggregate_id, occurred_at, payload,
     operator_id, gateway_id, signature)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (event_id) DO NOTHING
"#;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
}

/// Escopo autenticado do gateway. Nunca vem do corpo da requisição.
#[derive(Debug, Clone, Copy)]
pub struct Gateway {
    pub gateway_id: Uuid,
    pub tenant_id: Uuid,
    pub store_id: Uuid,
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    service: &'static str,
}

#[derive(Deserialize)]
struct SinceQuery {
    since: Option<i64>,
}

enum Outcome {
    Accepted,
    Duplicate,
    Rejected {
        code: &'static str,
        message: &'static str,
    },
}

pub fn build_router(state: AppState) -> Router {
    let shared = Arc::new(state);
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/sync/push", post(push))
        .route("/api/v1/gateway/devices", get(gateway_devices))
        .route("/api/v1/gateway/employees", get(gateway_employees))
        .with_state(shared.clone())
        .merge(admin_api::admin_router(shared))
        .layer(TraceLayer::new_for_http())
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        service: "central-server",
    })
}

pub async fn authenticate_gateway(
    db: &PgPool,
    headers: &HeaderMap,
) -> Result<Gateway, (StatusCode, String)> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;

    let row: Option<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT gateway_id, tenant_id, store_id FROM store_gateways \
         WHERE token_hash = $1 AND status = 'active'",
    )
    .bind(sync_contract::token_hash(token))
    .fetch_optional(db)
    .await
    .map_err(internal_error)?;

    row.map(|(gateway_id, tenant_id, store_id)| Gateway {
        gateway_id,
        tenant_id,
        store_id,
    })
    .ok_or((
        StatusCode::UNAUTHORIZED,
        "invalid or revoked gateway token".into(),
    ))
}

async fn push(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<PushRequest>,
) -> Result<Json<PushResponse>, (StatusCode, String)> {
    let gateway = authenticate_gateway(&state.db, &headers).await?;

    if request.protocol_version != PROTOCOL_VERSION {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("unsupported protocol_version: expected {PROTOCOL_VERSION}"),
        ));
    }
    if request.events.len() > MAX_BATCH_SIZE {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("maximum batch size is {MAX_BATCH_SIZE}"),
        ));
    }

    let mut response = PushResponse {
        protocol_version: PROTOCOL_VERSION,
        accepted: vec![],
        duplicates: vec![],
        rejected: vec![],
    };

    // Cada evento é tratado isoladamente: uma rejeição não interrompe o lote.
    for event in request.events {
        match process_event(&state.db, &gateway, &event).await? {
            Outcome::Accepted => response.accepted.push(event.event_id),
            Outcome::Duplicate => response.duplicates.push(event.event_id),
            Outcome::Rejected { code, message } => response.rejected.push(RejectedEvent {
                event_id: event.event_id,
                code: code.into(),
                message: message.into(),
            }),
        }
    }

    Ok(Json(response))
}

async fn process_event(
    db: &PgPool,
    gateway: &Gateway,
    event: &SyncEvent,
) -> Result<Outcome, (StatusCode, String)> {
    // 1. Já recebido? Idempotência vem antes das regras atuais de autorização.
    if let Some(stored) = load_stored(db, event.event_id)
        .await
        .map_err(internal_error)?
    {
        return Ok(if same_content(&stored, event) {
            Outcome::Duplicate
        } else {
            rejected(
                "EVENT_ID_REUSED",
                "event_id already exists with different content",
            )
        });
    }

    // 2. Forma do envelope.
    if event.device_sequence <= 0
        || event.schema_version == 0
        || event.schema_version > i16::MAX as u16
        || event.event_type.trim().is_empty()
        || event.aggregate_type.trim().is_empty()
    {
        return Ok(rejected(
            "INVALID_EVENT",
            "invalid sequence, schema version, type or aggregate",
        ));
    }

    // 3. Registro de tipos: tipo, versão, agregado, payload e exigência de operador.
    if let Err(error) = sync_contract::registry::validate(event) {
        return Ok(Outcome::Rejected {
            code: error.code,
            message: error.message,
        });
    }

    // 4. Escopo do gateway.
    if event.tenant_id != gateway.tenant_id {
        return Ok(rejected(
            "TENANT_MISMATCH",
            "event tenant differs from gateway tenant",
        ));
    }
    if event.store_id != gateway.store_id {
        return Ok(rejected(
            "STORE_MISMATCH",
            "event store differs from gateway store",
        ));
    }

    // 5. Tempo: o caixa informa `occurred_at`, mas não pode estar adiantado além da tolerância.
    if event.occurred_at > Utc::now() + ChronoDuration::minutes(MAX_FUTURE_SKEW_MINUTES) {
        return Ok(rejected(
            "CLOCK_IN_FUTURE",
            "occurred_at is ahead of the central clock",
        ));
    }

    // 6. Caixa autorizado nesta loja. Caixa de outra loja ou desconhecido recebe a mesma resposta.
    let device: Option<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT tenant_id, store_id, public_key, status FROM store_devices WHERE device_id = $1",
    )
    .bind(event.device_id)
    .fetch_optional(db)
    .await
    .map_err(internal_error)?;
    let Some((tenant_id, store_id, public_key, status)) = device else {
        return Ok(rejected(
            "DEVICE_NOT_AUTHORIZED",
            "device is not authorized for this store",
        ));
    };
    if tenant_id != gateway.tenant_id || store_id != gateway.store_id {
        return Ok(rejected(
            "DEVICE_NOT_AUTHORIZED",
            "device is not authorized for this store",
        ));
    }
    if status != "active" {
        return Ok(rejected("DEVICE_REVOKED", "device has been revoked"));
    }

    // 7. Assinatura do próprio caixa, que cobre também o operador.
    if event.verify(&public_key).is_err() {
        return Ok(rejected(
            "BAD_SIGNATURE",
            "event signature does not match the device",
        ));
    }

    // 8. Operador: pertence à loja, está ativo e possui as permissões exigidas pelo evento.
    //    Autorização especial: um autorizador da mesma loja pode cobrir as permissões que faltam.
    if let Some(operator) = event.operator_id {
        let row: Option<(String, String, Vec<String>, i32)> = sqlx::query_as(
            "SELECT e.status, a.status, a.permissions, a.discount_limit_bp FROM employee_store_assignments a \
             JOIN employees e ON e.employee_id = a.employee_id AND e.tenant_id = a.tenant_id \
             WHERE a.employee_id = $1 AND a.store_id = $2 AND a.tenant_id = $3",
        )
        .bind(operator)
        .bind(gateway.store_id)
        .bind(gateway.tenant_id)
        .fetch_optional(db)
        .await
        .map_err(internal_error)?;
        let Some((employee, assignment, permissions, limit)) = row else {
            return Ok(rejected(
                "OPERATOR_NOT_AUTHORIZED",
                "operator is not assigned to this store",
            ));
        };
        if assignment != "active" {
            return Ok(rejected(
                "OPERATOR_NOT_AUTHORIZED",
                "operator is not assigned to this store",
            ));
        }
        if employee == "blocked" {
            return Ok(rejected("OPERATOR_BLOCKED", "operator is blocked"));
        }
        let missing: Vec<&str> = sync_contract::rbac::required_permissions(event, limit)
            .into_iter()
            .filter(|p| !permissions.iter().any(|held| held == p))
            .collect();
        if !missing.is_empty() {
            let covered = match sync_contract::rbac::authorizer(event) {
                Some(authorizer) if authorizer != operator => {
                    authorizer_covers(db, gateway, authorizer, &missing)
                        .await
                        .map_err(internal_error)?
                }
                _ => false,
            };
            if !covered {
                return Ok(rejected(
                    "PERMISSION_DENIED",
                    "operator lacks a permission required by this event",
                ));
            }
        }
    }

    // 9. Gravação idempotente. Colisão de sequência cai no índice único (device_id, device_sequence).
    let result = sqlx::query(INSERT_EVENT_SQL)
        .bind(event.event_id)
        .bind(event.tenant_id)
        .bind(event.store_id)
        .bind(event.device_id)
        .bind(event.device_sequence)
        .bind(&event.event_type)
        .bind(event.schema_version as i16)
        .bind(&event.aggregate_type)
        .bind(event.aggregate_id)
        .bind(event.occurred_at)
        .bind(&event.payload)
        .bind(event.operator_id)
        .bind(gateway.gateway_id)
        .bind(&event.signature)
        .execute(db)
        .await;

    match result {
        Ok(done) if done.rows_affected() == 1 => Ok(Outcome::Accepted),
        // Outro gateway gravou o mesmo event_id entre a leitura e a escrita.
        Ok(_) => match load_stored(db, event.event_id)
            .await
            .map_err(internal_error)?
        {
            Some(stored) if same_content(&stored, event) => Ok(Outcome::Duplicate),
            _ => Ok(rejected(
                "EVENT_ID_REUSED",
                "event_id already exists with different content",
            )),
        },
        Err(error) if is_unique_violation(&error, SEQUENCE_CONSTRAINT) => Ok(rejected(
            "SEQUENCE_CONFLICT",
            "device_sequence already belongs to another event",
        )),
        Err(error) => Err(internal_error(error)),
    }
}

type StoredEvent = (
    Uuid,
    Uuid,
    Uuid,
    Uuid,
    i64,
    String,
    i16,
    String,
    Uuid,
    DateTime<Utc>,
    Value,
    Option<Uuid>,
    String,
);

async fn load_stored(db: &PgPool, event_id: Uuid) -> Result<Option<StoredEvent>, sqlx::Error> {
    sqlx::query_as(
        "SELECT event_id, tenant_id, store_id, device_id, device_sequence, event_type, \
         schema_version, aggregate_type, aggregate_id, occurred_at, payload, operator_id, \
         COALESCE(signature, '') \
         FROM sync_events WHERE event_id = $1",
    )
    .bind(event_id)
    .fetch_optional(db)
    .await
}

/// Compara o conteúdo recebido com o armazenado. Microssegundos, pois o PostgreSQL guarda nessa precisão.
fn same_content(stored: &StoredEvent, event: &SyncEvent) -> bool {
    stored.0 == event.event_id
        && stored.1 == event.tenant_id
        && stored.2 == event.store_id
        && stored.3 == event.device_id
        && stored.4 == event.device_sequence
        && stored.5 == event.event_type
        && stored.6 == event.schema_version as i16
        && stored.7 == event.aggregate_type
        && stored.8 == event.aggregate_id
        && stored.9.timestamp_micros() == event.occurred_at.timestamp_micros()
        && stored.10 == event.payload
        && stored.11 == event.operator_id
        && stored.12 == event.signature
}

async fn gateway_devices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<SinceQuery>,
) -> Result<Json<DevicesPage>, (StatusCode, String)> {
    let gateway = authenticate_gateway(&state.db, &headers).await?;
    let since = query.since.unwrap_or(0).max(0);

    let rows: Vec<DeviceRow> = sqlx::query_as(
        "SELECT device_id, tenant_id, store_id, label, token_hash, public_key, status, version \
         FROM store_devices \
         WHERE store_id = $1 AND tenant_id = $2 AND version > $3 \
         ORDER BY version LIMIT $4",
    )
    .bind(gateway.store_id)
    .bind(gateway.tenant_id)
    .bind(since)
    .bind(MAX_PAGE_SIZE)
    .fetch_all(&state.db)
    .await
    .map_err(internal_error)?;

    let cursor = rows.last().map(|row| row.7).unwrap_or(since);
    let devices = rows
        .into_iter()
        .map(
            |(device_id, tenant_id, store_id, label, token_hash, public_key, status, version)| {
                DeviceRecord {
                    device_id,
                    tenant_id,
                    store_id,
                    label,
                    token_hash,
                    public_key,
                    status: if status == "active" {
                        DeviceStatus::Active
                    } else {
                        DeviceStatus::Revoked
                    },
                    version,
                }
            },
        )
        .collect();

    Ok(Json(DevicesPage {
        protocol_version: PROTOCOL_VERSION,
        devices,
        cursor,
    }))
}

/// Funcionários associados à loja do gateway, com o hash da senha e o estado atual.
async fn gateway_employees(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<SinceQuery>,
) -> Result<Json<EmployeesPage>, (StatusCode, String)> {
    let gateway = authenticate_gateway(&state.db, &headers).await?;
    let since = query.since.unwrap_or(0).max(0);

    let rows: Vec<EmployeeRow> = sqlx::query_as(
        "SELECT e.employee_id, e.tenant_id, a.store_id, e.username, e.display_name, \
         e.password_hash, e.status, a.status, a.version, a.permissions, a.discount_limit_bp \
         FROM employee_store_assignments a \
         JOIN employees e ON e.employee_id = a.employee_id AND e.tenant_id = a.tenant_id \
         WHERE a.store_id = $1 AND a.tenant_id = $2 AND a.version > $3 \
         ORDER BY a.version LIMIT $4",
    )
    .bind(gateway.store_id)
    .bind(gateway.tenant_id)
    .bind(since)
    .bind(MAX_PAGE_SIZE)
    .fetch_all(&state.db)
    .await
    .map_err(internal_error)?;

    let cursor = rows.last().map(|row| row.8).unwrap_or(since);
    let employees = rows
        .into_iter()
        .map(|row| EmployeeRecord {
            permissions: row.9,
            discount_limit_bp: row.10,
            employee_id: row.0,
            tenant_id: row.1,
            store_id: row.2,
            username: row.3,
            display_name: row.4,
            password_hash: row.5,
            status: if row.6 == "active" {
                EmployeeStatus::Active
            } else {
                EmployeeStatus::Blocked
            },
            assignment: if row.7 == "active" {
                AssignmentStatus::Active
            } else {
                AssignmentStatus::Removed
            },
            version: row.8,
        })
        .collect();

    Ok(Json(EmployeesPage {
        protocol_version: PROTOCOL_VERSION,
        employees,
        cursor,
    }))
}

type DeviceRow = (Uuid, Uuid, Uuid, String, String, String, String, i64);
type EmployeeRow = (
    Uuid,
    Uuid,
    Uuid,
    String,
    String,
    String,
    String,
    String,
    i64,
    Vec<String>,
    i32,
);

/// O autorizador está ativo, associado à loja do gateway e possui todas as permissões faltantes.
async fn authorizer_covers(
    db: &PgPool,
    gateway: &Gateway,
    authorizer: Uuid,
    missing: &[&str],
) -> Result<bool, sqlx::Error> {
    let row: Option<(String, String, Vec<String>)> = sqlx::query_as(
        "SELECT e.status, a.status, a.permissions FROM employee_store_assignments a \
         JOIN employees e ON e.employee_id = a.employee_id AND e.tenant_id = a.tenant_id \
         WHERE a.employee_id = $1 AND a.store_id = $2 AND a.tenant_id = $3",
    )
    .bind(authorizer)
    .bind(gateway.store_id)
    .bind(gateway.tenant_id)
    .fetch_optional(db)
    .await?;
    Ok(match row {
        Some((employee, assignment, permissions)) => {
            employee == "active"
                && assignment == "active"
                && missing
                    .iter()
                    .all(|p| permissions.iter().any(|held| held == p))
        }
        None => false,
    })
}

fn rejected(code: &'static str, message: &'static str) -> Outcome {
    Outcome::Rejected { code, message }
}

fn is_unique_violation(error: &sqlx::Error, constraint: &str) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation() && db.constraint() == Some(constraint))
}

fn internal_error<E: std::fmt::Display>(error: E) -> (StatusCode, String) {
    error!(%error, "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
}
