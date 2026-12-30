//! Réplica local dos caixas autorizados pelo central.
//!
//! Regras:
//! - Só entra caixa que o central autorizou. O enrolamento local não cria dispositivos.
//! - Uma versão mais antiga nunca sobrescreve uma mais nova (idempotência do pull).
//! - O cursor só avança com a confirmação do central, na mesma transação das alterações.

use crate::AppState;
use serde::Serialize;
use sqlx::SqlitePool;
use sync_contract::{
    AssignmentStatus, DeviceRecord, DeviceStatus, DevicesPage, EmployeeRecord, EmployeeStatus,
    EmployeesPage, PROTOCOL_VERSION,
};
use uuid::Uuid;

#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct DeviceSyncReport {
    pub applied: usize,
    pub cursor: i64,
}

#[derive(Debug)]
pub enum SyncError {
    Central(String),
    Replica(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Central(m) => write!(f, "central: {m}"),
            SyncError::Replica(m) => write!(f, "replica: {m}"),
        }
    }
}

/// Faz pull dos caixas alterados desde o cursor confirmado e aplica na réplica.
pub async fn sync_devices(state: &AppState) -> Result<DeviceSyncReport, SyncError> {
    let since: i64 = sqlx::query_scalar("SELECT devices_cursor FROM sync_state WHERE id = 1")
        .fetch_one(&state.db)
        .await
        .map_err(|e| SyncError::Replica(e.to_string()))?;

    let url = format!(
        "{}/api/v1/gateway/devices?since={since}",
        state.central_base
    );
    let response = state
        .http
        .get(&url)
        .bearer_auth(&state.gateway_token)
        .send()
        .await
        .map_err(|e| SyncError::Central(format!("unavailable: {e}")))?;
    if !response.status().is_success() {
        return Err(SyncError::Central(format!(
            "returned {}",
            response.status()
        )));
    }
    let page: DevicesPage = response
        .json()
        .await
        .map_err(|e| SyncError::Central(format!("invalid page: {e}")))?;

    apply_device_changes(&state.db, &page, since).await
}

/// Aplica uma página do central. Valida protocolo, cursor e escopo da loja antes de gravar.
pub async fn apply_device_changes(
    db: &SqlitePool,
    page: &DevicesPage,
    since: i64,
) -> Result<DeviceSyncReport, SyncError> {
    if page.protocol_version != PROTOCOL_VERSION {
        return Err(SyncError::Central("different protocol_version".into()));
    }
    if page.cursor < since {
        return Err(SyncError::Central("cursor moved backwards".into()));
    }
    if page.devices.iter().any(|d| d.version > page.cursor) {
        return Err(SyncError::Central("device version beyond cursor".into()));
    }

    let mut tx = db.begin().await.map_err(replica_err)?;

    let replica_store: Option<String> =
        sqlx::query_scalar("SELECT store_id FROM sync_state WHERE id = 1")
            .fetch_one(&mut *tx)
            .await
            .map_err(replica_err)?;
    let mut expected_store = replica_store.clone();
    for device in &page.devices {
        let store = device.store_id.to_string();
        match &expected_store {
            Some(known) if *known != store => {
                return Err(SyncError::Central("device from another store".into()));
            }
            Some(_) => {}
            None => expected_store = Some(store),
        }
    }

    let mut applied = 0;
    for device in &page.devices {
        applied += upsert_device(&mut tx, device).await.map_err(replica_err)?;
    }

    sqlx::query(
        "UPDATE sync_state SET store_id = COALESCE(store_id, ?), \
         devices_cursor = MAX(devices_cursor, ?), devices_synced_at = CURRENT_TIMESTAMP \
         WHERE id = 1",
    )
    .bind(expected_store)
    .bind(page.cursor)
    .execute(&mut *tx)
    .await
    .map_err(replica_err)?;

    tx.commit().await.map_err(replica_err)?;
    Ok(DeviceSyncReport {
        applied,
        cursor: page.cursor,
    })
}

async fn upsert_device(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    device: &DeviceRecord,
) -> Result<usize, sqlx::Error> {
    let status = match device.status {
        DeviceStatus::Active => "active",
        DeviceStatus::Revoked => "revoked",
    };
    let done = sqlx::query(
        "INSERT INTO devices (device_id, tenant_id, store_id, label, token_hash, public_key, status, version, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP) \
         ON CONFLICT(device_id) DO UPDATE SET \
            tenant_id = excluded.tenant_id, store_id = excluded.store_id, label = excluded.label, \
            token_hash = excluded.token_hash, public_key = excluded.public_key, \
            status = excluded.status, version = excluded.version, updated_at = excluded.updated_at \
         WHERE excluded.version > devices.version",
    )
    .bind(device.device_id.to_string())
    .bind(device.tenant_id.to_string())
    .bind(device.store_id.to_string())
    .bind(&device.label)
    .bind(&device.token_hash)
    .bind(&device.public_key)
    .bind(status)
    .bind(device.version)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() as usize)
}

/// Aplica diretamente uma alteração (usado em testes e na inicialização de cenários offline).
pub async fn apply_record(db: &SqlitePool, device: &DeviceRecord) -> Result<(), SyncError> {
    let page = DevicesPage {
        protocol_version: PROTOCOL_VERSION,
        devices: vec![device.clone()],
        cursor: device.version,
    };
    let since: i64 = sqlx::query_scalar("SELECT devices_cursor FROM sync_state WHERE id = 1")
        .fetch_one(db)
        .await
        .map_err(replica_err)?;
    apply_device_changes(db, &page, since.min(device.version)).await?;
    Ok(())
}

/// Estado de um caixa na réplica: `Some("active"|"revoked")`, ou `None` se desconhecido.
pub async fn device_status(
    db: &SqlitePool,
    device_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT status FROM devices WHERE device_id = ?")
        .bind(device_id.to_string())
        .fetch_optional(db)
        .await
}

fn replica_err(error: sqlx::Error) -> SyncError {
    SyncError::Replica(error.to_string())
}

#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct EmployeeSyncReport {
    pub applied: usize,
    pub cursor: i64,
}

/// Faz pull dos funcionários da loja desde o cursor confirmado e aplica na réplica.
pub async fn sync_employees(state: &AppState) -> Result<EmployeeSyncReport, SyncError> {
    let since: i64 = sqlx::query_scalar("SELECT employees_cursor FROM sync_state WHERE id = 1")
        .fetch_one(&state.db)
        .await
        .map_err(replica_err)?;
    let url = format!(
        "{}/api/v1/gateway/employees?since={since}",
        state.central_base
    );
    let response = state
        .http
        .get(&url)
        .bearer_auth(&state.gateway_token)
        .send()
        .await
        .map_err(|e| SyncError::Central(format!("unavailable: {e}")))?;
    if !response.status().is_success() {
        return Err(SyncError::Central(format!(
            "returned {}",
            response.status()
        )));
    }
    let page: EmployeesPage = response
        .json()
        .await
        .map_err(|e| SyncError::Central(format!("invalid page: {e}")))?;
    apply_employee_changes(&state.db, &page, since).await
}

/// Aplica uma página de funcionários. Mesmas regras da réplica de caixas: escopo de loja,
/// cursor monotônico e versão mais nova que não é sobrescrita.
pub async fn apply_employee_changes(
    db: &SqlitePool,
    page: &EmployeesPage,
    since: i64,
) -> Result<EmployeeSyncReport, SyncError> {
    if page.protocol_version != PROTOCOL_VERSION {
        return Err(SyncError::Central("different protocol_version".into()));
    }
    if page.cursor < since {
        return Err(SyncError::Central("cursor moved backwards".into()));
    }
    if page.employees.iter().any(|e| e.version > page.cursor) {
        return Err(SyncError::Central("employee version beyond cursor".into()));
    }

    let mut tx = db.begin().await.map_err(replica_err)?;
    let replica_store: Option<String> =
        sqlx::query_scalar("SELECT store_id FROM sync_state WHERE id = 1")
            .fetch_one(&mut *tx)
            .await
            .map_err(replica_err)?;
    let mut expected_store = replica_store.clone();
    for employee in &page.employees {
        let store = employee.store_id.to_string();
        match &expected_store {
            Some(known) if *known != store => {
                return Err(SyncError::Central("employee from another store".into()));
            }
            Some(_) => {}
            None => expected_store = Some(store),
        }
    }

    let mut applied = 0;
    for employee in &page.employees {
        applied += upsert_employee(&mut tx, employee)
            .await
            .map_err(replica_err)?;
    }
    sqlx::query(
        "UPDATE sync_state SET store_id = COALESCE(store_id, ?), \
         employees_cursor = MAX(employees_cursor, ?), employees_synced_at = CURRENT_TIMESTAMP \
         WHERE id = 1",
    )
    .bind(expected_store)
    .bind(page.cursor)
    .execute(&mut *tx)
    .await
    .map_err(replica_err)?;
    tx.commit().await.map_err(replica_err)?;
    Ok(EmployeeSyncReport {
        applied,
        cursor: page.cursor,
    })
}

async fn upsert_employee(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    employee: &EmployeeRecord,
) -> Result<usize, sqlx::Error> {
    let status = match employee.status {
        EmployeeStatus::Active => "active",
        EmployeeStatus::Blocked => "blocked",
    };
    let assignment = match employee.assignment {
        AssignmentStatus::Active => "active",
        AssignmentStatus::Removed => "removed",
    };
    let done = sqlx::query(
        "INSERT INTO employees (employee_id, tenant_id, store_id, username, display_name, password_hash, \
            status, assignment, permissions, discount_limit_bp, version, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP) \
         ON CONFLICT(employee_id) DO UPDATE SET \
            tenant_id = excluded.tenant_id, store_id = excluded.store_id, username = excluded.username, \
            display_name = excluded.display_name, password_hash = excluded.password_hash, \
            status = excluded.status, assignment = excluded.assignment, \
            permissions = excluded.permissions, discount_limit_bp = excluded.discount_limit_bp, \
            version = excluded.version, updated_at = excluded.updated_at \
         WHERE excluded.version > employees.version"
    )
    .bind(employee.employee_id.to_string())
    .bind(employee.tenant_id.to_string())
    .bind(employee.store_id.to_string())
    .bind(&employee.username)
    .bind(&employee.display_name)
    .bind(&employee.password_hash)
    .bind(status)
    .bind(assignment)
    .bind(serde_json::to_string(&employee.permissions).unwrap_or_else(|_| "[]".into()))
    .bind(employee.discount_limit_bp)
    .bind(employee.version)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() as usize)
}

/// Aplica um funcionário isoladamente (testes e cenários offline controlados).
pub async fn apply_employee_record(
    db: &SqlitePool,
    employee: &EmployeeRecord,
) -> Result<(), SyncError> {
    let page = EmployeesPage {
        protocol_version: PROTOCOL_VERSION,
        employees: vec![employee.clone()],
        cursor: employee.version,
    };
    let since: i64 = sqlx::query_scalar("SELECT employees_cursor FROM sync_state WHERE id = 1")
        .fetch_one(db)
        .await
        .map_err(replica_err)?;
    apply_employee_changes(db, &page, since.min(employee.version)).await?;
    Ok(())
}
