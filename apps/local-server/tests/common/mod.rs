//! Utilitários de teste: caixas com credencial própria, operadores, réplica local e eventos assinados.
#![allow(dead_code)]

use chrono::Utc;
use local_server::{apply_employee_record, apply_record, login, open_db};
use serde_json::json;
use sqlx::SqlitePool;
use sync_contract::{
    generate_secret, hash_password, public_key_for_device, token_hash, AssignmentStatus,
    DeviceRecord, DeviceStatus, EmployeeRecord, EmployeeStatus, SyncEvent,
};
use uuid::Uuid;

/// Senha de todos os operadores de teste.
pub const TEST_PASSWORD: &str = "senha-de-teste-123";

/// Banco SQLite temporário com migrações aplicadas.
pub async fn fresh_db() -> SqlitePool {
    let path = std::env::temp_dir().join(format!("local-test-{}.db", Uuid::now_v7()));
    open_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

/// Caixa com identidade, credencial própria e um operador de teste da mesma loja.
#[derive(Clone, Debug)]
pub struct Caixa {
    pub id: Uuid,
    pub tenant: Uuid,
    pub store: Uuid,
    pub secret: String,
    pub operator: Uuid,
    pub operator_username: String,
}

pub fn caixa(tenant: Uuid, store: Uuid) -> Caixa {
    Caixa {
        id: Uuid::now_v7(),
        tenant,
        store,
        secret: generate_secret(),
        operator: Uuid::now_v7(),
        operator_username: format!("op-{}", Uuid::now_v7()),
    }
}

/// Registro de caixa como o central o entrega na réplica.
pub fn record(c: &Caixa, version: i64, status: DeviceStatus) -> DeviceRecord {
    DeviceRecord {
        device_id: c.id,
        tenant_id: c.tenant,
        store_id: c.store,
        label: "caixa de teste".into(),
        token_hash: token_hash(&c.secret),
        public_key: public_key_for_device(&c.secret, c.id).unwrap(),
        status,
        version,
    }
}

/// Coloca o caixa na réplica como se o central tivesse autorizado.
pub async fn replicate(db: &SqlitePool, c: &Caixa, version: i64) {
    apply_record(db, &record(c, version, DeviceStatus::Active))
        .await
        .unwrap();
}

/// Permissões do operador padrão (mesmo conjunto da função `operador` no central).
pub fn operator_permissions() -> Vec<String> {
    [
        "sales.perform",
        "sales.view_history",
        "sales.reprint",
        "discount.apply",
        "cash.open",
        "cash.close",
        "cash.supply",
        "stock.view",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Registro de funcionário como o central o entrega na réplica, com status informado.
pub fn employee_record(c: &Caixa, version: i64, status: EmployeeStatus) -> EmployeeRecord {
    employee_record_with(c, version, status, operator_permissions(), 500)
}

/// Registro com permissões e limite de desconto explícitos (cenários de RBAC).
pub fn employee_record_with(
    c: &Caixa,
    version: i64,
    status: EmployeeStatus,
    permissions: Vec<String>,
    discount_limit_bp: i32,
) -> EmployeeRecord {
    EmployeeRecord {
        employee_id: c.operator,
        tenant_id: c.tenant,
        store_id: c.store,
        username: c.operator_username.clone(),
        display_name: "Operador de teste".into(),
        password_hash: hash_password(TEST_PASSWORD).unwrap(),
        status,
        assignment: AssignmentStatus::Active,
        permissions,
        discount_limit_bp,
        version,
    }
}

/// Coloca o operador do caixa na réplica, ativo.
pub async fn replicate_operator(db: &SqlitePool, c: &Caixa, version: i64) {
    apply_employee_record(db, &employee_record(c, version, EmployeeStatus::Active))
        .await
        .unwrap();
}

/// Sessão real de operador: replica o funcionário e autentica pelo login local.
pub async fn operator_session(db: &SqlitePool, c: &Caixa) -> String {
    replicate_operator(db, c, 1).await;
    login(db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
        .await
        .expect("login de teste")
        .token
}

/// Evento de venda assinado pelo caixa, com o operador do caixa.
pub fn signed_event(c: &Caixa, sequence: i64) -> SyncEvent {
    SyncEvent {
        event_id: Uuid::now_v7(),
        tenant_id: c.tenant,
        store_id: c.store,
        device_id: c.id,
        device_sequence: sequence,
        event_type: "sale.completed".into(),
        schema_version: 1,
        aggregate_type: "sale".into(),
        aggregate_id: Uuid::now_v7(),
        occurred_at: Utc::now(),
        payload: json!({"total_cents": 2590, "currency": "BRL"}),
        operator_id: Some(c.operator),
        signature: String::new(),
    }
    .sign(&c.secret)
    .unwrap()
}
