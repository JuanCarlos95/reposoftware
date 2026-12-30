//! RBAC no servidor local, pela API real: permissões replicadas, limite de desconto,
//! autorização especial de uso único, aprovação amarrada ao solicitante e revogação de permissão.

#[path = "common/mod.rs"]
mod common;

use axum::http::StatusCode;
use common::{
    caixa, employee_record_with, operator_permissions, replicate, replicate_operator, Caixa,
    TEST_PASSWORD,
};
use local_server::{
    apply_employee_record, build_router, login, open_db, AppState, OPERATOR_SESSION_HEADER,
};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::{net::TcpListener, sync::Arc, time::Duration};
use sync_contract::{EmployeeStatus, SyncEvent};
use transport::{client_for, create_store_pki, serve_tls};
use uuid::Uuid;

const APPROVAL_HEADER: &str = "x-approval";

struct Station {
    db: SqlitePool,
    base: String,
    http: reqwest::Client,
    /// Operador em sessão neste caixa.
    op: Caixa,
    op_session: String,
    /// Supervisor com sales.cancel e discount.apply_above_limit.
    sup: Caixa,
}

fn supervisor_permissions() -> Vec<String> {
    let mut perms = operator_permissions();
    perms.push("sales.cancel".into());
    perms.push("discount.apply_above_limit".into());
    perms
}

async fn station() -> Station {
    let tenant = Uuid::now_v7();
    let store = Uuid::now_v7();
    let op = caixa(tenant, store);
    let path = std::env::temp_dir().join(format!("rbac-{}.db", Uuid::now_v7()));
    let db = open_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    replicate(&db, &op, 1).await;
    replicate_operator(&db, &op, 1).await;
    let op_session = login(&db, op.id, &op.operator_username, TEST_PASSWORD, 3600)
        .await
        .unwrap()
        .token;

    let sup = caixa(tenant, store);
    apply_employee_record(
        &db,
        &employee_record_with(
            &sup,
            1,
            EmployeeStatus::Active,
            supervisor_permissions(),
            2000,
        ),
    )
    .await
    .unwrap();

    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let state = Arc::new(
        AppState::new(
            db.clone(),
            "https://127.0.0.1:9".into(),
            "gw".into(),
            client_for(None).unwrap(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve_tls(
        build_router(state),
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    Station {
        db,
        base: format!("https://127.0.0.1:{port}"),
        http: transport::client_trusting(&pki.ca_cert_pem).unwrap(),
        op,
        op_session,
        sup,
    }
}

fn sale(c: &Caixa, seq: i64, operator: Uuid, discount_bp: Option<i64>) -> SyncEvent {
    let mut payload = json!({"total_cents": 2590, "currency": "BRL"});
    if let Some(bp) = discount_bp {
        payload["discount_bp"] = json!(bp);
    }
    event(c, seq, "sale.completed", payload, Some(operator))
}

fn cancel(c: &Caixa, seq: i64, operator: Uuid, authorized_by: Option<Uuid>) -> SyncEvent {
    let mut payload = json!({"sale_id": Uuid::now_v7().to_string(), "reason": "desistência"});
    if let Some(a) = authorized_by {
        payload["authorized_by"] = json!(a.to_string());
    }
    event(c, seq, "sale.cancelled", payload, Some(operator))
}

fn event(
    c: &Caixa,
    seq: i64,
    event_type: &str,
    payload: Value,
    operator: Option<Uuid>,
) -> SyncEvent {
    SyncEvent {
        event_id: Uuid::now_v7(),
        tenant_id: c.tenant,
        store_id: c.store,
        device_id: c.id,
        device_sequence: seq,
        event_type: event_type.into(),
        schema_version: 1,
        aggregate_type: "sale".into(),
        aggregate_id: Uuid::now_v7(),
        occurred_at: chrono::Utc::now(),
        payload,
        operator_id: operator,
        signature: String::new(),
    }
    .sign(&c.secret)
    .unwrap()
}

async fn post_event(
    s: &Station,
    caixa: &Caixa,
    session: &str,
    approval: Option<&str>,
    e: &SyncEvent,
) -> (StatusCode, String) {
    let mut request = s
        .http
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&caixa.secret)
        .header(OPERATOR_SESSION_HEADER, session)
        .json(e);
    if let Some(approval) = approval {
        request = request.header(APPROVAL_HEADER, approval);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

async fn approve(
    s: &Station,
    username: &str,
    password: &str,
    permission: &str,
    session: &str,
) -> (StatusCode, Value) {
    let response = s
        .http
        .post(format!("{}/api/v1/auth/approve", s.base))
        .bearer_auth(&s.op.secret)
        .header(OPERATOR_SESSION_HEADER, session)
        .json(&json!({"username": username, "password": password, "permission": permission}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn operator_without_cancel_permission_is_denied_at_the_api() {
    let s = station().await;
    let e = cancel(&s.op, 1, s.op.operator, None);
    let (status, body) = post_event(&s, &s.op, &s.op_session, None, &e).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("PERMISSION_DENIED"));
}

#[tokio::test]
async fn discount_is_limited_by_the_replicated_limit() {
    let s = station().await;
    let within = sale(&s.op, 1, s.op.operator, Some(400));
    let (ok, _) = post_event(&s, &s.op, &s.op_session, None, &within).await;
    assert_eq!(ok, StatusCode::CREATED);

    let above = sale(&s.op, 2, s.op.operator, Some(900));
    let (denied, body) = post_event(&s, &s.op, &s.op_session, None, &above).await;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    assert!(body.contains("PERMISSION_DENIED"));
}

#[tokio::test]
async fn supervisor_authorization_allows_one_cancellation() {
    let s = station().await;
    let (status, approval) = approve(
        &s,
        &s.sup.operator_username,
        TEST_PASSWORD,
        "sales.cancel",
        &s.op_session,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let approval_id = approval["approval_id"].as_str().unwrap().to_string();
    assert_eq!(approval["authorized_by"], json!(s.sup.operator.to_string()));

    let first = cancel(&s.op, 1, s.op.operator, Some(s.sup.operator));
    let (ok, _) = post_event(&s, &s.op, &s.op_session, Some(&approval_id), &first).await;
    assert_eq!(ok, StatusCode::CREATED);

    // Uso único: a mesma aprovação não libera outra operação.
    let second = cancel(&s.op, 2, s.op.operator, Some(s.sup.operator));
    let (reused, _) = post_event(&s, &s.op, &s.op_session, Some(&approval_id), &second).await;
    assert_eq!(reused, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn wrong_supervisor_password_is_refused() {
    let s = station().await;
    let (status, _) = approve(
        &s,
        &s.sup.operator_username,
        "errada",
        "sales.cancel",
        &s.op_session,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorizer_without_the_permission_is_refused() {
    let s = station().await;
    // Operador (sem sales.cancel) tentando autorizar a própria operação de cancelamento: não pode.
    let other = caixa(s.op.tenant, s.op.store);
    apply_employee_record(
        &s.db,
        &employee_record_with(
            &other,
            1,
            EmployeeStatus::Active,
            operator_permissions(),
            500,
        ),
    )
    .await
    .unwrap();
    let (status, _) = approve(
        &s,
        &other.operator_username,
        TEST_PASSWORD,
        "sales.cancel",
        &s.op_session,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn operator_cannot_authorize_itself() {
    let s = station().await;
    // O próprio operador com permissão de cancelamento: a autorização especial não é para ele.
    apply_employee_record(
        &s.db,
        &employee_record_with(
            &s.op,
            2,
            EmployeeStatus::Active,
            {
                let mut p = operator_permissions();
                p.push("sales.cancel".into());
                p
            },
            500,
        ),
    )
    .await
    .unwrap();
    let (status, _) = approve(
        &s,
        &s.op.operator_username,
        TEST_PASSWORD,
        "sales.cancel",
        &s.op_session,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn approval_is_bound_to_the_requester_and_must_match_the_event() {
    let s = station().await;
    let (_, approval) = approve(
        &s,
        &s.sup.operator_username,
        TEST_PASSWORD,
        "sales.cancel",
        &s.op_session,
    )
    .await;
    let approval_id = approval["approval_id"].as_str().unwrap().to_string();

    // Outro operador em sessão não pode usar a aprovação do primeiro.
    let other = caixa(s.op.tenant, s.op.store);
    replicate_operator(&s.db, &other, 1).await;
    let other_session = login(
        &s.db,
        s.op.id,
        &other.operator_username,
        TEST_PASSWORD,
        3600,
    )
    .await
    .unwrap()
    .token;
    // Mesmo caixa, outro operador em sessão: o caixa é o de `s.op`; só o operador muda.
    let stolen = cancel(&s.op, 1, other.operator, Some(s.sup.operator));
    let (status, _) = post_event(&s, &s.op, &other_session, Some(&approval_id), &stolen).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Evento declarando outro autorizador: recusado, e a aprovação volta a valer.
    let wrong_authorizer = cancel(&s.op, 1, s.op.operator, Some(Uuid::now_v7()));
    let (mismatch, _) = post_event(
        &s,
        &s.op,
        &s.op_session,
        Some(&approval_id),
        &wrong_authorizer,
    )
    .await;
    assert_eq!(mismatch, StatusCode::FORBIDDEN);
    let right = cancel(&s.op, 1, s.op.operator, Some(s.sup.operator));
    let (ok, _) = post_event(&s, &s.op, &s.op_session, Some(&approval_id), &right).await;
    assert_eq!(ok, StatusCode::CREATED);
}

#[tokio::test]
async fn expired_approval_is_refused() {
    let s = station().await;
    let (_, approval) = approve(
        &s,
        &s.sup.operator_username,
        TEST_PASSWORD,
        "sales.cancel",
        &s.op_session,
    )
    .await;
    let approval_id = approval["approval_id"].as_str().unwrap().to_string();
    sqlx::query("UPDATE special_approvals SET expires_at = 1")
        .execute(&s.db)
        .await
        .unwrap();
    let e = cancel(&s.op, 1, s.op.operator, Some(s.sup.operator));
    let (status, _) = post_event(&s, &s.op, &s.op_session, Some(&approval_id), &e).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn revoked_permission_stops_the_operator_after_replication() {
    let s = station().await;
    let sale_ok = sale(&s.op, 1, s.op.operator, None);
    let (ok, _) = post_event(&s, &s.op, &s.op_session, None, &sale_ok).await;
    assert_eq!(ok, StatusCode::CREATED);

    // O central retira sales.perform; a réplica recebe a nova versão.
    let mut perms = operator_permissions();
    perms.retain(|p| p != "sales.perform");
    apply_employee_record(
        &s.db,
        &employee_record_with(&s.op, 2, EmployeeStatus::Active, perms, 500),
    )
    .await
    .unwrap();
    let sale_denied = sale(&s.op, 2, s.op.operator, None);
    let (denied, body) = post_event(&s, &s.op, &s.op_session, None, &sale_denied).await;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    assert!(body.contains("PERMISSION_DENIED"));
}

#[tokio::test]
async fn approval_endpoint_rejects_unknown_permissions() {
    let s = station().await;
    let (status, _) = approve(
        &s,
        &s.sup.operator_username,
        TEST_PASSWORD,
        "sales.magic",
        &s.op_session,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn approval_is_audited() {
    let s = station().await;
    let _ = approve(
        &s,
        &s.sup.operator_username,
        TEST_PASSWORD,
        "sales.cancel",
        &s.op_session,
    )
    .await;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_audit WHERE action = 'authorize' AND outcome = 'ok'",
    )
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!(count, 1);
}
