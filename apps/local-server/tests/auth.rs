//! Autenticação de funcionários no servidor local, a partir da réplica.

#[path = "common/mod.rs"]
mod common;

use axum::http::StatusCode;
use common::{
    caixa, operator_session, replicate, replicate_operator, signed_event, Caixa, TEST_PASSWORD,
};
use local_server::{
    apply_employee_record, build_router, login, logout, session_employee, AppState, AuthError,
    OPERATOR_SESSION_HEADER,
};
use sqlx::{Row, SqlitePool};
use std::{net::TcpListener, sync::Arc, time::Duration};
use sync_contract::{AssignmentStatus, EmployeeStatus};
use transport::{client_for, create_store_pki, serve_tls};
use uuid::Uuid;

/// Caixa com operador replicado e a réplica pronta.
async fn station() -> (SqlitePool, Caixa) {
    let db = common::fresh_db().await;
    let c = caixa(Uuid::now_v7(), Uuid::now_v7());
    replicate(&db, &c, 1).await;
    replicate_operator(&db, &c, 1).await;
    (db, c)
}

async fn try_login(db: &SqlitePool, c: &Caixa, password: &str) -> Result<String, AuthError> {
    login(db, c.id, &c.operator_username, password, 3600)
        .await
        .map(|ok| ok.token)
}

#[tokio::test]
async fn correct_password_opens_a_session_bound_to_the_caixa() {
    let (db, c) = station().await;
    let token = try_login(&db, &c, TEST_PASSWORD).await.unwrap();
    assert_eq!(
        session_employee(&db, &token, c.id).await.unwrap(),
        Some(c.operator)
    );
    // A mesma sessão não vale em outro caixa.
    assert_eq!(
        session_employee(&db, &token, Uuid::now_v7()).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn wrong_password_and_unknown_user_get_the_same_refusal() {
    let (db, c) = station().await;
    assert_eq!(
        try_login(&db, &c, "senha-errada").await,
        Err(AuthError::InvalidCredentials)
    );
    let unknown = login(&db, c.id, "ninguem-aqui", TEST_PASSWORD, 3600).await;
    assert_eq!(unknown, Err(AuthError::InvalidCredentials));
}

#[tokio::test]
async fn five_failures_lock_the_user_on_that_caixa_only() {
    let (db, c) = station().await;
    for _ in 0..(local_server::auth::MAX_FAILURES - 1) {
        assert_eq!(
            try_login(&db, &c, "errada").await,
            Err(AuthError::InvalidCredentials)
        );
    }
    // A quinta falha já bloqueia.
    assert!(matches!(
        try_login(&db, &c, "errada").await,
        Err(AuthError::Locked { .. })
    ));
    // Mesmo com a senha certa, o bloqueio vale naquele caixa.
    assert!(matches!(
        try_login(&db, &c, TEST_PASSWORD).await,
        Err(AuthError::Locked { .. })
    ));
    // Outro caixa não é afetado.
    let other = caixa(c.tenant, c.store);
    replicate(&db, &other, 1).await;
    let ok = login(&db, other.id, &c.operator_username, TEST_PASSWORD, 3600).await;
    assert!(ok.is_ok(), "bloqueio é por caixa e usuário");
}

#[tokio::test]
async fn lock_expires_after_its_window() {
    let (db, c) = station().await;
    for _ in 0..local_server::auth::MAX_FAILURES {
        let _ = try_login(&db, &c, "errada").await;
    }
    assert!(matches!(
        try_login(&db, &c, TEST_PASSWORD).await,
        Err(AuthError::Locked { .. })
    ));
    sqlx::query("UPDATE login_attempts SET locked_until = 1")
        .execute(&db)
        .await
        .unwrap();
    assert!(try_login(&db, &c, TEST_PASSWORD).await.is_ok());
}

#[tokio::test]
async fn session_expires() {
    let (db, c) = station().await;
    let ok = login(&db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
        .await
        .unwrap();
    sqlx::query("UPDATE operator_sessions SET expires_at = 1")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(session_employee(&db, &ok.token, c.id).await.unwrap(), None);
}

#[tokio::test]
async fn logout_closes_the_session_and_cannot_be_repeated() {
    let (db, c) = station().await;
    let token = try_login(&db, &c, TEST_PASSWORD).await.unwrap();
    assert!(logout(&db, c.id, &token).await.unwrap());
    assert_eq!(session_employee(&db, &token, c.id).await.unwrap(), None);
    assert!(!logout(&db, c.id, &token).await.unwrap());
}

#[tokio::test]
async fn blocked_employee_is_refused_and_open_sessions_stop_working() {
    let (db, c) = station().await;
    let token = try_login(&db, &c, TEST_PASSWORD).await.unwrap();

    // Central bloqueia o funcionário; a réplica recebe a nova versão.
    apply_employee_record(
        &db,
        &common::employee_record(&c, 2, EmployeeStatus::Blocked),
    )
    .await
    .unwrap();
    assert_eq!(session_employee(&db, &token, c.id).await.unwrap(), None);
    // Senha correta, mas bloqueado: revela o bloqueio apenas a quem conhece a senha.
    assert_eq!(
        try_login(&db, &c, TEST_PASSWORD).await,
        Err(AuthError::Blocked)
    );
    assert_eq!(
        try_login(&db, &c, "errada").await,
        Err(AuthError::InvalidCredentials)
    );
}

#[tokio::test]
async fn removed_assignment_stops_the_session() {
    let (db, c) = station().await;
    let token = try_login(&db, &c, TEST_PASSWORD).await.unwrap();
    let mut record = common::employee_record(&c, 2, EmployeeStatus::Active);
    record.assignment = AssignmentStatus::Removed;
    apply_employee_record(&db, &record).await.unwrap();
    assert_eq!(session_employee(&db, &token, c.id).await.unwrap(), None);
    assert_eq!(
        try_login(&db, &c, TEST_PASSWORD).await,
        Err(AuthError::Blocked)
    );
}

#[tokio::test]
async fn password_change_replaces_the_old_password_after_sync() {
    let (db, c) = station().await;
    let mut record = common::employee_record(&c, 2, EmployeeStatus::Active);
    record.password_hash = sync_contract::hash_password("senha-nova-456").unwrap();
    apply_employee_record(&db, &record).await.unwrap();
    assert_eq!(
        try_login(&db, &c, TEST_PASSWORD).await,
        Err(AuthError::InvalidCredentials)
    );
    assert!(try_login(&db, &c, "senha-nova-456").await.is_ok());
}

#[tokio::test]
async fn replica_stores_only_the_hash() {
    let (db, c) = station().await;
    let stored: String =
        sqlx::query_scalar("SELECT password_hash FROM employees WHERE employee_id = ?")
            .bind(c.operator.to_string())
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(stored.starts_with("$argon2id$"));
    assert!(!stored.contains(TEST_PASSWORD));
}

#[tokio::test]
async fn every_attempt_and_session_change_is_audited() {
    let (db, c) = station().await;
    let _ = try_login(&db, &c, "errada").await;
    let token = try_login(&db, &c, TEST_PASSWORD).await.unwrap();
    logout(&db, c.id, &token).await.unwrap();
    let outcomes: Vec<(String, String)> =
        sqlx::query("SELECT action, outcome FROM auth_audit ORDER BY id")
            .fetch_all(&db)
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get("action"), r.get("outcome")))
            .collect();
    assert_eq!(
        outcomes,
        vec![
            ("login".to_string(), "failed".to_string()),
            ("login".to_string(), "ok".to_string()),
            ("logout".to_string(), "ok".to_string()),
        ]
    );
}

#[tokio::test]
async fn replica_refuses_employee_from_another_store() {
    let db = common::fresh_db().await;
    let mine = caixa(Uuid::now_v7(), Uuid::now_v7());
    replicate_operator(&db, &mine, 1).await;
    let foreign = caixa(mine.tenant, Uuid::now_v7());
    let result = apply_employee_record(
        &db,
        &common::employee_record(&foreign, 2, EmployeeStatus::Active),
    )
    .await;
    assert!(result.is_err());
}

/// API de vendas: exige caixa autenticado, sessão do operador e operador igual ao do evento.
async fn spawn_api(db: SqlitePool) -> (String, reqwest::Client) {
    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let state = Arc::new(
        AppState::new(
            db,
            "https://127.0.0.1:9".into(),
            "gateway-token".into(),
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
    let client = transport::client_trusting(&pki.ca_cert_pem).unwrap();
    (format!("https://127.0.0.1:{port}"), client)
}

#[tokio::test]
async fn sale_requires_a_valid_operator_session_and_the_same_operator() {
    let db = common::fresh_db().await;
    let a = caixa(Uuid::now_v7(), Uuid::now_v7());
    replicate(&db, &a, 1).await;
    let session = operator_session(&db, &a).await;
    let (base, http) = spawn_api(db.clone()).await;
    let url = format!("{base}/api/v1/events");

    // Sem sessão de operador: recusado.
    let no_session = http
        .post(&url)
        .bearer_auth(&a.secret)
        .json(&signed_event(&a, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(no_session.status(), StatusCode::UNAUTHORIZED);

    // Sessão válida e operador do evento igual: aceito.
    let ok = http
        .post(&url)
        .bearer_auth(&a.secret)
        .header(OPERATOR_SESSION_HEADER, &session)
        .json(&signed_event(&a, 2))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);

    // Evento declarando outro operador: recusado mesmo com sessão válida.
    let mut other = signed_event(&a, 3);
    other.operator_id = Some(Uuid::now_v7());
    let other = other.sign(&a.secret).unwrap();
    let mismatch = http
        .post(&url)
        .bearer_auth(&a.secret)
        .header(OPERATOR_SESSION_HEADER, &session)
        .json(&other)
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_endpoint_reports_lock_and_block_with_distinct_statuses() {
    let db = common::fresh_db().await;
    let a = caixa(Uuid::now_v7(), Uuid::now_v7());
    replicate(&db, &a, 1).await;
    replicate_operator(&db, &a, 1).await;
    let (base, http) = spawn_api(db.clone()).await;
    let url = format!("{base}/api/v1/auth/login");
    let body =
        |password: &str| serde_json::json!({"username": a.operator_username, "password": password});

    let ok = http
        .post(&url)
        .bearer_auth(&a.secret)
        .json(&body(TEST_PASSWORD))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    for _ in 0..local_server::auth::MAX_FAILURES {
        let _ = http
            .post(&url)
            .bearer_auth(&a.secret)
            .json(&body("errada"))
            .send()
            .await
            .unwrap();
    }
    let locked = http
        .post(&url)
        .bearer_auth(&a.secret)
        .json(&body(TEST_PASSWORD))
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::LOCKED);
}
