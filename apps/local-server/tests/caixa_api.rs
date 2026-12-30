//! API local sobre HTTPS com autenticação por caixa pela réplica do central.

#[path = "common/mod.rs"]
mod common;

use axum::http::StatusCode;
use common::{caixa, operator_session, replicate, signed_event, Caixa};
use local_server::{build_router, open_db, AppState};
use std::{net::TcpListener, sync::Arc};
use sync_contract::DeviceStatus;
use transport::{client_for, create_store_pki, serve_tls};
use uuid::Uuid;

struct Server {
    base: String,
    ca_pem: String,
    state: Arc<AppState>,
    tenant: Uuid,
    store: Uuid,
}

async fn spawn_server() -> Server {
    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let path = std::env::temp_dir().join(format!("caixa-api-{}.db", Uuid::now_v7()));
    let db = open_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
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
        build_router(state.clone()),
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // A réplica pertence a uma única loja: todos os caixas deste servidor compartilham tenant e loja.
    Server {
        base: format!("https://127.0.0.1:{port}"),
        ca_pem: pki.ca_cert_pem,
        state,
        tenant: Uuid::now_v7(),
        store: Uuid::now_v7(),
    }
}

/// Caixa autorizado pelo central e já presente na réplica.
async fn authorized(s: &Server, version: i64) -> Caixa {
    let c = caixa(s.tenant, s.store);
    replicate(&s.state.db, &c, version).await;
    c
}

#[tokio::test]
async fn health_is_public_but_events_require_a_caixa_token() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    let health = client
        .get(format!("{}/health", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let c = authorized(&s, 1).await;
    let response = client
        .post(format!("{}/api/v1/events", s.base))
        .json(&signed_event(&c, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_token_is_refused() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    let c = authorized(&s, 1).await;
    let response = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth("guessed-token")
        .json(&signed_event(&c, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn caixa_not_authorized_by_central_is_refused() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    // Caixa que nunca foi cadastrado no central: não está na réplica.
    let unknown = caixa(s.tenant, s.store);
    let response = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&unknown.secret)
        .json(&signed_event(&unknown, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorized_caixa_can_record_an_event() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    let c = authorized(&s, 1).await;
    let session = operator_session(&s.state.db, &c).await;
    let response = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&c.secret)
        .header(local_server::OPERATOR_SESSION_HEADER, &session)
        .json(&signed_event(&c, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn caixa_cannot_write_as_another_terminal() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    let a = authorized(&s, 1).await;
    let b = authorized(&s, 2).await;
    let response = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&a.secret)
        .json(&signed_event(&b, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn event_with_forged_signature_is_refused() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    let a = authorized(&s, 1).await;
    let b = caixa(s.tenant, s.store);
    // Assinado com outra credencial, declarando a identidade de `a`.
    let mut forged = signed_event(&b, 1);
    forged.device_id = a.id;
    forged.tenant_id = a.tenant;
    forged.store_id = a.store;
    let response = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&a.secret)
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn revoked_caixa_is_locked_out_immediately() {
    let s = spawn_server().await;
    let client = transport::client_trusting(&s.ca_pem).unwrap();
    let c = authorized(&s, 1).await;
    let session = operator_session(&s.state.db, &c).await;

    let before = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&c.secret)
        .header(local_server::OPERATOR_SESSION_HEADER, &session)
        .json(&signed_event(&c, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(before.status(), StatusCode::CREATED);

    // O central revoga com uma versão posterior; a réplica recebe a nova versão no pull.
    let revoked = common::record(&c, 2, DeviceStatus::Revoked);
    local_server::apply_record(&s.state.db, &revoked)
        .await
        .unwrap();

    let after = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&c.secret)
        .header(local_server::OPERATOR_SESSION_HEADER, &session)
        .json(&signed_event(&c, 2))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_outside_store_pki_cannot_reach_api() {
    let s = spawn_server().await;
    let other_pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let client = transport::client_trusting(&other_pki.ca_cert_pem).unwrap();
    let c = authorized(&s, 1).await;
    let result = client
        .post(format!("{}/api/v1/events", s.base))
        .bearer_auth(&c.secret)
        .json(&signed_event(&c, 1))
        .send()
        .await;
    assert!(
        result.is_err(),
        "um cliente sem a CA da loja não pode nem completar o TLS"
    );
}
