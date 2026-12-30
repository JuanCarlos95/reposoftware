//! Cliente do caixa contra um servidor local real (HTTPS, réplica em SQLite).

use caixa_core::{CoreError, LocalClient, MemorySecretStore, SecretStore, Session, StationConfig};
use local_server::{apply_employee_record, apply_record, build_router, open_db, AppState};
use std::{net::TcpListener, sync::Arc, time::Duration};
use sync_contract::{
    generate_secret, hash_password, public_key_for_device, token_hash, AssignmentStatus,
    DeviceRecord, DeviceStatus, EmployeeRecord, EmployeeStatus,
};
use transport::{create_store_pki, serve_tls};
use uuid::Uuid;

const PASSWORD: &str = "senha-de-teste-123";

struct Station {
    base: String,
    ca: String,
    secret: String,
    username: String,
    store: Uuid,
    tenant: Uuid,
    operator: Uuid,
    db: sqlx::SqlitePool,
}

async fn station() -> Station {
    let tenant = Uuid::now_v7();
    let store = Uuid::now_v7();
    let device = Uuid::now_v7();
    let secret = generate_secret();
    let username = format!("op-{}", Uuid::now_v7().simple());
    let path = std::env::temp_dir().join(format!("caixa-core-{}.db", Uuid::now_v7()));
    let db = open_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();

    apply_record(
        &db,
        &DeviceRecord {
            device_id: device,
            tenant_id: tenant,
            store_id: store,
            label: "caixa-01".into(),
            token_hash: token_hash(&secret),
            public_key: public_key_for_device(&secret, device).unwrap(),
            status: DeviceStatus::Active,
            version: 1,
        },
    )
    .await
    .unwrap();
    let operator = Uuid::now_v7();
    apply_employee_record(
        &db,
        &EmployeeRecord {
            employee_id: operator,
            tenant_id: tenant,
            store_id: store,
            username: username.clone(),
            display_name: "Operador".into(),
            password_hash: hash_password(PASSWORD).unwrap(),
            status: EmployeeStatus::Active,
            assignment: AssignmentStatus::Active,
            permissions: vec!["sales.perform".into()],
            discount_limit_bp: 500,
            version: 1,
        },
    )
    .await
    .unwrap();

    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let state = Arc::new(
        AppState::new(
            db.clone(),
            "https://127.0.0.1:9".into(),
            "gateway".into(),
            transport::client_for(None).unwrap(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_tls(
        build_router(state),
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;

    Station {
        base,
        ca: pki.ca_cert_pem,
        secret,
        username,
        store,
        tenant,
        operator,
        db,
    }
}

fn client(s: &Station) -> LocalClient {
    LocalClient::new(&s.base, Some(&s.ca), s.secret.clone()).unwrap()
}

#[tokio::test]
async fn health_answers_without_credentials() {
    let s = station().await;
    client(&s).health().await.unwrap();
}

#[tokio::test]
async fn correct_password_opens_a_session() {
    let s = station().await;
    let session = client(&s).login(&s.username, PASSWORD).await.unwrap();
    assert!(!session.token.is_empty());
    assert!(session.is_valid_at(chrono::Utc::now().timestamp()));
}

#[tokio::test]
async fn wrong_password_is_unauthorized() {
    let s = station().await;
    let err = client(&s)
        .login(&s.username, "errada-123")
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Unauthorized(_)));
}

#[tokio::test]
async fn caixa_with_a_wrong_credential_is_unauthorized() {
    let s = station().await;
    let other = LocalClient::new(&s.base, Some(&s.ca), generate_secret()).unwrap();
    let err = other.login(&s.username, PASSWORD).await.unwrap_err();
    assert!(matches!(err, CoreError::Unauthorized(_)));
}

#[tokio::test]
async fn five_failures_lock_the_operator_on_this_caixa() {
    let s = station().await;
    let c = client(&s);
    for _ in 0..5 {
        let _ = c.login(&s.username, "errada-123").await;
    }
    let err = c.login(&s.username, PASSWORD).await.unwrap_err();
    assert!(matches!(err, CoreError::Locked(_)), "{err:?}");
}

#[tokio::test]
async fn blocked_operator_is_forbidden() {
    let s = station().await;
    apply_employee_record(
        &s.db,
        &EmployeeRecord {
            employee_id: s.operator,
            tenant_id: s.tenant,
            store_id: s.store,
            username: s.username.clone(),
            display_name: "x".into(),
            password_hash: hash_password(PASSWORD).unwrap(),
            status: EmployeeStatus::Blocked,
            assignment: AssignmentStatus::Active,
            permissions: vec![],
            discount_limit_bp: 0,
            version: 9,
        },
    )
    .await
    .unwrap();
    let err = client(&s).login(&s.username, PASSWORD).await.unwrap_err();
    assert!(matches!(err, CoreError::Forbidden(_)), "{err:?}");
}

#[tokio::test]
async fn logout_closes_the_session_on_the_server() {
    let s = station().await;
    let c = client(&s);
    let session = c.login(&s.username, PASSWORD).await.unwrap();
    c.logout(&session).await.unwrap();
    // Sessão já encerrada: o servidor responde 401, que o cliente trata como encerrada.
    c.logout(&session).await.unwrap();
    let still_open: Option<String> = sqlx::query_scalar(
        "SELECT CASE WHEN revoked_at IS NULL THEN 'open' ELSE 'closed' END FROM operator_sessions LIMIT 1",
    )
    .fetch_optional(&s.db)
    .await
    .unwrap();
    assert_eq!(still_open.as_deref(), Some("closed"));
}

#[tokio::test]
async fn unreachable_server_is_reported_as_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let c = LocalClient::new(
        &format!("https://127.0.0.1:{port}"),
        None,
        generate_secret(),
    )
    .unwrap();
    assert!(matches!(
        c.health().await.unwrap_err(),
        CoreError::Unreachable(_)
    ));
}

#[test]
fn plain_http_server_is_refused_before_any_request() {
    let err = LocalClient::new("http://127.0.0.1:8080", None, generate_secret())
        .err()
        .unwrap();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn session_expires() {
    let session = Session {
        token: "t".into(),
        employee_id: Uuid::now_v7(),
        expires_at: 1_000,
    };
    assert!(session.is_valid_at(999));
    assert!(!session.is_valid_at(1_000));
    assert!(!session.is_valid_at(2_000));
}

#[test]
fn memory_secret_store_roundtrip() {
    let store = MemorySecretStore::default();
    assert_eq!(store.load("cred").unwrap(), None);
    store.save("cred", "valor").unwrap();
    assert_eq!(store.load("cred").unwrap().as_deref(), Some("valor"));
    store.delete("cred").unwrap();
    assert_eq!(store.load("cred").unwrap(), None);
}

#[test]
fn station_config_requires_https_and_a_label() {
    let base = StationConfig {
        local_base_url: "https://192.168.0.10:8443".into(),
        ca_cert_pem: None,
        station_label: "Caixa 1".into(),
    };
    assert!(base.validate().is_ok());
    let plain = StationConfig {
        local_base_url: "http://192.168.0.10:8443".into(),
        ..base.clone()
    };
    assert!(matches!(plain.validate(), Err(CoreError::Config(_))));
    let no_label = StationConfig {
        station_label: " ".into(),
        ..base
    };
    assert!(matches!(no_label.validate(), Err(CoreError::Config(_))));
}
