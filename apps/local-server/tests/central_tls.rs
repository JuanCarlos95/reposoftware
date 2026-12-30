//! Canal local → central em HTTPS: CA incorreta, certificado inválido, nome incorreto,
//! servidor indisponível e recusa de URL não-HTTPS. O token nunca pode sair sem TLS válido.

use axum::{extract::State, routing::post, Json, Router};
use local_server::{enqueue, open_db, push_outbox, AppState, PushError};

#[path = "common/mod.rs"]
mod common;
use common::{caixa as new_caixa, signed_event};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use sqlx::Row;
use std::{
    net::TcpListener,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use sync_contract::{PushRequest, PushResponse, SyncEvent, PROTOCOL_VERSION};
use transport::{create_store_pki, serve_tls};
use uuid::Uuid;

async fn counting_push(
    State(calls): State<Arc<AtomicUsize>>,
    Json(request): Json<PushRequest>,
) -> Json<PushResponse> {
    calls.fetch_add(1, Ordering::SeqCst);
    Json(PushResponse {
        protocol_version: PROTOCOL_VERSION,
        accepted: request.events.iter().map(|e| e.event_id).collect(),
        duplicates: vec![],
        rejected: vec![],
    })
}

/// Sobe um central HTTPS com a identidade fornecida. Devolve a porta e o contador de chamadas.
async fn spawn_central(cert_pem: String, key_pem: String) -> (u16, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/api/v1/sync/push", post(counting_push))
        .with_state(calls.clone());
    tokio::spawn(serve_tls(
        app,
        listener,
        cert_pem.into_bytes(),
        key_pem.into_bytes(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    (port, calls)
}

/// Certificado de servidor assinado por uma CA da loja. `expired` define a validade no passado.
fn identity_with_validity(name: &str, expired: bool) -> (String, String, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Expired Test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    if expired {
        params.not_before = date_time_ymd(2000, 1, 1);
        params.not_after = date_time_ymd(2001, 1, 1);
    } else {
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2099, 1, 1);
    }
    let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
    (ca.pem(), cert.pem(), key.serialize_pem())
}

async fn fresh_state(central_base: String, ca: Option<&str>) -> Arc<AppState> {
    let path = std::env::temp_dir().join(format!("central-tls-{}.db", Uuid::now_v7()));
    let db = open_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let http = transport::client_for(ca).unwrap();
    Arc::new(AppState::new(db, central_base, "gateway-token".into(), http).unwrap())
}

/// Evento novo, assinado por um caixa de teste.
fn input() -> SyncEvent {
    let c = new_caixa(Uuid::now_v7(), Uuid::now_v7());
    signed_event(&c, 1)
}

async fn status_of(state: &AppState, id: Uuid) -> (String, i64) {
    let row = sqlx::query("SELECT status, attempts FROM outbox WHERE event_id = ?")
        .bind(id.to_string())
        .fetch_one(&state.db)
        .await
        .unwrap();
    (row.get("status"), row.get("attempts"))
}

#[tokio::test]
async fn trusted_store_ca_with_matching_name_delivers_events() {
    let pki = create_store_pki(&["127.0.0.1".into()]).unwrap();
    let (port, calls) = spawn_central(pki.server_cert_pem, pki.server_key_pem).await;
    let state = fresh_state(format!("https://127.0.0.1:{port}"), Some(&pki.ca_cert_pem)).await;
    let event = input();
    enqueue(&state.db, &event).await.unwrap();

    push_outbox(&state).await.unwrap();
    assert_eq!(status_of(&state, event.event_id).await.0, "synced");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn wrong_ca_is_refused_and_nothing_is_sent() {
    let real = create_store_pki(&["127.0.0.1".into()]).unwrap();
    let impostor = create_store_pki(&["127.0.0.1".into()]).unwrap();
    let (port, calls) = spawn_central(real.server_cert_pem, real.server_key_pem).await;
    // Cliente confia em outra CA: o servidor real não pode ser autenticado.
    let state = fresh_state(
        format!("https://127.0.0.1:{port}"),
        Some(&impostor.ca_cert_pem),
    )
    .await;
    let event = {
        let e = input();
        enqueue(&state.db, &e).await.unwrap();
        e
    };

    let error = push_outbox(&state).await.unwrap_err();
    assert!(matches!(error, PushError::Central(_)));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "nenhuma requisição pode chegar ao servidor"
    );
    let (status, attempts) = status_of(&state, event.event_id).await;
    assert_eq!((status.as_str(), attempts), ("pending", 1));
}

/// Controle: mesma forma de certificado, com validade atual. Prova que a falha do teste
/// seguinte é causada pela expiração, e não por outro defeito da identidade gerada.
#[tokio::test]
async fn control_identity_with_valid_dates_is_accepted() {
    let (ca, cert, key) = identity_with_validity("127.0.0.1", false);
    let (port, calls) = spawn_central(cert, key).await;
    let state = fresh_state(format!("https://127.0.0.1:{port}"), Some(&ca)).await;
    {
        let e = input();
        enqueue(&state.db, &e).await.unwrap();
        e
    };

    push_outbox(&state).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn expired_server_certificate_is_refused() {
    let (ca, cert, key) = identity_with_validity("127.0.0.1", true);
    let (port, calls) = spawn_central(cert, key).await;
    let state = fresh_state(format!("https://127.0.0.1:{port}"), Some(&ca)).await;
    let event = {
        let e = input();
        enqueue(&state.db, &e).await.unwrap();
        e
    };

    assert!(push_outbox(&state).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(status_of(&state, event.event_id).await.0, "pending");
}

#[tokio::test]
async fn certificate_for_another_name_is_refused() {
    // O certificado é válido e da CA correta, mas foi emitido para outro nome.
    let pki = create_store_pki(&["loja-central.example".into()]).unwrap();
    let (port, calls) = spawn_central(pki.server_cert_pem, pki.server_key_pem).await;
    let state = fresh_state(format!("https://127.0.0.1:{port}"), Some(&pki.ca_cert_pem)).await;
    {
        let e = input();
        enqueue(&state.db, &e).await.unwrap();
        e
    };

    assert!(push_outbox(&state).await.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "nome incorreto não pode receber o token"
    );
}

#[tokio::test]
async fn public_roots_do_not_accept_store_ca() {
    let pki = create_store_pki(&["127.0.0.1".into()]).unwrap();
    let (port, calls) = spawn_central(pki.server_cert_pem, pki.server_key_pem).await;
    // Sem CA configurada, o cliente usa apenas raízes públicas.
    let state = fresh_state(format!("https://127.0.0.1:{port}"), None).await;
    {
        let e = input();
        enqueue(&state.db, &e).await.unwrap();
        e
    };

    assert!(push_outbox(&state).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unavailable_central_keeps_events_pending() {
    let pki = create_store_pki(&["127.0.0.1".into()]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let state = fresh_state(format!("https://127.0.0.1:{port}"), Some(&pki.ca_cert_pem)).await;
    let event = {
        let e = input();
        enqueue(&state.db, &e).await.unwrap();
        e
    };

    assert!(matches!(
        push_outbox(&state).await,
        Err(PushError::Central(_))
    ));
    assert_eq!(
        status_of(&state, event.event_id).await,
        ("pending".into(), 1)
    );
}

#[tokio::test]
async fn plain_http_central_is_refused_at_startup() {
    let http = transport::client_for(None).unwrap();
    let path = std::env::temp_dir().join(format!("central-tls-{}.db", Uuid::now_v7()));
    let db = open_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let result = AppState::new(
        db,
        "http://127.0.0.1:8081/api/v1/sync/push".into(),
        "t".into(),
        http,
    );
    assert!(result.is_err(), "token não pode ser configurado para HTTP");
}
