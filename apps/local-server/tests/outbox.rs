//! Outbox local contra um central falso em HTTPS, com falhas injetadas.

mod common;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use common::{fresh_db, signed_event, Caixa};
use local_server::{build_router, enqueue, push_outbox, AppState, PushError};
use sqlx::{Row, SqlitePool};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use sync_contract::{PushRequest, PushResponse, RejectedEvent, PROTOCOL_VERSION};
use tokio::net::TcpListener;
use transport::{create_store_pki, serve_tls};
use uuid::Uuid;

const GOOD_TOKEN: &str = "test-token";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Accept,
    Duplicate,
    Reject,
    ServerError,
    /// Responde com um id que não estava no lote.
    ForeignId,
}

#[derive(Clone)]
struct FakeCentral {
    mode: Arc<Mutex<Mode>>,
    received: Arc<Mutex<Vec<Uuid>>>,
    calls: Arc<AtomicUsize>,
}

async fn fake_push(
    State(fake): State<FakeCentral>,
    headers: HeaderMap,
    Json(request): Json<PushRequest>,
) -> Result<Json<PushResponse>, StatusCode> {
    fake.calls.fetch_add(1, Ordering::SeqCst);
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if auth != format!("Bearer {GOOD_TOKEN}") {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let ids: Vec<Uuid> = request.events.iter().map(|e| e.event_id).collect();
    let empty = || PushResponse {
        protocol_version: PROTOCOL_VERSION,
        accepted: vec![],
        duplicates: vec![],
        rejected: vec![],
    };
    let mode = *fake.mode.lock().unwrap();
    match mode {
        Mode::ServerError => Err(StatusCode::INTERNAL_SERVER_ERROR),
        Mode::Accept => {
            fake.received.lock().unwrap().extend(&ids);
            Ok(Json(PushResponse {
                accepted: ids,
                ..empty()
            }))
        }
        Mode::Duplicate => Ok(Json(PushResponse {
            duplicates: ids,
            ..empty()
        })),
        Mode::Reject => Ok(Json(PushResponse {
            rejected: ids
                .into_iter()
                .map(|event_id| RejectedEvent {
                    event_id,
                    code: "EVENT_ID_REUSED".into(),
                    message: "event_id already exists with different content".into(),
                })
                .collect(),
            ..empty()
        })),
        Mode::ForeignId => Ok(Json(PushResponse {
            accepted: vec![Uuid::now_v7()],
            ..empty()
        })),
    }
}

/// Central falso em HTTPS. Devolve a base, o controlador e a CA da loja.
async fn spawn_fake(mode: Mode) -> (String, FakeCentral, String) {
    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let fake = FakeCentral {
        mode: Arc::new(Mutex::new(mode)),
        received: Arc::new(Mutex::new(vec![])),
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/api/v1/sync/push", post(fake_push))
        .with_state(fake.clone());
    tokio::spawn(serve_tls(
        app,
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    (base, fake, pki.ca_cert_pem)
}

/// Base HTTPS de uma porta sem ninguém escutando: conexão recusada.
async fn closed_port_base() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("https://{addr}")
}

async fn new_state(base: String, token: &str, ca: Option<&str>) -> Arc<AppState> {
    let db = fresh_db().await;
    let http = transport::client_for(ca).unwrap();
    Arc::new(AppState::new(db, base, token.into(), http).unwrap())
}

fn caixa_for_tests() -> Caixa {
    common::caixa(Uuid::now_v7(), Uuid::now_v7())
}

async fn status_and_attempts(db: &SqlitePool, event_id: Uuid) -> (String, i64, Option<String>) {
    let row = sqlx::query("SELECT status, attempts, last_error FROM outbox WHERE event_id = ?")
        .bind(event_id.to_string())
        .fetch_one(db)
        .await
        .unwrap();
    (
        row.get("status"),
        row.get("attempts"),
        row.get("last_error"),
    )
}

#[tokio::test]
async fn event_is_durable_before_any_push() {
    let state = new_state(closed_port_base().await, GOOD_TOKEN, None).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();
    let (status, attempts, _) = status_and_attempts(&state.db, event.event_id).await;
    assert_eq!(status, "pending");
    assert_eq!(attempts, 0);
}

#[tokio::test]
async fn central_down_keeps_events_pending_and_counts_attempts() {
    let state = new_state(closed_port_base().await, GOOD_TOKEN, None).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();

    let error = push_outbox(&state).await.unwrap_err();
    assert!(matches!(error, PushError::Central(_)), "got {error:?}");

    let (status, attempts, last_error) = status_and_attempts(&state.db, event.event_id).await;
    assert_eq!(
        status, "pending",
        "evento não pode sair da outbox sem confirmação"
    );
    assert_eq!(attempts, 1);
    assert!(last_error.unwrap().contains("unavailable"));
}

#[tokio::test]
async fn recovers_after_central_error_and_marks_synced() {
    let (base, fake, ca) = spawn_fake(Mode::ServerError).await;
    let state = new_state(base, GOOD_TOKEN, Some(&ca)).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();

    assert!(push_outbox(&state).await.is_err());
    assert_eq!(
        status_and_attempts(&state.db, event.event_id).await.0,
        "pending"
    );

    *fake.mode.lock().unwrap() = Mode::Accept;
    let response = push_outbox(&state).await.unwrap();
    assert_eq!(response.accepted, vec![event.event_id]);

    let (status, attempts, last_error) = status_and_attempts(&state.db, event.event_id).await;
    assert_eq!(status, "synced");
    assert_eq!(attempts, 1, "a tentativa anterior fica registrada");
    assert!(last_error.is_none(), "erro antigo é limpo ao confirmar");
    assert_eq!(fake.received.lock().unwrap().as_slice(), &[event.event_id]);
}

#[tokio::test]
async fn duplicate_answer_marks_event_synced() {
    let (base, _fake, ca) = spawn_fake(Mode::Duplicate).await;
    let state = new_state(base, GOOD_TOKEN, Some(&ca)).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();
    push_outbox(&state).await.unwrap();
    assert_eq!(
        status_and_attempts(&state.db, event.event_id).await.0,
        "synced"
    );
}

#[tokio::test]
async fn rejected_events_are_not_retried_forever() {
    let (base, fake, ca) = spawn_fake(Mode::Reject).await;
    let state = new_state(base, GOOD_TOKEN, Some(&ca)).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();

    push_outbox(&state).await.unwrap();
    let (status, _, last_error) = status_and_attempts(&state.db, event.event_id).await;
    assert_eq!(status, "rejected");
    assert!(last_error.unwrap().contains("EVENT_ID_REUSED"));

    let calls_before = fake.calls.load(Ordering::SeqCst);
    let second = push_outbox(&state).await.unwrap();
    assert!(second.accepted.is_empty() && second.rejected.is_empty());
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        calls_before,
        "evento rejeitado não pode gerar novas chamadas"
    );
}

#[tokio::test]
async fn wrong_gateway_token_is_not_marked_synced() {
    let (base, fake, ca) = spawn_fake(Mode::Accept).await;
    let state = new_state(base, "stolen-or-wrong-token", Some(&ca)).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();

    assert!(push_outbox(&state).await.is_err());
    let (status, attempts, _) = status_and_attempts(&state.db, event.event_id).await;
    assert_eq!(status, "pending");
    assert_eq!(attempts, 1);
    assert!(fake.received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn response_for_an_event_not_sent_is_not_trusted() {
    let (base, _fake, ca) = spawn_fake(Mode::ForeignId).await;
    let state = new_state(base, GOOD_TOKEN, Some(&ca)).await;
    let c = caixa_for_tests();
    let event = signed_event(&c, 1);
    enqueue(&state.db, &event).await.unwrap();

    let error = push_outbox(&state).await.unwrap_err();
    assert!(
        matches!(error, PushError::Central(ref m) if m.contains("not sent")),
        "{error:?}"
    );
    assert_eq!(
        status_and_attempts(&state.db, event.event_id).await.0,
        "pending",
        "resposta que não corresponde ao lote não pode marcar nada como sincronizado"
    );
}

#[tokio::test]
async fn concurrent_pushes_send_each_event_once() {
    let (base, fake, ca) = spawn_fake(Mode::Accept).await;
    let state = new_state(base, GOOD_TOKEN, Some(&ca)).await;
    let c = caixa_for_tests();
    let mut expected = vec![];
    for seq in 1..=5 {
        let event = signed_event(&c, seq);
        expected.push(event.event_id);
        enqueue(&state.db, &event).await.unwrap();
    }

    let mut tasks = vec![];
    for _ in 0..4 {
        let state = state.clone();
        tasks.push(tokio::spawn(async move { push_outbox(&state).await }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    let mut received = fake.received.lock().unwrap().clone();
    received.sort();
    expected.sort();
    assert_eq!(
        received, expected,
        "cada evento deve ser enviado exatamente uma vez"
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pending_events_keep_insertion_order() {
    let (base, fake, ca) = spawn_fake(Mode::Accept).await;
    let state = new_state(base, GOOD_TOKEN, Some(&ca)).await;
    let c = caixa_for_tests();
    let mut sent_order = vec![];
    for seq in [3, 1, 2] {
        let event = signed_event(&c, seq);
        sent_order.push(event.event_id);
        enqueue(&state.db, &event).await.unwrap();
    }
    push_outbox(&state).await.unwrap();
    assert_eq!(
        fake.received.lock().unwrap().as_slice(),
        sent_order.as_slice()
    );
}

#[tokio::test]
async fn api_rejects_invalid_event_without_persisting() {
    let state = new_state(closed_port_base().await, GOOD_TOKEN, None).await;
    let c = caixa_for_tests();
    common::replicate(&state.db, &c, 1).await;
    let session = common::operator_session(&state.db, &c).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = build_router(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut bad = signed_event(&c, 1);
    bad.device_sequence = 0;
    let bad = bad.sign(&c.secret).unwrap();
    let response = reqwest::Client::new()
        .post(format!("{base}/api/v1/events"))
        .bearer_auth(&c.secret)
        .header(local_server::OPERATOR_SESSION_HEADER, &session)
        .json(&bad)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn device_sequence_is_unique_per_device_locally() {
    let state = new_state(closed_port_base().await, GOOD_TOKEN, None).await;
    let c = caixa_for_tests();
    enqueue(&state.db, &signed_event(&c, 1)).await.unwrap();
    let again = enqueue(&state.db, &signed_event(&c, 1)).await;
    assert!(matches!(again, Err(local_server::EnqueueError::Conflict)));
}
