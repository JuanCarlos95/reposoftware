//! Testes de integração do central contra PostgreSQL real, sobre HTTPS.
//! Requer DATABASE_URL apontando para um banco de teste (ver README).
//! Cada teste cria tenant, lojas, gateways e caixas novos, então o banco pode ser reutilizado.

use central_server::{admin, build_router, migrate, AppState};
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use sync_contract::{
    DeviceStatus, DevicesPage, PushRequest, PushResponse, SyncEvent, PROTOCOL_VERSION,
};
use transport::{client_trusting, create_store_pki, serve_tls};
use uuid::Uuid;

struct Harness {
    url: String,
    db: PgPool,
    http: reqwest::Client,
    tenant: Uuid,
    store: Uuid,
    token: String,
}

/// Caixa autorizado: identificador e credencial (semente da assinatura).
#[derive(Clone)]
struct Caixa {
    id: Uuid,
    tenant: Uuid,
    store: Uuid,
    secret: String,
    /// Funcionário associado à mesma loja, usado como operador das vendas deste caixa.
    operator: Uuid,
}

async fn harness() -> Harness {
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point to a test PostgreSQL (see README)");
    let db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .expect("connect to test PostgreSQL");
    migrate(&db).await.expect("apply migrations");

    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_tls(
        build_router(AppState { db: db.clone() }),
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let tenant = admin::create_tenant(&db, "tenant de teste").await.unwrap();
    let store = admin::create_store(&db, tenant, "loja A").await.unwrap();
    let (_gateway, token) = admin::enroll_gateway(&db, tenant, store).await.unwrap();

    Harness {
        url,
        db,
        http: client_trusting(&pki.ca_cert_pem).unwrap(),
        tenant,
        store,
        token,
    }
}

async fn authorize(h: &Harness, tenant: Uuid, store: Uuid) -> Caixa {
    let (id, secret) = admin::authorize_device(&h.db, tenant, store, "caixa")
        .await
        .unwrap();
    let operator = admin::create_employee(
        &h.db,
        tenant,
        &format!("op-{}", Uuid::now_v7()),
        "Operador de teste",
        "senha-de-teste-123",
        &[store],
    )
    .await
    .unwrap();
    Caixa {
        id,
        tenant,
        store,
        secret,
        operator,
    }
}

async fn caixa(h: &Harness) -> Caixa {
    authorize(h, h.tenant, h.store).await
}

/// Assina um evento novo do caixa, na sequência informada.
fn event(c: &Caixa, sequence: i64) -> SyncEvent {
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

async fn send(h: &Harness, token: Option<&str>, events: Vec<SyncEvent>) -> reqwest::Response {
    send_version(h, token, PROTOCOL_VERSION, events).await
}

async fn send_version(
    h: &Harness,
    token: Option<&str>,
    protocol_version: u16,
    events: Vec<SyncEvent>,
) -> reqwest::Response {
    let mut request = h
        .http
        .post(format!("{}/api/v1/sync/push", h.url))
        .json(&PushRequest {
            protocol_version,
            events,
        });
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.unwrap()
}

async fn push_ok(h: &Harness, events: Vec<SyncEvent>) -> PushResponse {
    let response = send(h, Some(&h.token), events).await;
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn stored_count(db: &PgPool, event_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sync_events WHERE event_id = $1")
        .bind(event_id)
        .fetch_one(db)
        .await
        .unwrap()
}

async fn stored_payload(db: &PgPool, event_id: Uuid) -> Value {
    sqlx::query_scalar("SELECT payload FROM sync_events WHERE event_id = $1")
        .bind(event_id)
        .fetch_one(db)
        .await
        .unwrap()
}

async fn pull(h: &Harness, token: &str, since: i64) -> DevicesPage {
    let response = h
        .http
        .get(format!("{}/api/v1/gateway/devices?since={since}", h.url))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn rejects_requests_without_token() {
    let h = harness().await;
    let response = send(&h, None, vec![]).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_unknown_token() {
    let h = harness().await;
    let response = send(&h, Some("not-a-real-token"), vec![]).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoked_gateway_is_locked_out() {
    let h = harness().await;
    let (gateway, token) = admin::enroll_gateway(&h.db, h.tenant, h.store)
        .await
        .unwrap();
    assert!(admin::revoke_gateway(&h.db, gateway).await.unwrap());
    let response = send(&h, Some(&token), vec![]).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn accepts_new_event() {
    let h = harness().await;
    let c = caixa(&h).await;
    let e = event(&c, 1);
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.accepted, vec![e.event_id]);
    assert_eq!(stored_count(&h.db, e.event_id).await, 1);
}

#[tokio::test]
async fn identical_retransmission_is_duplicate_not_error() {
    let h = harness().await;
    let c = caixa(&h).await;
    let e = event(&c, 1);
    push_ok(&h, vec![e.clone()]).await;
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.duplicates, vec![e.event_id]);
    assert!(result.rejected.is_empty());
    assert_eq!(stored_count(&h.db, e.event_id).await, 1);
}

#[tokio::test]
async fn retransmission_with_nanosecond_timestamp_is_duplicate() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.occurred_at = DateTime::from_timestamp(1_790_000_000, 123_456_789).unwrap();
    e = e.sign(&c.secret).unwrap();
    push_ok(&h, vec![e.clone()]).await;
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.duplicates, vec![e.event_id]);
}

#[tokio::test]
async fn same_event_id_with_altered_payload_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let original = event(&c, 1);
    push_ok(&h, vec![original.clone()]).await;

    let mut tampered = original.clone();
    tampered.payload = json!({"total_cents": 100, "currency": "BRL"});
    let result = push_ok(&h, vec![tampered]).await;

    assert!(result.duplicates.is_empty());
    assert_eq!(result.rejected[0].code, "EVENT_ID_REUSED");
    assert_eq!(
        stored_payload(&h.db, original.event_id).await,
        json!({"total_cents": 2590, "currency": "BRL"}),
        "o conteúdo original não pode ser alterado"
    );
}

#[tokio::test]
async fn same_event_id_from_other_tenant_is_rejected_without_leaking_it() {
    let h = harness().await;
    let owner = caixa(&h).await;
    let original = event(&owner, 1);
    push_ok(&h, vec![original.clone()]).await;

    // Outro tenant, com gateway e caixa próprios, reaproveita o event_id do dono.
    let other_tenant = admin::create_tenant(&h.db, "intruso").await.unwrap();
    let other_store = admin::create_store(&h.db, other_tenant, "loja X")
        .await
        .unwrap();
    let (_gw, other_token) = admin::enroll_gateway(&h.db, other_tenant, other_store)
        .await
        .unwrap();
    let intruder = authorize(&h, other_tenant, other_store).await;
    let mut reused = event(&intruder, 1);
    reused.event_id = original.event_id;
    let reused = reused.sign(&intruder.secret).unwrap();

    let response = send(&h, Some(&other_token), vec![reused]).await;
    let result: PushResponse = response.json().await.unwrap();
    assert!(result.accepted.is_empty() && result.duplicates.is_empty());
    assert_eq!(result.rejected[0].code, "EVENT_ID_REUSED");
    assert!(!result.rejected[0]
        .message
        .contains(&owner.tenant.to_string()));
    assert_eq!(stored_count(&h.db, original.event_id).await, 1);
    assert_eq!(
        stored_payload(&h.db, original.event_id).await,
        json!({"total_cents": 2590, "currency": "BRL"})
    );
}

#[tokio::test]
async fn event_claiming_another_tenant_is_rejected() {
    let h = harness().await;
    let owner = caixa(&h).await;
    // Gateway de OUTRO tenant envia evento que declara o tenant do dono.
    let other_tenant = admin::create_tenant(&h.db, "intruso").await.unwrap();
    let other_store = admin::create_store(&h.db, other_tenant, "loja X")
        .await
        .unwrap();
    let (_gw, other_token) = admin::enroll_gateway(&h.db, other_tenant, other_store)
        .await
        .unwrap();
    let intruder = authorize(&h, other_tenant, other_store).await;
    let mut forged = event(&intruder, 1);
    forged.tenant_id = owner.tenant;
    forged.store_id = owner.store;
    let forged = forged.sign(&intruder.secret).unwrap();

    let response = send(&h, Some(&other_token), vec![forged.clone()]).await;
    let result: PushResponse = response.json().await.unwrap();
    assert_eq!(result.rejected[0].code, "TENANT_MISMATCH");
    assert_eq!(stored_count(&h.db, forged.event_id).await, 0);
}

#[tokio::test]
async fn different_event_on_same_device_sequence_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    push_ok(&h, vec![event(&c, 1)]).await;
    let result = push_ok(&h, vec![event(&c, 1)]).await;
    assert_eq!(result.rejected.len(), 1);
    assert_eq!(result.rejected[0].code, "SEQUENCE_CONFLICT");
}

#[tokio::test]
async fn forged_store_in_event_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.store_id = Uuid::now_v7();
    let e = e.sign(&c.secret).unwrap();
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "STORE_MISMATCH");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn invalid_event_is_rejected_individually() {
    let h = harness().await;
    let c = caixa(&h).await;
    let good = event(&c, 1);
    let mut bad = event(&c, 2);
    bad.device_sequence = 0;
    let bad = bad.sign(&c.secret).unwrap();
    let result = push_ok(&h, vec![good.clone(), bad.clone()]).await;
    assert_eq!(result.accepted, vec![good.event_id]);
    assert_eq!(result.rejected[0].event_id, bad.event_id);
    assert_eq!(result.rejected[0].code, "INVALID_EVENT");
}

#[tokio::test]
async fn oversized_batch_is_refused() {
    let h = harness().await;
    let c = caixa(&h).await;
    let events: Vec<SyncEvent> = (1..=101).map(|s| event(&c, s)).collect();
    let response = send(&h, Some(&h.token), events).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn concurrent_retransmissions_are_accepted_exactly_once() {
    let h = std::sync::Arc::new(harness().await);
    let c = caixa(&h).await;
    let e = event(&c, 1);

    let mut tasks = vec![];
    for _ in 0..8 {
        let (h, e) = (h.clone(), e.clone());
        tasks.push(tokio::spawn(async move { push_ok(&h, vec![e]).await }));
    }
    let mut accepted = 0;
    let mut duplicates = 0;
    for task in tasks {
        let result = task.await.unwrap();
        assert!(
            result.rejected.is_empty(),
            "nenhuma requisição concorrente pode falhar: {result:?}"
        );
        accepted += result.accepted.len();
        duplicates += result.duplicates.len();
    }
    assert_eq!(accepted, 1, "exatamente uma requisição grava o evento");
    assert_eq!(duplicates, 7);
    assert_eq!(stored_count(&h.db, e.event_id).await, 1);
}

#[tokio::test]
async fn unknown_device_is_rejected() {
    let h = harness().await;
    // Assinatura válida para um caixa que nunca foi autorizado pelo central.
    let ghost = Caixa {
        id: Uuid::now_v7(),
        tenant: h.tenant,
        store: h.store,
        secret: sync_contract::generate_secret(),
        operator: Uuid::now_v7(),
    };
    let e = event(&ghost, 1);
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "DEVICE_NOT_AUTHORIZED");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn device_of_other_store_is_rejected() {
    let h = harness().await;
    let store_b = admin::create_store(&h.db, h.tenant, "loja B")
        .await
        .unwrap();
    let caixa_b = authorize(&h, h.tenant, store_b).await;
    // Gateway da loja A recebe evento de caixa da loja B (mesmo tenant).
    let mut e = event(&caixa_b, 1);
    e.store_id = h.store;
    let e = e.sign(&caixa_b.secret).unwrap();
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "DEVICE_NOT_AUTHORIZED");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn device_of_other_tenant_is_rejected() {
    let h = harness().await;
    let other_tenant = admin::create_tenant(&h.db, "outro").await.unwrap();
    let other_store = admin::create_store(&h.db, other_tenant, "loja Z")
        .await
        .unwrap();
    let foreign = authorize(&h, other_tenant, other_store).await;
    // Evento declara o tenant e a loja do gateway, mas o caixa pertence a outro tenant.
    let mut e = event(&foreign, 1);
    e.tenant_id = h.tenant;
    e.store_id = h.store;
    let e = e.sign(&foreign.secret).unwrap();
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "DEVICE_NOT_AUTHORIZED");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn revoked_device_is_rejected_for_new_events() {
    let h = harness().await;
    let c = caixa(&h).await;
    assert!(admin::revoke_device(&h.db, c.id).await.unwrap());
    let e = event(&c, 1);
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "DEVICE_REVOKED");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn event_accepted_before_revocation_stays_duplicate() {
    let h = harness().await;
    let c = caixa(&h).await;
    let e = event(&c, 1);
    push_ok(&h, vec![e.clone()]).await;
    admin::revoke_device(&h.db, c.id).await.unwrap();
    // Reenvio de um evento já recebido (ex.: resposta perdida antes da revogação) é idempotente.
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.duplicates, vec![e.event_id]);
}

#[tokio::test]
async fn tampered_event_with_new_id_fails_signature() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    // Payload com a forma válida do registro: o teste exercita a assinatura, não o registro.
    e.payload = json!({"total_cents": 1, "currency": "BRL"});
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "BAD_SIGNATURE");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn gateway_cannot_reassign_event_to_another_device() {
    let h = harness().await;
    let a = caixa(&h).await;
    let b = caixa(&h).await;
    // O gateway troca o device_id para o caixa B, mantendo a assinatura do caixa A.
    let mut e = event(&a, 1);
    e.device_id = b.id;
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "BAD_SIGNATURE");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn multi_device_batch_accepts_each_device_sequence() {
    let h = harness().await;
    let a = caixa(&h).await;
    let b = caixa(&h).await;
    // Sequências independentes: ambos os caixas começam em 1.
    let batch = vec![event(&a, 1), event(&b, 1), event(&a, 2), event(&b, 2)];
    let result = push_ok(&h, batch.clone()).await;
    assert_eq!(result.accepted.len(), 4);
    assert!(result.rejected.is_empty());
}

#[tokio::test]
async fn one_bad_event_does_not_block_others() {
    let h = harness().await;
    let a = caixa(&h).await;
    let b = caixa(&h).await;
    admin::revoke_device(&h.db, b.id).await.unwrap();
    let good1 = event(&a, 1);
    let bad = event(&b, 1);
    let good2 = event(&a, 2);
    let result = push_ok(&h, vec![good1.clone(), bad.clone(), good2.clone()]).await;
    assert_eq!(result.accepted, vec![good1.event_id, good2.event_id]);
    assert_eq!(result.rejected.len(), 1);
    assert_eq!(result.rejected[0].event_id, bad.event_id);
    assert_eq!(stored_count(&h.db, good2.event_id).await, 1);
}

#[tokio::test]
async fn concurrent_devices_push_simultaneously() {
    let h = std::sync::Arc::new(harness().await);
    let mut tasks = vec![];
    for _ in 0..5 {
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            let c = caixa(&h).await;
            let batch: Vec<SyncEvent> = (1..=3).map(|s| event(&c, s)).collect();
            push_ok(&h, batch).await
        }));
    }
    for task in tasks {
        let result = task.await.unwrap();
        assert_eq!(result.accepted.len(), 3);
        assert!(result.rejected.is_empty());
    }
}

#[tokio::test]
async fn unsupported_protocol_version_is_refused() {
    let h = harness().await;
    let c = caixa(&h).await;
    let response = send_version(&h, Some(&h.token), 1, vec![event(&c, 1)]).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cadastro_rejects_store_outside_tenant_and_unknown_tenant() {
    let h = harness().await;
    let other = admin::create_tenant(&h.db, "outro").await.unwrap();
    assert!(admin::enroll_gateway(&h.db, other, h.store).await.is_err());
    assert!(admin::create_store(&h.db, Uuid::now_v7(), "fantasma")
        .await
        .is_err());
}

#[tokio::test]
async fn device_pull_returns_only_own_store() {
    let h = harness().await;
    let store_b = admin::create_store(&h.db, h.tenant, "loja B")
        .await
        .unwrap();
    let mine = caixa(&h).await;
    let theirs = authorize(&h, h.tenant, store_b).await;
    let page = pull(&h, &h.token, 0).await;
    assert!(page.devices.iter().any(|d| d.device_id == mine.id));
    assert!(page.devices.iter().all(|d| d.device_id != theirs.id));
    assert!(page.devices.iter().all(|d| d.store_id == h.store));
    assert_eq!(page.protocol_version, PROTOCOL_VERSION);
}

#[tokio::test]
async fn device_pull_is_incremental_and_propagates_revocation() {
    let h = harness().await;
    let first = caixa(&h).await;
    let full = pull(&h, &h.token, 0).await;
    let cursor = full.cursor;
    assert!(cursor > 0);

    // Nada mudou desde o cursor: página vazia e cursor preservado.
    let empty = pull(&h, &h.token, cursor).await;
    assert!(empty.devices.is_empty());
    assert_eq!(empty.cursor, cursor);

    let second = caixa(&h).await;
    let added = pull(&h, &h.token, cursor).await;
    assert_eq!(added.devices.len(), 1);
    assert_eq!(added.devices[0].device_id, second.id);
    assert_eq!(added.devices[0].status, DeviceStatus::Active);

    admin::revoke_device(&h.db, first.id).await.unwrap();
    let revoked = pull(&h, &h.token, added.cursor).await;
    assert_eq!(revoked.devices.len(), 1);
    assert_eq!(revoked.devices[0].device_id, first.id);
    assert_eq!(revoked.devices[0].status, DeviceStatus::Revoked);
}

#[tokio::test]
async fn revoked_gateway_cannot_pull_devices() {
    let h = harness().await;
    let (gateway, token) = admin::enroll_gateway(&h.db, h.tenant, h.store)
        .await
        .unwrap();
    admin::revoke_gateway(&h.db, gateway).await.unwrap();
    let response = h
        .http
        .get(format!("{}/api/v1/gateway/devices", h.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rotation_invalidates_the_previous_key_and_keeps_history() {
    let h = harness().await;
    let old = caixa(&h).await;
    let accepted = event(&old, 1);
    push_ok(&h, vec![accepted.clone()]).await;

    let new_secret = admin::rotate_device(&h.db, old.id)
        .await
        .unwrap()
        .expect("active device");
    let rotated = Caixa {
        secret: new_secret,
        ..old.clone()
    };

    // Evento novo assinado com a credencial antiga: a identidade criptográfica anterior foi invalidada.
    let stale = event(&old, 2);
    let result = push_ok(&h, vec![stale.clone()]).await;
    assert_eq!(result.rejected[0].code, "BAD_SIGNATURE");
    assert_eq!(stored_count(&h.db, stale.event_id).await, 0);

    // Evento da credencial nova é aceito na sequência seguinte.
    let fresh = event(&rotated, 2);
    assert_eq!(
        push_ok(&h, vec![fresh.clone()]).await.accepted,
        vec![fresh.event_id]
    );

    // Histórico continua idempotente: o evento aceito antes da rotação não vira erro.
    let again = push_ok(&h, vec![accepted.clone()]).await;
    assert_eq!(again.duplicates, vec![accepted.event_id]);

    // A réplica recebe o novo hash e a nova chave, com versão maior.
    let page = pull(&h, &h.token, 0).await;
    let record = page.devices.iter().find(|d| d.device_id == old.id).unwrap();
    assert_eq!(
        record.token_hash,
        sync_contract::token_hash(&rotated.secret)
    );
    assert_eq!(
        record.public_key,
        sync_contract::public_key_for_device(&rotated.secret, old.id).unwrap()
    );
}

#[tokio::test]
async fn revoked_device_cannot_be_rotated() {
    let h = harness().await;
    let c = caixa(&h).await;
    admin::revoke_device(&h.db, c.id).await.unwrap();
    assert!(admin::rotate_device(&h.db, c.id).await.unwrap().is_none());
}

#[tokio::test]
async fn stored_credentials_are_hashes_only() {
    let h = harness().await;
    let c = caixa(&h).await;
    let stored: String =
        sqlx::query_scalar("SELECT token_hash FROM store_devices WHERE device_id = $1")
            .bind(c.id)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_ne!(stored, c.secret, "o token não é armazenado em claro");
    assert_eq!(stored, sync_contract::token_hash(&c.secret));
}

async fn pull_employees(h: &Harness, token: &str, since: i64) -> sync_contract::EmployeesPage {
    let response = h
        .http
        .get(format!("{}/api/v1/gateway/employees?since={since}", h.url))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

/// Reassina um evento depois de alterá-lo: o teste precisa exercitar a regra de negócio, não a assinatura.
fn resign(e: SyncEvent, c: &Caixa) -> SyncEvent {
    e.sign(&c.secret).unwrap()
}

#[tokio::test]
async fn unknown_event_type_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.event_type = "stock.adjusted".into();
    let result = push_ok(&h, vec![resign(e, &c)]).await;
    assert_eq!(result.rejected[0].code, "UNKNOWN_EVENT_TYPE");
}

#[tokio::test]
async fn schema_version_mismatch_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.schema_version = 2;
    let result = push_ok(&h, vec![resign(e, &c)]).await;
    assert_eq!(result.rejected[0].code, "SCHEMA_MISMATCH");
}

#[tokio::test]
async fn missing_required_payload_field_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.payload = json!({"total_cents": 2590});
    let result = push_ok(&h, vec![resign(e, &c)]).await;
    assert_eq!(result.rejected[0].code, "INVALID_PAYLOAD");
}

#[tokio::test]
async fn sale_without_operator_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.operator_id = None;
    let result = push_ok(&h, vec![resign(e, &c)]).await;
    assert_eq!(result.rejected[0].code, "OPERATOR_REQUIRED");
}

#[tokio::test]
async fn operator_from_another_store_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let other_store = admin::create_store(&h.db, h.tenant, "loja B")
        .await
        .unwrap();
    let outsider = admin::create_employee(
        &h.db,
        h.tenant,
        &format!("fora-{}", Uuid::now_v7()),
        "Operador de outra loja",
        "senha-de-teste-123",
        &[other_store],
    )
    .await
    .unwrap();
    let mut e = event(&c, 1);
    e.operator_id = Some(outsider);
    let result = push_ok(&h, vec![resign(e, &c)]).await;
    assert_eq!(result.rejected[0].code, "OPERATOR_NOT_AUTHORIZED");
}

#[tokio::test]
async fn blocked_operator_is_rejected_then_accepted_after_unblock() {
    let h = harness().await;
    let c = caixa(&h).await;
    admin::set_employee_blocked(&h.db, c.operator, true)
        .await
        .unwrap();
    let blocked = event(&c, 1);
    let result = push_ok(&h, vec![blocked.clone()]).await;
    assert_eq!(result.rejected[0].code, "OPERATOR_BLOCKED");

    admin::set_employee_blocked(&h.db, c.operator, false)
        .await
        .unwrap();
    let after = event(&c, 2);
    assert_eq!(
        push_ok(&h, vec![after.clone()]).await.accepted,
        vec![after.event_id]
    );
}

#[tokio::test]
async fn removed_assignment_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    admin::set_employee_assignment(&h.db, c.operator, h.store, false)
        .await
        .unwrap();
    let result = push_ok(&h, vec![event(&c, 1)]).await;
    assert_eq!(result.rejected[0].code, "OPERATOR_NOT_AUTHORIZED");
}

#[tokio::test]
async fn event_far_in_the_future_is_rejected() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.occurred_at = Utc::now() + chrono::Duration::minutes(10);
    let result = push_ok(&h, vec![resign(e, &c)]).await;
    assert_eq!(result.rejected[0].code, "CLOCK_IN_FUTURE");
}

#[tokio::test]
async fn small_clock_skew_is_accepted() {
    let h = harness().await;
    let c = caixa(&h).await;
    let mut e = event(&c, 1);
    e.occurred_at = Utc::now() + chrono::Duration::minutes(2);
    let e = resign(e, &c);
    assert_eq!(
        push_ok(&h, vec![e.clone()]).await.accepted,
        vec![e.event_id]
    );
}

#[tokio::test]
async fn operator_is_covered_by_the_device_signature() {
    let h = harness().await;
    let c = caixa(&h).await;
    let other = admin::create_employee(
        &h.db,
        h.tenant,
        &format!("troca-{}", Uuid::now_v7()),
        "Outro operador",
        "senha-de-teste-123",
        &[h.store],
    )
    .await
    .unwrap();
    // Gateway troca o operador sem reassinar: a assinatura do caixa não cobre o novo valor.
    let mut e = event(&c, 1);
    e.operator_id = Some(other);
    let result = push_ok(&h, vec![e.clone()]).await;
    assert_eq!(result.rejected[0].code, "BAD_SIGNATURE");
    assert_eq!(stored_count(&h.db, e.event_id).await, 0);
}

#[tokio::test]
async fn employee_pull_is_scoped_to_store_and_carries_only_the_hash() {
    let h = harness().await;
    let store_b = admin::create_store(&h.db, h.tenant, "loja B")
        .await
        .unwrap();
    let mine = admin::create_employee(&h.db, h.tenant, "ana", "Ana", "senha-da-ana-1", &[h.store])
        .await
        .unwrap();
    let theirs =
        admin::create_employee(&h.db, h.tenant, "bia", "Bia", "senha-da-bia-1", &[store_b])
            .await
            .unwrap();
    let page = pull_employees(&h, &h.token, 0).await;
    assert_eq!(page.protocol_version, PROTOCOL_VERSION);
    assert!(page.employees.iter().any(|e| e.employee_id == mine));
    assert!(page.employees.iter().all(|e| e.employee_id != theirs));
    let ana = page
        .employees
        .iter()
        .find(|e| e.employee_id == mine)
        .unwrap();
    assert!(ana.password_hash.starts_with("$argon2id$"));
    assert!(!ana.password_hash.contains("senha-da-ana-1"));
    assert_eq!(ana.status, sync_contract::EmployeeStatus::Active);
    assert_eq!(ana.assignment, sync_contract::AssignmentStatus::Active);
}

#[tokio::test]
async fn employee_changes_reach_every_store_where_the_employee_works() {
    let h = harness().await;
    let store_b = admin::create_store(&h.db, h.tenant, "loja B")
        .await
        .unwrap();
    let (_gw, token_b) = admin::enroll_gateway(&h.db, h.tenant, store_b)
        .await
        .unwrap();
    let carlos = admin::create_employee(
        &h.db,
        h.tenant,
        "carlos",
        "Carlos",
        "senha-do-carlos",
        &[h.store, store_b],
    )
    .await
    .unwrap();

    let before_a = pull_employees(&h, &h.token, 0).await;
    let before_b = pull_employees(&h, &token_b, 0).await;
    let old_hash_a = before_a
        .employees
        .iter()
        .find(|e| e.employee_id == carlos)
        .unwrap()
        .password_hash
        .clone();

    admin::set_employee_blocked(&h.db, carlos, true)
        .await
        .unwrap();
    admin::set_employee_password(&h.db, carlos, "nova-senha-carlos")
        .await
        .unwrap();

    let after_a = pull_employees(&h, &h.token, before_a.cursor).await;
    let after_b = pull_employees(&h, &token_b, before_b.cursor).await;
    for page in [&after_a, &after_b] {
        let rec = page
            .employees
            .iter()
            .find(|e| e.employee_id == carlos)
            .expect("alteração chega à loja");
        assert_eq!(rec.status, sync_contract::EmployeeStatus::Blocked);
        assert_ne!(rec.password_hash, old_hash_a);
        assert!(sync_contract::verify_password(
            &rec.password_hash,
            "nova-senha-carlos"
        ));
    }
}

#[tokio::test]
async fn employee_pull_is_incremental_and_reports_removal() {
    let h = harness().await;
    let ana = admin::create_employee(&h.db, h.tenant, "ana2", "Ana", "senha-da-ana-2", &[h.store])
        .await
        .unwrap();
    let full = pull_employees(&h, &h.token, 0).await;
    assert!(full.cursor > 0);
    let empty = pull_employees(&h, &h.token, full.cursor).await;
    assert!(empty.employees.is_empty());

    admin::set_employee_assignment(&h.db, ana, h.store, false)
        .await
        .unwrap();
    let removed = pull_employees(&h, &h.token, full.cursor).await;
    assert_eq!(removed.employees.len(), 1);
    assert_eq!(
        removed.employees[0].assignment,
        sync_contract::AssignmentStatus::Removed
    );
}

#[tokio::test]
async fn admin_rejects_invalid_employee_requests() {
    let h = harness().await;
    let short = admin::create_employee(&h.db, h.tenant, "curta", "Curta", "123", &[h.store]).await;
    assert!(matches!(short, Err(admin::AdminError::Invalid(_))));

    let no_store = admin::create_employee(
        &h.db,
        h.tenant,
        "semloja",
        "Sem loja",
        "senha-valida-1",
        &[],
    )
    .await;
    assert!(matches!(no_store, Err(admin::AdminError::Invalid(_))));

    admin::create_employee(
        &h.db,
        h.tenant,
        "unico",
        "Único",
        "senha-valida-1",
        &[h.store],
    )
    .await
    .unwrap();
    let dup = admin::create_employee(
        &h.db,
        h.tenant,
        "unico",
        "Repetido",
        "senha-valida-1",
        &[h.store],
    )
    .await;
    assert!(matches!(dup, Err(admin::AdminError::Invalid(_))));

    let other_tenant = admin::create_tenant(&h.db, "outro").await.unwrap();
    let cross = admin::create_employee(
        &h.db,
        other_tenant,
        "cruzado",
        "Cruzado",
        "senha-valida-1",
        &[h.store],
    )
    .await;
    assert!(
        cross.is_err(),
        "loja de outro tenant não pode receber funcionário"
    );
}

#[tokio::test]
async fn stored_password_is_a_hash_never_the_plaintext() {
    let h = harness().await;
    let id = admin::create_employee(
        &h.db,
        h.tenant,
        "hash",
        "Hash",
        "senha-em-claro-1",
        &[h.store],
    )
    .await
    .unwrap();
    let stored: String =
        sqlx::query_scalar("SELECT password_hash FROM employees WHERE employee_id = $1")
            .bind(id)
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert!(!stored.contains("senha-em-claro-1"));
    assert!(sync_contract::verify_password(&stored, "senha-em-claro-1"));
}

#[tokio::test]
async fn employee_display_name_is_edited_and_replicated() {
    let h = harness().await;
    let id = admin::create_employee(
        &h.db,
        h.tenant,
        "edita",
        "Nome antigo",
        "senha-valida-1",
        &[h.store],
    )
    .await
    .unwrap();
    let before = pull_employees(&h, &h.token, 0).await;
    assert!(admin::set_employee_display_name(&h.db, id, "  Nome novo  ")
        .await
        .unwrap());
    let after = pull_employees(&h, &h.token, before.cursor).await;
    let rec = after
        .employees
        .iter()
        .find(|e| e.employee_id == id)
        .unwrap();
    assert_eq!(rec.display_name, "Nome novo");
    assert!(admin::set_employee_display_name(&h.db, id, "   ")
        .await
        .is_err());
}
