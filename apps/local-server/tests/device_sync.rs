//! Integração real: central (PostgreSQL, HTTPS) e servidor local (SQLite) cooperando.
//! Requer DATABASE_URL apontando para um banco de teste.

#[path = "common/mod.rs"]
mod common;

use axum::Router;
use central_server::{admin, build_router as central_router, migrate, AppState as CentralState};
use common::{caixa, signed_event, Caixa, TEST_PASSWORD};
use local_server::{
    apply_record, build_router as local_router, device_status, enqueue, push_outbox, sync_devices,
    sync_employees, AppState as LocalState, PushError, SyncError,
};
use serde_json::json;
use sqlx::{postgres::PgPoolOptions, PgPool, Row, SqlitePool};
use std::{net::TcpListener, sync::Arc, time::Duration};
use sync_contract::{DeviceStatus, PushRequest, PushResponse, PROTOCOL_VERSION};
use transport::{client_for, client_trusting, create_store_pki, serve_tls};
use uuid::Uuid;

struct World {
    central_db: PgPool,
    central_base: String,
    ca: String,
    tenant: Uuid,
    store: Uuid,
    gateway_token: String,
    local_db: SqlitePool,
    local: Arc<LocalState>,
    http: reqwest::Client,
}

async fn world() -> World {
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point to a test PostgreSQL (see README)");
    let central_db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .expect("connect to test PostgreSQL");
    migrate(&central_db).await.unwrap();

    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let pki_ca = pki.ca_cert_pem.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_base = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_tls(
        central_router(CentralState {
            db: central_db.clone(),
        }),
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));

    let tenant = admin::create_tenant(&central_db, "rede de teste")
        .await
        .unwrap();
    let store = admin::create_store(&central_db, tenant, "loja central")
        .await
        .unwrap();
    let (_gw, gateway_token) = admin::enroll_gateway(&central_db, tenant, store)
        .await
        .unwrap();

    let local_db = common::fresh_db().await;
    let local = Arc::new(
        LocalState::new(
            local_db.clone(),
            central_base.clone(),
            gateway_token.clone(),
            client_for(Some(&pki.ca_cert_pem)).unwrap(),
        )
        .unwrap(),
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    World {
        central_db,
        central_base,
        ca: pki.ca_cert_pem,
        tenant,
        store,
        gateway_token,
        local_db,
        local,
        http: client_trusting(&pki_ca).unwrap(),
    }
}

impl World {
    /// Autoriza um caixa e um operador na loja principal, ambos cadastrados no central.
    async fn authorize(&self) -> Caixa {
        self.authorize_in(self.store).await
    }

    /// Autoriza um caixa e um operador da mesma loja, ambos cadastrados no central.
    async fn authorize_in(&self, store: Uuid) -> Caixa {
        let (id, secret) = admin::authorize_device(&self.central_db, self.tenant, store, "caixa")
            .await
            .unwrap();
        let username = format!("op-{}", Uuid::now_v7());
        let operator = admin::create_employee(
            &self.central_db,
            self.tenant,
            &username,
            "Operador de teste",
            TEST_PASSWORD,
            &[store],
        )
        .await
        .unwrap();
        Caixa {
            id,
            tenant: self.tenant,
            store,
            secret,
            operator,
            operator_username: username,
        }
    }

    /// Cria uma nova loja (e gateway) no mesmo tenant, para cenários de isolamento.
    async fn other_store_caixa(&self) -> Caixa {
        let other = admin::create_store(&self.central_db, self.tenant, "outra loja")
            .await
            .unwrap();
        self.authorize_in(other).await
    }

    /// Pull completo: caixas e funcionários.
    async fn sync(&self) -> Result<local_server::DeviceSyncReport, SyncError> {
        let report = sync_devices(&self.local).await?;
        sync_employees(&self.local).await?;
        Ok(report)
    }

    async fn central_count(&self, event_ids: &[Uuid]) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sync_events WHERE event_id = ANY($1)")
            .bind(event_ids)
            .fetch_one(&self.central_db)
            .await
            .unwrap()
    }

    async fn outbox_status(&self, event_id: Uuid) -> (String, Option<String>) {
        let row = sqlx::query("SELECT status, last_error FROM outbox WHERE event_id = ?")
            .bind(event_id.to_string())
            .fetch_one(&self.local_db)
            .await
            .unwrap();
        (row.get("status"), row.get("last_error"))
    }
}

/// Servidor local em HTTP simples, apenas para exercitar a API de caixa em teste.
async fn spawn_local_api(state: Arc<LocalState>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app: Router = local_router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    base
}

/// Envia um evento como o caixa faria: credencial de caixa e sessão do operador (quando existe).
async fn local_post_event(
    base: &str,
    db: &sqlx::SqlitePool,
    c: &Caixa,
    event: &sync_contract::SyncEvent,
) -> u16 {
    let session = local_server::login(db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
        .await
        .map(|ok| ok.token)
        .unwrap_or_default();
    reqwest::Client::new()
        .post(format!("{base}/api/v1/events"))
        .bearer_auth(&c.secret)
        .header(local_server::OPERATOR_SESSION_HEADER, session)
        .json(event)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

fn offline_state(w: &World) -> Arc<LocalState> {
    // Mesma réplica e mesma outbox, mas o central está inacessível.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("https://{}", listener.local_addr().unwrap());
    drop(listener);
    Arc::new(
        LocalState::new(
            w.local_db.clone(),
            dead,
            w.gateway_token.clone(),
            client_for(Some(&w.ca)).unwrap(),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn central_registration_syncs_to_local() {
    let w = world().await;
    let c = w.authorize().await;
    assert_eq!(
        device_status(&w.local_db, c.id).await.unwrap(),
        None,
        "antes do pull, o caixa é desconhecido"
    );

    let report = w.sync().await.unwrap();
    assert!(report.applied >= 1);
    assert_eq!(
        device_status(&w.local_db, c.id).await.unwrap().as_deref(),
        Some("active")
    );
}

#[tokio::test]
async fn authorized_caixa_enrolls_locally_only_after_sync() {
    let w = world().await;
    let base = spawn_local_api(w.local.clone()).await;
    let c = w.authorize().await;
    let event = signed_event(&c, 1);

    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &event).await,
        401,
        "sem réplica, o caixa não entra"
    );
    w.sync().await.unwrap();
    assert_eq!(local_post_event(&base, &w.local_db, &c, &event).await, 201);
}

#[tokio::test]
async fn unregistered_caixa_is_refused_locally() {
    let w = world().await;
    let base = spawn_local_api(w.local.clone()).await;
    // Nunca autorizado pelo central: mesmo com a réplica atualizada, não entra.
    let ghost = caixa(w.tenant, w.store);
    w.authorize().await;
    w.sync().await.unwrap();
    assert_eq!(
        local_post_event(&base, &w.local_db, &ghost, &signed_event(&ghost, 1)).await,
        401
    );
}

#[tokio::test]
async fn revocation_propagates_to_local() {
    let w = world().await;
    let base = spawn_local_api(w.local.clone()).await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &signed_event(&c, 1)).await,
        201
    );

    assert!(admin::revoke_device(&w.central_db, c.id).await.unwrap());
    w.sync().await.unwrap();
    assert_eq!(
        device_status(&w.local_db, c.id).await.unwrap().as_deref(),
        Some("revoked")
    );
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &signed_event(&c, 2)).await,
        401
    );
}

#[tokio::test]
async fn offline_operation_of_previously_authorized_caixas() {
    let w = world().await;
    let a = w.authorize().await;
    let b = w.authorize().await;
    w.sync().await.unwrap();

    // Central fora do ar: a réplica continua válida e os caixas operam.
    let offline = offline_state(&w);
    assert!(
        sync_devices(&offline).await.is_err(),
        "pull falha sem central"
    );
    assert_eq!(
        device_status(&w.local_db, a.id).await.unwrap().as_deref(),
        Some("active")
    );

    let base = spawn_local_api(offline.clone()).await;
    let ea = signed_event(&a, 1);
    let eb = signed_event(&b, 1);
    assert_eq!(local_post_event(&base, &w.local_db, &a, &ea).await, 201);
    assert_eq!(local_post_event(&base, &w.local_db, &b, &eb).await, 201);
    assert!(matches!(
        push_outbox(&offline).await,
        Err(PushError::Central(_))
    ));
    assert_eq!(w.outbox_status(ea.event_id).await.0, "pending");

    // Volta a conexão: os eventos feitos offline chegam ao central.
    push_outbox(&w.local).await.unwrap();
    assert_eq!(w.central_count(&[ea.event_id, eb.event_id]).await, 2);
    assert_eq!(w.outbox_status(ea.event_id).await.0, "synced");
}

#[tokio::test]
async fn multi_caixa_batch_is_accepted() {
    let w = world().await;
    let a = w.authorize().await;
    let b = w.authorize().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();

    let mut ids = vec![];
    for seq in 1..=2 {
        for device in [&a, &b, &c] {
            let e = signed_event(device, seq);
            ids.push(e.event_id);
            enqueue(&w.local_db, &e).await.unwrap();
        }
    }
    let response = push_outbox(&w.local).await.unwrap();
    assert_eq!(response.accepted.len(), 6);
    assert_eq!(w.central_count(&ids).await, 6);
    for id in ids {
        assert_eq!(w.outbox_status(id).await.0, "synced");
    }
}

#[tokio::test]
async fn concurrent_resend_is_deduplicated() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    let mut ids = vec![];
    for seq in 1..=4 {
        let e = signed_event(&c, seq);
        ids.push(e.event_id);
        enqueue(&w.local_db, &e).await.unwrap();
    }

    let local = w.local.clone();
    let mut tasks = vec![];
    for _ in 0..5 {
        let local = local.clone();
        tasks.push(tokio::spawn(async move { push_outbox(&local).await }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(
        w.central_count(&ids).await,
        4,
        "cada evento gravado uma única vez"
    );
    // Reenvio após sucesso: nada pendente, nenhum duplicado no central.
    let again = push_outbox(&w.local).await.unwrap();
    assert!(again.accepted.is_empty() && again.duplicates.is_empty());
}

#[tokio::test]
async fn tampered_event_is_rejected_centrally() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    // Entra na outbox sem passar pela API (ex.: alteração direta no arquivo local).
    let mut tampered = signed_event(&c, 1);
    tampered.payload = json!({"total_cents": 1, "currency": "BRL"});
    enqueue(&w.local_db, &tampered).await.unwrap();

    push_outbox(&w.local).await.unwrap();
    let (status, last_error) = w.outbox_status(tampered.event_id).await;
    assert_eq!(status, "rejected");
    assert!(last_error.unwrap().contains("BAD_SIGNATURE"));
    assert_eq!(w.central_count(&[tampered.event_id]).await, 0);
}

#[tokio::test]
async fn sequence_collision_is_rejected_centrally() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    let first = signed_event(&c, 1);
    enqueue(&w.local_db, &first).await.unwrap();
    push_outbox(&w.local).await.unwrap();

    // Outro evento, mesmo caixa e mesma sequência, enviado diretamente ao central.
    let second = signed_event(&c, 1);
    let request = PushRequest {
        protocol_version: PROTOCOL_VERSION,
        events: vec![second.clone()],
    };
    let response: PushResponse = w
        .http
        .post(format!("{}/api/v1/sync/push", w.central_base))
        .bearer_auth(&w.gateway_token)
        .json(&request)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response.rejected[0].code, "SEQUENCE_CONFLICT");
    assert_eq!(w.central_count(&[second.event_id]).await, 0);
    assert_eq!(w.central_count(&[first.event_id]).await, 1);
}

#[tokio::test]
async fn caixa_of_another_store_is_rejected() {
    let w = world().await;
    let mine = w.authorize().await;
    w.sync().await.unwrap();
    let outsider = w.other_store_caixa().await;

    // Evento do caixa da outra loja, injetado na outbox desta loja.
    let mut e = signed_event(&outsider, 1);
    e.store_id = w.store;
    let e = e.sign(&outsider.secret).unwrap();
    enqueue(&w.local_db, &e).await.unwrap();
    // Um evento legítimo na mesma fila não pode ser bloqueado pelo anterior.
    let good = signed_event(&mine, 1);
    enqueue(&w.local_db, &good).await.unwrap();

    push_outbox(&w.local).await.unwrap();
    assert_eq!(w.outbox_status(e.event_id).await.0, "rejected");
    assert_eq!(w.outbox_status(good.event_id).await.0, "synced");
    assert_eq!(w.central_count(&[e.event_id]).await, 0);
}

#[tokio::test]
async fn revoked_caixa_pending_events_do_not_block_the_queue() {
    let w = world().await;
    let a = w.authorize().await;
    let b = w.authorize().await;
    w.sync().await.unwrap();

    let pending_b = signed_event(&b, 1);
    let pending_a = signed_event(&a, 1);
    enqueue(&w.local_db, &pending_b).await.unwrap();
    enqueue(&w.local_db, &pending_a).await.unwrap();

    // B é revogado depois de gerar eventos pendentes.
    admin::revoke_device(&w.central_db, b.id).await.unwrap();
    push_outbox(&w.local).await.unwrap();

    assert_eq!(w.outbox_status(pending_b.event_id).await.0, "rejected");
    assert!(w
        .outbox_status(pending_b.event_id)
        .await
        .1
        .unwrap()
        .contains("DEVICE_REVOKED"));
    assert_eq!(w.outbox_status(pending_a.event_id).await.0, "synced");
}

#[tokio::test]
async fn recovery_after_connection_drop() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    let e = signed_event(&c, 1);
    enqueue(&w.local_db, &e).await.unwrap();

    let offline = offline_state(&w);
    assert!(push_outbox(&offline).await.is_err());
    assert!(push_outbox(&offline).await.is_err());
    let (status, _) = w.outbox_status(e.event_id).await;
    assert_eq!(
        status, "pending",
        "queda de conexão não perde nem sincroniza o evento"
    );

    push_outbox(&w.local).await.unwrap();
    assert_eq!(w.outbox_status(e.event_id).await.0, "synced");
    assert_eq!(w.central_count(&[e.event_id]).await, 1);
    let attempts: i64 = sqlx::query_scalar("SELECT attempts FROM outbox WHERE event_id = ?")
        .bind(e.event_id.to_string())
        .fetch_one(&w.local_db)
        .await
        .unwrap();
    assert_eq!(attempts, 2, "as falhas anteriores ficam registradas");
}

#[tokio::test]
async fn replica_refuses_device_from_another_store() {
    let w = world().await;
    let mine = w.authorize().await;
    apply_record(&w.local_db, &common::record(&mine, 1, DeviceStatus::Active))
        .await
        .unwrap();
    let foreign = w.other_store_caixa().await;
    let result = apply_record(
        &w.local_db,
        &common::record(&foreign, 2, DeviceStatus::Active),
    )
    .await;
    assert!(result.is_err(), "a réplica pertence a uma única loja");
    assert_eq!(device_status(&w.local_db, foreign.id).await.unwrap(), None);
}

#[tokio::test]
async fn rotation_reaches_the_replica_and_invalidates_the_old_token() {
    let w = world().await;
    let base = spawn_local_api(w.local.clone()).await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    let synced = signed_event(&c, 1);
    assert_eq!(local_post_event(&base, &w.local_db, &c, &synced).await, 201);
    push_outbox(&w.local).await.unwrap();

    let new_secret = admin::rotate_device(&w.central_db, c.id)
        .await
        .unwrap()
        .unwrap();
    let rotated = Caixa {
        secret: new_secret,
        ..c.clone()
    };
    // Antes do pull, a réplica ainda aceita a credencial antiga (limitação documentada).
    // Este evento fica pendente com a chave antiga e deve ser rejeitado explicitamente depois.
    let pending_old_key = signed_event(&c, 2);
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &pending_old_key).await,
        201
    );
    w.sync().await.unwrap();

    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &signed_event(&c, 3)).await,
        401,
        "token antigo invalidado"
    );
    assert_eq!(
        local_post_event(&base, &w.local_db, &rotated, &signed_event(&rotated, 3)).await,
        201
    );

    push_outbox(&w.local).await.unwrap();
    // Evento sincronizado antes da rotação continua sincronizado (idempotência preservada).
    assert_eq!(w.outbox_status(synced.event_id).await.0, "synced");
    // Evento assinado com a chave antiga e pendente: rejeitado com motivo, nunca descartado em silêncio.
    let (status, last_error) = w.outbox_status(pending_old_key.event_id).await;
    assert_eq!(status, "rejected");
    assert!(last_error.unwrap().contains("BAD_SIGNATURE"));
}

#[tokio::test]
async fn pending_events_signed_with_the_old_key_are_rejected_after_rotation() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    // Evento assinado antes da rotação, ainda não enviado. Este é o caso que o procedimento evita.
    let pending = signed_event(&c, 1);
    enqueue(&w.local_db, &pending).await.unwrap();

    admin::rotate_device(&w.central_db, c.id).await.unwrap();
    w.sync().await.unwrap();
    push_outbox(&w.local).await.unwrap();

    let (status, last_error) = w.outbox_status(pending.event_id).await;
    assert_eq!(
        status, "rejected",
        "rejeitado explicitamente, nunca descartado em silêncio"
    );
    assert!(last_error.unwrap().contains("BAD_SIGNATURE"));
}

#[tokio::test]
async fn employee_created_at_central_logs_in_locally_after_sync() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    // A partir daqui, o login não depende mais do central: funciona com a réplica.
    let ok = local_server::login(&w.local_db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
        .await
        .unwrap();
    assert_eq!(ok.employee_id, c.operator);
    assert_eq!(
        local_server::session_employee(&w.local_db, &ok.token, c.id)
            .await
            .unwrap(),
        Some(c.operator)
    );
}

#[tokio::test]
async fn employee_blocked_at_central_loses_local_access_after_sync() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    let session = local_server::login(&w.local_db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
        .await
        .unwrap()
        .token;

    admin::set_employee_blocked(&w.central_db, c.operator, true)
        .await
        .unwrap();
    // Antes do pull, a réplica ainda considera o operador ativo (limitação documentada).
    w.sync().await.unwrap();
    assert_eq!(
        local_server::session_employee(&w.local_db, &session, c.id)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        local_server::login(&w.local_db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
            .await
            .unwrap_err(),
        local_server::AuthError::Blocked
    );
}

#[tokio::test]
async fn offline_sale_by_operator_blocked_later_is_rejected_centrally_without_blocking_others() {
    let w = world().await;
    let a = w.authorize().await;
    let b = w.authorize().await;
    w.sync().await.unwrap();

    // Vendas feitas offline, antes do bloqueio.
    let sale_a = signed_event(&a, 1);
    let sale_b = signed_event(&b, 1);
    enqueue(&w.local_db, &sale_a).await.unwrap();
    enqueue(&w.local_db, &sale_b).await.unwrap();

    // O operador A é bloqueado no central enquanto a loja está sem conexão.
    admin::set_employee_blocked(&w.central_db, a.operator, true)
        .await
        .unwrap();
    w.sync().await.unwrap();
    push_outbox(&w.local).await.unwrap();

    assert_eq!(w.outbox_status(sale_a.event_id).await.0, "rejected");
    assert!(w
        .outbox_status(sale_a.event_id)
        .await
        .1
        .unwrap()
        .contains("OPERATOR_BLOCKED"));
    assert_eq!(w.outbox_status(sale_b.event_id).await.0, "synced");
    assert_eq!(w.central_count(&[sale_b.event_id]).await, 1);
}

#[tokio::test]
async fn password_change_at_central_reaches_the_replica() {
    let w = world().await;
    let c = w.authorize().await;
    w.sync().await.unwrap();

    admin::set_employee_password(&w.central_db, c.operator, "senha-nova-789")
        .await
        .unwrap();
    w.sync().await.unwrap();

    assert_eq!(
        local_server::login(&w.local_db, c.id, &c.operator_username, TEST_PASSWORD, 3600)
            .await
            .unwrap_err(),
        local_server::AuthError::InvalidCredentials
    );
    assert!(local_server::login(
        &w.local_db,
        c.id,
        &c.operator_username,
        "senha-nova-789",
        3600
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn batch_with_two_operators_on_two_caixas_is_accepted() {
    let w = world().await;
    let a = w.authorize().await;
    let b = w.authorize().await;
    w.sync().await.unwrap();

    let sale_a = signed_event(&a, 1);
    let sale_b = signed_event(&b, 1);
    enqueue(&w.local_db, &sale_a).await.unwrap();
    enqueue(&w.local_db, &sale_b).await.unwrap();
    let response = push_outbox(&w.local).await.unwrap();
    assert_eq!(response.accepted.len(), 2);
    assert_eq!(
        w.central_count(&[sale_a.event_id, sale_b.event_id]).await,
        2
    );
}

#[tokio::test]
async fn permission_revoked_at_central_stops_the_local_sale_after_sync() {
    let w = world().await;
    let base = spawn_local_api(w.local.clone()).await;
    let c = w.authorize().await;
    w.sync().await.unwrap();
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &signed_event(&c, 1)).await,
        201
    );

    // Central retira a permissão de vender por exceção individual.
    central_server::rbac::set_override(
        &w.central_db,
        c.operator,
        w.store,
        "sales.perform",
        Some("deny"),
        None,
    )
    .await
    .unwrap();
    w.sync().await.unwrap();
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &signed_event(&c, 2)).await,
        403
    );
}

#[tokio::test]
async fn discount_limit_changed_at_central_governs_the_local_sale() {
    let w = world().await;
    let base = spawn_local_api(w.local.clone()).await;
    let c = w.authorize().await;
    w.sync().await.unwrap();

    let discount_event = |seq: i64| {
        let mut e = signed_event(&c, seq);
        e.payload = json!({"total_cents": 2590, "currency": "BRL", "discount_bp": 300});
        e.sign(&c.secret).unwrap()
    };
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &discount_event(1)).await,
        201
    );

    // Central reduz o limite da função operador para 1% (100 bp): 3% passa a exigir autorização.
    let operator_role: uuid::Uuid =
        sqlx::query_scalar("SELECT role_id FROM roles WHERE tenant_id = $1 AND name = 'operador'")
            .bind(w.tenant)
            .fetch_one(&w.central_db)
            .await
            .unwrap();
    central_server::rbac::set_role_discount_limit(&w.central_db, operator_role, 100, None)
        .await
        .unwrap();
    w.sync().await.unwrap();
    assert_eq!(
        local_post_event(&base, &w.local_db, &c, &discount_event(2)).await,
        403
    );
}
