//! RBAC no central contra PostgreSQL real: funções, permissões efetivas, limites de desconto,
//! exceções, autorização especial, regras do ator e auditoria.
//! Requer DATABASE_URL apontando para um banco de teste.

use central_server::{admin, build_router, migrate, rbac, AppState};
use chrono::Utc;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use sync_contract::{EmployeesPage, PushRequest, PushResponse, SyncEvent, PROTOCOL_VERSION};
use transport::{client_trusting, create_store_pki, serve_tls};
use uuid::Uuid;

const PASSWORD: &str = "senha-de-teste-123";

struct Harness {
    url: String,
    db: PgPool,
    http: reqwest::Client,
    tenant: Uuid,
    store: Uuid,
    token: String,
}

#[derive(Clone)]
struct Caixa {
    id: Uuid,
    tenant: Uuid,
    store: Uuid,
    secret: String,
}

async fn harness() -> Harness {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must point to a test PostgreSQL");
    let db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .unwrap();
    migrate(&db).await.unwrap();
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
    let tenant = admin::create_tenant(&db, "rbac").await.unwrap();
    let store = admin::create_store(&db, tenant, "loja").await.unwrap();
    let (_gw, token) = admin::enroll_gateway(&db, tenant, store).await.unwrap();
    Harness {
        url,
        db,
        http: client_trusting(&pki.ca_cert_pem).unwrap(),
        tenant,
        store,
        token,
    }
}

async fn employee(h: &Harness, store: Uuid, name: &str) -> Uuid {
    admin::create_employee(
        &h.db,
        h.tenant,
        &format!("{name}-{}", Uuid::now_v7()),
        name,
        PASSWORD,
        &[store],
    )
    .await
    .unwrap()
}

async fn caixa(h: &Harness) -> Caixa {
    let (id, secret) = admin::authorize_device(&h.db, h.tenant, h.store, "caixa")
        .await
        .unwrap();
    Caixa {
        id,
        tenant: h.tenant,
        store: h.store,
        secret,
    }
}

fn event(
    c: &Caixa,
    seq: i64,
    event_type: &str,
    payload: Value,
    operator: Option<Uuid>,
) -> SyncEvent {
    let (aggregate, schema) = ("sale", 1);
    SyncEvent {
        event_id: Uuid::now_v7(),
        tenant_id: c.tenant,
        store_id: c.store,
        device_id: c.id,
        device_sequence: seq,
        event_type: event_type.into(),
        schema_version: schema,
        aggregate_type: aggregate.into(),
        aggregate_id: Uuid::now_v7(),
        occurred_at: Utc::now(),
        payload,
        operator_id: operator,
        signature: String::new(),
    }
    .sign(&c.secret)
    .unwrap()
}

fn sale(c: &Caixa, seq: i64, operator: Uuid, discount_bp: Option<i64>) -> SyncEvent {
    let mut payload = json!({"total_cents": 2590, "currency": "BRL"});
    if let Some(bp) = discount_bp {
        payload["discount_bp"] = json!(bp);
    }
    event(c, seq, "sale.completed", payload, Some(operator))
}

fn cancel(c: &Caixa, seq: i64, operator: Uuid, authorized_by: Option<Uuid>) -> SyncEvent {
    let mut payload = json!({"sale_id": Uuid::now_v7().to_string(), "reason": "cliente desistiu"});
    if let Some(a) = authorized_by {
        payload["authorized_by"] = json!(a.to_string());
    }
    event(c, seq, "sale.cancelled", payload, Some(operator))
}

async fn push(h: &Harness, events: Vec<SyncEvent>) -> PushResponse {
    let response = h
        .http
        .post(format!("{}/api/v1/sync/push", h.url))
        .bearer_auth(&h.token)
        .json(&PushRequest {
            protocol_version: PROTOCOL_VERSION,
            events,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn pull(h: &Harness) -> EmployeesPage {
    h.http
        .get(format!("{}/api/v1/gateway/employees?since=0", h.url))
        .bearer_auth(&h.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn access_of(h: &Harness, id: Uuid) -> (Vec<String>, i32) {
    let page = pull(h).await;
    let rec = page
        .employees
        .iter()
        .rev()
        .find(|e| e.employee_id == id)
        .unwrap();
    (rec.permissions.clone(), rec.discount_limit_bp)
}

async fn role(h: &Harness, name: &str) -> Uuid {
    sqlx::query_scalar("SELECT role_id FROM roles WHERE tenant_id = $1 AND name = $2")
        .bind(h.tenant)
        .bind(name)
        .fetch_one(&h.db)
        .await
        .unwrap()
}

fn perms(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[tokio::test]
async fn default_roles_are_seeded_for_each_company() {
    let h = harness().await;
    for name in ["operador", "supervisor", "gerente"] {
        let _ = role(&h, name).await;
    }
    let limit: i32 = sqlx::query_scalar(
        "SELECT max_discount_bp FROM roles WHERE tenant_id = $1 AND name = 'operador'",
    )
    .bind(h.tenant)
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(limit, 500);
}

#[tokio::test]
async fn new_employee_gets_operator_access_and_limit() {
    let h = harness().await;
    let ana = employee(&h, h.store, "ana").await;
    let (permissions, limit) = access_of(&h, ana).await;
    assert!(permissions.contains(&"sales.perform".to_string()));
    assert!(permissions.contains(&"discount.apply".to_string()));
    assert!(!permissions.contains(&"sales.cancel".to_string()));
    assert_eq!(limit, 500);
}

#[tokio::test]
async fn operator_cannot_cancel_a_sale() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op").await;
    let result = push(&h, vec![cancel(&c, 1, op, None)]).await;
    assert_eq!(result.rejected[0].code, "PERMISSION_DENIED");
}

#[tokio::test]
async fn supervisor_role_allows_cancellation() {
    let h = harness().await;
    let c = caixa(&h).await;
    let sup = employee(&h, h.store, "sup").await;
    rbac::assign_role(&h.db, sup, h.store, role(&h, "supervisor").await, None)
        .await
        .unwrap();
    let result = push(&h, vec![cancel(&c, 1, sup, None)]).await;
    assert_eq!(result.accepted.len(), 1);
}

#[tokio::test]
async fn discount_within_limit_is_allowed_and_above_limit_is_denied() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op").await;
    let within = sale(&c, 1, op, Some(400));
    let above = sale(&c, 2, op, Some(900));
    let result = push(&h, vec![within.clone(), above.clone()]).await;
    assert_eq!(result.accepted, vec![within.event_id]);
    assert_eq!(result.rejected[0].code, "PERMISSION_DENIED");
}

#[tokio::test]
async fn deny_override_beats_the_role() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op").await;
    rbac::set_override(&h.db, op, h.store, "sales.perform", Some("deny"), None)
        .await
        .unwrap();
    let result = push(&h, vec![sale(&c, 1, op, None)]).await;
    assert_eq!(result.rejected[0].code, "PERMISSION_DENIED");
    let (permissions, _) = access_of(&h, op).await;
    assert!(!permissions.contains(&"sales.perform".to_string()));
}

#[tokio::test]
async fn allow_override_grants_a_missing_permission() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op").await;
    rbac::set_override(&h.db, op, h.store, "sales.cancel", Some("allow"), None)
        .await
        .unwrap();
    let result = push(&h, vec![cancel(&c, 1, op, None)]).await;
    assert_eq!(result.accepted.len(), 1);
}

#[tokio::test]
async fn custom_role_grants_exactly_its_permissions() {
    let h = harness().await;
    let caixa_role = rbac::create_role(
        &h.db,
        h.tenant,
        "caixa-chefe",
        0,
        &perms(&["sales.perform", "cash.open"]),
        None,
    )
    .await
    .unwrap();
    let op = employee(&h, h.store, "chefe").await;
    rbac::assign_role(&h.db, op, h.store, caixa_role, None)
        .await
        .unwrap();
    let (permissions, limit) = access_of(&h, op).await;
    assert!(permissions.contains(&"cash.open".to_string()));
    assert!(permissions.contains(&"sales.perform".to_string()));
    // O operador padrão continua atribuído: suas permissões e o limite máximo permanecem.
    assert!(permissions.contains(&"discount.apply".to_string()));
    assert_eq!(
        limit, 500,
        "operador continua atribuído: limite máximo entre funções"
    );
    rbac::unassign_role(&h.db, op, h.store, role(&h, "operador").await, None)
        .await
        .unwrap();
    let (after, limit_after) = access_of(&h, op).await;
    assert!(!after.contains(&"discount.apply".to_string()));
    assert_eq!(limit_after, 0);
}

#[tokio::test]
async fn role_change_reaches_every_employee_on_the_next_pull() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op").await;
    let before = pull(&h).await.cursor;
    let operator = role(&h, "operador").await;
    rbac::set_role_permissions(
        &h.db,
        operator,
        &perms(&["sales.view_history", "stock.view"]),
        None,
    )
    .await
    .unwrap();
    let after = h
        .http
        .get(format!("{}/api/v1/gateway/employees?since={before}", h.url))
        .bearer_auth(&h.token)
        .send()
        .await
        .unwrap()
        .json::<EmployeesPage>()
        .await
        .unwrap();
    let rec = after
        .employees
        .iter()
        .find(|e| e.employee_id == op)
        .expect("alteração chega");
    assert!(!rec.permissions.contains(&"sales.perform".to_string()));
    let result = push(&h, vec![sale(&c, 1, op, None)]).await;
    assert_eq!(result.rejected[0].code, "PERMISSION_DENIED");
}

#[tokio::test]
async fn permissions_are_scoped_per_store() {
    let h = harness().await;
    let store_b = admin::create_store(&h.db, h.tenant, "loja B")
        .await
        .unwrap();
    let (_gw_b, token_b) = admin::enroll_gateway(&h.db, h.tenant, store_b)
        .await
        .unwrap();
    let ana = admin::create_employee(
        &h.db,
        h.tenant,
        "ana-multi",
        "Ana",
        PASSWORD,
        &[h.store, store_b],
    )
    .await
    .unwrap();
    rbac::assign_role(&h.db, ana, store_b, role(&h, "supervisor").await, None)
        .await
        .unwrap();

    // Cada gateway só enxerga a própria loja: a mesma pessoa tem acessos diferentes em cada uma.
    let page_a = pull(&h).await;
    let in_a = page_a
        .employees
        .iter()
        .find(|e| e.employee_id == ana)
        .unwrap();
    assert_eq!(in_a.store_id, h.store);
    assert!(!in_a.permissions.contains(&"sales.cancel".to_string()));

    let page_b: EmployeesPage = h
        .http
        .get(format!("{}/api/v1/gateway/employees?since=0", h.url))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let in_b = page_b
        .employees
        .iter()
        .find(|e| e.employee_id == ana)
        .unwrap();
    assert_eq!(in_b.store_id, store_b);
    assert!(in_b.permissions.contains(&"sales.cancel".to_string()));
}

#[tokio::test]
async fn actor_without_permission_management_cannot_change_roles() {
    let h = harness().await;
    let op = employee(&h, h.store, "sem-poder").await;
    let target = employee(&h, h.store, "alvo").await;
    let result = rbac::assign_role(
        &h.db,
        target,
        h.store,
        role(&h, "supervisor").await,
        Some(op),
    )
    .await;
    assert!(matches!(result, Err(admin::AdminError::Forbidden(_))));
}

#[tokio::test]
async fn actor_cannot_change_its_own_access() {
    let h = harness().await;
    let gerente = employee(&h, h.store, "gerente-x").await;
    rbac::assign_role(&h.db, gerente, h.store, role(&h, "gerente").await, None)
        .await
        .unwrap();
    let result = rbac::assign_role(
        &h.db,
        gerente,
        h.store,
        role(&h, "supervisor").await,
        Some(gerente),
    )
    .await;
    assert!(matches!(result, Err(admin::AdminError::Forbidden(_))));
    let result = rbac::set_override(
        &h.db,
        gerente,
        h.store,
        "cash.open",
        Some("deny"),
        Some(gerente),
    )
    .await;
    assert!(matches!(result, Err(admin::AdminError::Forbidden(_))));
}

#[tokio::test]
async fn actor_cannot_grant_permissions_it_does_not_hold() {
    let h = harness().await;
    // Gestor de acesso que só tem gestão de permissões e vendas, sem caixa nem estoque.
    let limited_role = rbac::create_role(
        &h.db,
        h.tenant,
        "gestor-limitado",
        0,
        &perms(&["employees.permissions", "sales.perform"]),
        None,
    )
    .await
    .unwrap();
    let gestor = employee(&h, h.store, "gestor").await;
    // Remove a função padrão de operador (concede cash.open) para o ator não possuir essa permissão.
    rbac::unassign_role(&h.db, gestor, h.store, role(&h, "operador").await, None)
        .await
        .unwrap();
    rbac::assign_role(&h.db, gestor, h.store, limited_role, None)
        .await
        .unwrap();
    let target = employee(&h, h.store, "alvo2").await;
    let result = rbac::set_override(
        &h.db,
        target,
        h.store,
        "cash.open",
        Some("allow"),
        Some(gestor),
    )
    .await;
    assert!(matches!(result, Err(admin::AdminError::Forbidden(_))));
    // Conceder o que possui é permitido.
    let ok = rbac::set_override(
        &h.db,
        target,
        h.store,
        "sales.cancel",
        Some("deny"),
        Some(gestor),
    )
    .await;
    assert!(ok.is_ok());
}

#[tokio::test]
async fn actor_cannot_create_a_role_with_permissions_it_lacks() {
    let h = harness().await;
    let limited = rbac::create_role(
        &h.db,
        h.tenant,
        "gestor-b",
        0,
        &perms(&["employees.permissions"]),
        None,
    )
    .await
    .unwrap();
    let gestor = employee(&h, h.store, "gestor-b-user").await;
    rbac::assign_role(&h.db, gestor, h.store, limited, None)
        .await
        .unwrap();
    let result = rbac::create_role(
        &h.db,
        h.tenant,
        "pode-tudo",
        10000,
        &perms(&["reports.finance"]),
        Some(gestor),
    )
    .await;
    assert!(matches!(result, Err(admin::AdminError::Forbidden(_))));
}

#[tokio::test]
async fn gerente_can_grant_within_its_permissions_and_it_is_audited() {
    let h = harness().await;
    let gerente = employee(&h, h.store, "gerente-ok").await;
    rbac::assign_role(&h.db, gerente, h.store, role(&h, "gerente").await, None)
        .await
        .unwrap();
    let target = employee(&h, h.store, "alvo3").await;
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM rbac_audit WHERE tenant_id = $1")
        .bind(h.tenant)
        .fetch_one(&h.db)
        .await
        .unwrap();
    rbac::assign_role(
        &h.db,
        target,
        h.store,
        role(&h, "supervisor").await,
        Some(gerente),
    )
    .await
    .unwrap();
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM rbac_audit WHERE tenant_id = $1")
        .bind(h.tenant)
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert!(after > before);
    let actor: String = sqlx::query_scalar(
        "SELECT actor FROM rbac_audit WHERE tenant_id = $1 AND action = 'employee.role.assign' ORDER BY id DESC LIMIT 1",
    )
    .bind(h.tenant)
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(actor, gerente.to_string());
}

#[tokio::test]
async fn audit_log_cannot_be_altered() {
    let h = harness().await;
    rbac::create_role(
        &h.db,
        h.tenant,
        "para-auditar",
        0,
        &perms(&["stock.view"]),
        None,
    )
    .await
    .unwrap();
    let update = sqlx::query("UPDATE rbac_audit SET detail = 'x' WHERE tenant_id = $1")
        .bind(h.tenant)
        .execute(&h.db)
        .await;
    assert!(update.is_err(), "rbac_audit é somente inserção");
    let delete = sqlx::query("DELETE FROM rbac_audit WHERE tenant_id = $1")
        .bind(h.tenant)
        .execute(&h.db)
        .await;
    assert!(delete.is_err());
}

#[tokio::test]
async fn role_in_use_cannot_be_deleted_but_unused_can() {
    let h = harness().await;
    let temp = rbac::create_role(
        &h.db,
        h.tenant,
        "temporaria",
        0,
        &perms(&["stock.view"]),
        None,
    )
    .await
    .unwrap();
    let op = employee(&h, h.store, "usa-temp").await;
    rbac::assign_role(&h.db, op, h.store, temp, None)
        .await
        .unwrap();
    assert!(matches!(
        rbac::delete_role(&h.db, temp, None).await,
        Err(admin::AdminError::Invalid(_))
    ));
    rbac::unassign_role(&h.db, op, h.store, temp, None)
        .await
        .unwrap();
    assert!(rbac::delete_role(&h.db, temp, None).await.unwrap());
}

#[tokio::test]
async fn unknown_permission_and_invalid_limit_are_rejected() {
    let h = harness().await;
    assert!(matches!(
        rbac::create_role(&h.db, h.tenant, "x", 0, &perms(&["sales.magic"]), None).await,
        Err(admin::AdminError::Invalid(_))
    ));
    assert!(matches!(
        rbac::create_role(&h.db, h.tenant, "y", 20000, &perms(&["stock.view"]), None).await,
        Err(admin::AdminError::Invalid(_))
    ));
}

#[tokio::test]
async fn discount_limit_change_reaches_the_replica() {
    let h = harness().await;
    let op = employee(&h, h.store, "limite").await;
    assert_eq!(access_of(&h, op).await.1, 500);
    rbac::set_role_discount_limit(&h.db, role(&h, "operador").await, 1000, None)
        .await
        .unwrap();
    assert_eq!(access_of(&h, op).await.1, 1000);
}

#[tokio::test]
async fn authorized_cancellation_by_a_supervisor_is_accepted() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "caixa-do-dia").await;
    let sup = employee(&h, h.store, "supervisor-do-dia").await;
    rbac::assign_role(&h.db, sup, h.store, role(&h, "supervisor").await, None)
        .await
        .unwrap();
    let result = push(&h, vec![cancel(&c, 1, op, Some(sup))]).await;
    assert_eq!(result.accepted.len(), 1);
}

#[tokio::test]
async fn authorization_by_someone_without_the_permission_is_denied() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op-a").await;
    let other_op = employee(&h, h.store, "op-b").await;
    let result = push(&h, vec![cancel(&c, 1, op, Some(other_op))]).await;
    assert_eq!(result.rejected[0].code, "PERMISSION_DENIED");
}

#[tokio::test]
async fn authorization_by_a_blocked_supervisor_is_denied() {
    let h = harness().await;
    let c = caixa(&h).await;
    let op = employee(&h, h.store, "op-c").await;
    let sup = employee(&h, h.store, "sup-bloq").await;
    rbac::assign_role(&h.db, sup, h.store, role(&h, "supervisor").await, None)
        .await
        .unwrap();
    admin::set_employee_blocked(&h.db, sup, true).await.unwrap();
    let result = push(&h, vec![cancel(&c, 1, op, Some(sup))]).await;
    assert_eq!(result.rejected[0].code, "PERMISSION_DENIED");
}

#[tokio::test]
async fn registry_rules_for_cancellation_and_discount_payload() {
    let h = harness().await;
    let c = caixa(&h).await;
    let sup = employee(&h, h.store, "sup-reg").await;
    rbac::assign_role(&h.db, sup, h.store, role(&h, "supervisor").await, None)
        .await
        .unwrap();

    let no_reason = event(
        &c,
        1,
        "sale.cancelled",
        json!({"sale_id": Uuid::now_v7().to_string()}),
        Some(sup),
    );
    let bad_discount = event(
        &c,
        2,
        "sale.completed",
        json!({"total_cents": 1, "currency": "BRL", "discount_bp": 20000}),
        Some(sup),
    );
    let result = push(&h, vec![no_reason, bad_discount]).await;
    assert_eq!(result.rejected[0].code, "INVALID_PAYLOAD");
    assert_eq!(result.rejected[1].code, "INVALID_PAYLOAD");
}
