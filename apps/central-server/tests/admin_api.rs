//! API do painel administrativo contra PostgreSQL real, sobre HTTPS.
//! Requer DATABASE_URL apontando para um banco de teste.

use central_server::{
    admin, admin_api::with_admin_cors, admin_auth, build_router, migrate, AppState,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use transport::{client_trusting, create_store_pki, serve_tls};
use uuid::Uuid;

const PANEL_ORIGIN: &str = "https://painel.teste.local";
const PASSWORD: &str = "senha-do-admin-1";

struct Panel {
    base: String,
    db: PgPool,
    http: reqwest::Client,
    tenant: Uuid,
    store: Uuid,
    username: String,
}

async fn panel() -> Panel {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must point to a test PostgreSQL");
    let db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .unwrap();
    migrate(&db).await.unwrap();

    let pki = create_store_pki(&["127.0.0.1".to_string()]).unwrap();
    let app = with_admin_cors(build_router(AppState { db: db.clone() }), PANEL_ORIGIN).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_tls(
        app,
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let tenant = admin::create_tenant(&db, "empresa do painel")
        .await
        .unwrap();
    let store = admin::create_store(&db, tenant, "Loja Centro")
        .await
        .unwrap();
    let username = format!("admin-{}", Uuid::now_v7());
    admin_auth::create_admin(&db, tenant, &username, PASSWORD)
        .await
        .unwrap();
    admin::create_employee(
        &db,
        tenant,
        &format!("ana-{}", Uuid::now_v7()),
        "Ana",
        "senha-da-ana-1",
        &[store],
    )
    .await
    .unwrap();
    admin::authorize_device(&db, tenant, store, "caixa-01")
        .await
        .unwrap();
    admin::enroll_gateway(&db, tenant, store).await.unwrap();

    Panel {
        base,
        db,
        http: client_trusting(&pki.ca_cert_pem).unwrap(),
        tenant,
        store,
        username,
    }
}

async fn login(p: &Panel, username: &str, password: &str) -> (StatusCode, Value) {
    let response = p
        .http
        .post(format!("{}/api/v1/admin/login", p.base))
        .json(&json!({"username": username, "password": password}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn session(p: &Panel) -> String {
    let (status, body) = login(p, &p.username, PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    body["token"].as_str().unwrap().to_string()
}

async fn get(p: &Panel, token: &str, path: &str) -> (StatusCode, String) {
    let response = p
        .http
        .get(format!("{}/api/v1/admin{}", p.base, path))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.text().await.unwrap())
}

#[tokio::test]
async fn login_opens_a_session_and_me_reports_the_company() {
    let p = panel().await;
    let token = session(&p).await;
    let (status, body) = get(&p, &token, "/me").await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["tenant_id"], json!(p.tenant.to_string()));
}

#[tokio::test]
async fn wrong_password_and_unknown_user_get_the_same_refusal() {
    let p = panel().await;
    let (wrong, _) = login(&p, &p.username, "errada-123").await;
    let (unknown, _) = login(&p, &format!("ninguem-{}", Uuid::now_v7()), PASSWORD).await;
    assert_eq!(wrong, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn five_failures_lock_the_administrator() {
    let p = panel().await;
    for _ in 0..admin_auth::MAX_FAILURES {
        let _ = login(&p, &p.username, "errada-123").await;
    }
    let (status, _) = login(&p, &p.username, PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::LOCKED,
        "a senha certa também fica bloqueada durante a janela"
    );
}

#[tokio::test]
async fn protected_routes_require_a_valid_session() {
    let p = panel().await;
    let none = p
        .http
        .get(format!("{}/api/v1/admin/stores", p.base))
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);
    let (bogus, _) = get(&p, "token-inventado", "/stores").await;
    assert_eq!(bogus, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_ends_the_session() {
    let p = panel().await;
    let token = session(&p).await;
    let out = p
        .http
        .post(format!("{}/api/v1/admin/logout", p.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(out.status(), StatusCode::NO_CONTENT);
    assert_eq!(get(&p, &token, "/stores").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn expired_session_is_refused() {
    let p = panel().await;
    let token = session(&p).await;
    sqlx::query("UPDATE admin_sessions SET expires_at = now() - interval '1 minute'")
        .execute(&p.db)
        .await
        .unwrap();
    assert_eq!(get(&p, &token, "/stores").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn blocked_administrator_loses_access_and_sessions() {
    let p = panel().await;
    let token = session(&p).await;
    let admin_id: Uuid = sqlx::query_scalar("SELECT admin_id FROM admin_users WHERE username = $1")
        .bind(&p.username)
        .fetch_one(&p.db)
        .await
        .unwrap();
    admin_auth::set_admin_blocked(&p.db, admin_id, true)
        .await
        .unwrap();
    assert_eq!(get(&p, &token, "/stores").await.0, StatusCode::UNAUTHORIZED);
    let (status, _) = login(&p, &p.username, PASSWORD).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn stores_list_contains_only_the_own_company() {
    let p = panel().await;
    let other = admin::create_tenant(&p.db, "outra empresa").await.unwrap();
    admin::create_store(&p.db, other, "Loja alheia")
        .await
        .unwrap();
    let token = session(&p).await;
    let (status, body) = get(&p, &token, "/stores").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Loja Centro"));
    assert!(!body.contains("Loja alheia"));
}

#[tokio::test]
async fn foreign_store_is_not_found_on_every_store_route() {
    let p = panel().await;
    let other = admin::create_tenant(&p.db, "outra").await.unwrap();
    let foreign = admin::create_store(&p.db, other, "Loja de fora")
        .await
        .unwrap();
    let token = session(&p).await;
    for path in ["employees", "devices", "gateways", "sync"] {
        let (status, _) = get(&p, &token, &format!("/stores/{foreign}/{path}")).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{path} não pode revelar loja de outra empresa"
        );
    }
}

#[tokio::test]
async fn employees_show_roles_and_permissions_but_never_the_password_hash() {
    let p = panel().await;
    let token = session(&p).await;
    let (status, body) = get(&p, &token, &format!("/stores/{}/employees", p.store)).await;
    assert_eq!(status, StatusCode::OK);
    let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
    let ana = rows.iter().find(|r| r["display_name"] == "Ana").unwrap();
    assert!(ana["roles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "operador"));
    assert!(ana["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "sales.perform"));
    assert!(!body.contains("$argon2id$"), "hash de senha não sai da API");
}

#[tokio::test]
async fn devices_never_expose_credential_hashes() {
    let p = panel().await;
    let token = session(&p).await;
    let (status, body) = get(&p, &token, &format!("/stores/{}/devices", p.store)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("caixa-01"));
    assert!(!body.contains("token_hash"));
    assert!(!body.contains("public_key"));
}

#[tokio::test]
async fn gateways_and_sync_summary_are_available() {
    let p = panel().await;
    let token = session(&p).await;
    let (gw, body) = get(&p, &token, &format!("/stores/{}/gateways", p.store)).await;
    assert_eq!(gw, StatusCode::OK);
    assert!(body.contains("active"));
    assert!(!body.contains("token_hash"));
    let (status, sync) = get(&p, &token, &format!("/stores/{}/sync", p.store)).await;
    assert_eq!(status, StatusCode::OK);
    let summary: Value = serde_json::from_str(&sync).unwrap();
    assert_eq!(summary["active_devices"], json!(1));
    assert_eq!(summary["active_gateways"], json!(1));
    assert_eq!(summary["active_employees"], json!(1));
}

#[tokio::test]
async fn roles_list_includes_default_roles_with_their_limits() {
    let p = panel().await;
    let token = session(&p).await;
    let (status, body) = get(&p, &token, "/roles").await;
    assert_eq!(status, StatusCode::OK);
    let roles: Vec<Value> = serde_json::from_str(&body).unwrap();
    let operador = roles.iter().find(|r| r["name"] == "operador").unwrap();
    assert_eq!(operador["max_discount_bp"], json!(500));
    assert!(roles.iter().any(|r| r["name"] == "gerente"));
}

#[tokio::test]
async fn audit_is_scoped_and_limited() {
    let p = panel().await;
    admin::create_store(&p.db, p.tenant, "Loja para auditoria")
        .await
        .unwrap();
    central_server::rbac::create_role(
        &p.db,
        p.tenant,
        "funcao-do-painel",
        0,
        &["stock.view".to_string()],
        None,
    )
    .await
    .unwrap();
    let token = session(&p).await;
    let (status, body) = get(&p, &token, "/audit?limit=2").await;
    assert_eq!(status, StatusCode::OK);
    let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert!(rows.len() <= 2);
    assert!(rows.iter().all(|r| r["action"].is_string()));
}

#[tokio::test]
async fn cors_allows_only_the_configured_panel_origin() {
    let p = panel().await;
    let allowed = p
        .http
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/api/v1/admin/login", p.base),
        )
        .header("origin", PANEL_ORIGIN)
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(
        allowed
            .headers()
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap()),
        Some(PANEL_ORIGIN)
    );
    let foreign = p
        .http
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/api/v1/admin/login", p.base),
        )
        .header("origin", "https://atacante.exemplo")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    let value = foreign
        .headers()
        .get("access-control-allow-origin")
        .cloned();
    assert!(
        value.is_none(),
        "origem não autorizada recebeu liberação: {value:?} (status {})",
        foreign.status()
    );
}
