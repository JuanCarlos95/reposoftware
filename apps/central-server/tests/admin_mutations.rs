//! Operações de alteração do painel contra PostgreSQL real, sobre HTTPS.
//! Requer DATABASE_URL apontando para um banco de teste.

use central_server::{
    admin, admin_api::with_admin_cors, admin_auth, build_router, migrate, rbac, AppState,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use transport::{client_trusting, create_store_pki, serve_tls};
use uuid::Uuid;

const PASSWORD: &str = "senha-do-admin-1";

struct Panel {
    base: String,
    db: PgPool,
    http: reqwest::Client,
    tenant: Uuid,
    admin_id: Uuid,
    store: Uuid,
    token: String,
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
    let app = with_admin_cors(
        build_router(AppState { db: db.clone() }),
        "https://painel.teste.local",
    )
    .unwrap();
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
    let admin_id = admin_auth::create_admin(&db, tenant, &username, PASSWORD)
        .await
        .unwrap();
    let http = client_trusting(&pki.ca_cert_pem).unwrap();
    let login: Value = http
        .post(format!("{base}/api/v1/admin/login"))
        .json(&json!({"username": username, "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    Panel {
        base,
        db,
        http,
        tenant,
        admin_id,
        store,
        token: login["token"].as_str().unwrap().to_string(),
    }
}

async fn call(p: &Panel, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let url = format!("{}/api/v1/admin{}", p.base, path);
    let request = match method {
        "POST" => p.http.post(url).json(&body),
        _ => p.http.get(url),
    };
    let response = request.bearer_auth(&p.token).send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn employee(p: &Panel, name: &str) -> Uuid {
    let (status, body) = call(
        p,
        "POST",
        &format!("/stores/{}/employees", p.store),
        json!({"username": format!("{name}-{}", Uuid::now_v7()), "display_name": name, "password": "senha-de-teste-1"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["employee_id"].as_str().unwrap().parse().unwrap()
}

async fn audit_actions(p: &Panel, target: Uuid) -> Vec<(String, String)> {
    sqlx::query_as("SELECT action, actor FROM rbac_audit WHERE target = $1 ORDER BY id")
        .bind(target.to_string())
        .fetch_all(&p.db)
        .await
        .unwrap()
}

async fn role_id(p: &Panel, name: &str) -> Uuid {
    sqlx::query_scalar("SELECT role_id FROM roles WHERE tenant_id = $1 AND name = $2")
        .bind(p.tenant)
        .bind(name)
        .fetch_one(&p.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn panel_creates_a_store_and_an_employee_with_audit() {
    let p = panel().await;
    let (status, body) = call(&p, "POST", "/stores", json!({"name": "Loja Sul"})).await;
    assert_eq!(status, StatusCode::CREATED);
    let store: Uuid = body["store_id"].as_str().unwrap().parse().unwrap();
    let actions = audit_actions(&p, store).await;
    assert_eq!(actions[0].0, "store.create");
    assert_eq!(actions[0].1, format!("panel:{}", p.admin_id));

    let ana = employee(&p, "Ana").await;
    let actions = audit_actions(&p, ana).await;
    assert_eq!(actions[0].0, "employee.create");
    assert!(actions[0].1.starts_with("panel:"));
}

#[tokio::test]
async fn employee_input_is_validated() {
    let p = panel().await;
    let (short_pw, _) = call(
        &p,
        "POST",
        &format!("/stores/{}/employees", p.store),
        json!({"username": "ok-user", "display_name": "Ana", "password": "123"}),
    )
    .await;
    assert_eq!(short_pw, StatusCode::BAD_REQUEST);
    let (short_name, _) = call(
        &p,
        "POST",
        &format!("/stores/{}/employees", p.store),
        json!({"username": "ab", "display_name": "Ana", "password": "senha-valida-1"}),
    )
    .await;
    assert_eq!(short_name, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn block_unblock_rename_and_password_change_are_applied_and_audited() {
    let p = panel().await;
    let ana = employee(&p, "Ana").await;

    let (blocked, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/blocked"),
        json!({"blocked": true}),
    )
    .await;
    assert_eq!(blocked, StatusCode::NO_CONTENT);
    let status: String = sqlx::query_scalar("SELECT status FROM employees WHERE employee_id = $1")
        .bind(ana)
        .fetch_one(&p.db)
        .await
        .unwrap();
    assert_eq!(status, "blocked");

    let (renamed, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/name"),
        json!({"name": "Ana Paula"}),
    )
    .await;
    assert_eq!(renamed, StatusCode::NO_CONTENT);

    let (pw, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/password"),
        json!({"password": "nova-senha-ana"}),
    )
    .await;
    assert_eq!(pw, StatusCode::NO_CONTENT);
    let hash: String =
        sqlx::query_scalar("SELECT password_hash FROM employees WHERE employee_id = $1")
            .bind(ana)
            .fetch_one(&p.db)
            .await
            .unwrap();
    assert!(sync_contract::verify_password(&hash, "nova-senha-ana"));

    let actions: Vec<String> = audit_actions(&p, ana)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(actions.contains(&"employee.block".to_string()));
    assert!(actions.contains(&"employee.rename".to_string()));
    assert!(actions.contains(&"employee.password".to_string()));

    // A senha nunca aparece na auditoria.
    let details: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM rbac_audit WHERE target = $1")
            .bind(ana.to_string())
            .fetch_all(&p.db)
            .await
            .unwrap();
    assert!(details.iter().all(|d| !d.contains("nova-senha-ana")));
}

#[tokio::test]
async fn unassigning_an_employee_removes_the_store_access() {
    let p = panel().await;
    let ana = employee(&p, "Ana").await;
    let (status, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/assignment"),
        json!({"store": p.store, "active": false}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let assignment: String = sqlx::query_scalar(
        "SELECT status FROM employee_store_assignments WHERE employee_id = $1 AND store_id = $2",
    )
    .bind(ana)
    .bind(p.store)
    .fetch_one(&p.db)
    .await
    .unwrap();
    assert_eq!(assignment, "removed");
}

#[tokio::test]
async fn role_assignment_and_override_go_through_the_access_rules_as_the_panel() {
    let p = panel().await;
    let ana = employee(&p, "Ana").await;
    let supervisor = role_id(&p, "supervisor").await;
    let (assign, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/roles"),
        json!({"store": p.store, "role_id": supervisor, "assign": true}),
    )
    .await;
    assert_eq!(assign, StatusCode::NO_CONTENT);
    let perms: Vec<String> = sqlx::query_scalar(
        "SELECT unnest(permissions) FROM employee_store_assignments WHERE employee_id = $1 AND store_id = $2",
    )
    .bind(ana)
    .bind(p.store)
    .fetch_all(&p.db)
    .await
    .unwrap();
    assert!(perms.contains(&"sales.cancel".to_string()));

    let (deny, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/overrides"),
        json!({"store": p.store, "permission": "sales.cancel", "effect": "deny"}),
    )
    .await;
    assert_eq!(deny, StatusCode::NO_CONTENT);
    let perms: Vec<String> = sqlx::query_scalar(
        "SELECT unnest(permissions) FROM employee_store_assignments WHERE employee_id = $1 AND store_id = $2",
    )
    .bind(ana)
    .bind(p.store)
    .fetch_all(&p.db)
    .await
    .unwrap();
    assert!(
        !perms.contains(&"sales.cancel".to_string()),
        "negação vence a função"
    );

    let (bad, _) = call(
        &p,
        "POST",
        &format!("/employees/{ana}/overrides"),
        json!({"store": p.store, "permission": "sales.cancel", "effect": "talvez"}),
    )
    .await;
    assert_eq!(bad, StatusCode::BAD_REQUEST);

    let actions: Vec<String> = audit_actions(&p, ana)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(actions.contains(&"employee.role.assign".to_string()));
    assert!(actions.contains(&"employee.override".to_string()));
}

#[tokio::test]
async fn device_credential_is_shown_once_and_never_stored_in_clear() {
    let p = panel().await;
    let (status, body) = call(
        &p,
        "POST",
        &format!("/stores/{}/devices", p.store),
        json!({"label": "caixa-07"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let device: Uuid = body["device_id"].as_str().unwrap().parse().unwrap();
    let credential = body["credential"].as_str().unwrap().to_string();
    assert_eq!(credential.len(), 64);

    let stored: String =
        sqlx::query_scalar("SELECT token_hash FROM store_devices WHERE device_id = $1")
            .bind(device)
            .fetch_one(&p.db)
            .await
            .unwrap();
    assert_eq!(stored, sync_contract::token_hash(&credential));
    assert_ne!(stored, credential);

    let details: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM rbac_audit WHERE target = $1")
            .bind(device.to_string())
            .fetch_all(&p.db)
            .await
            .unwrap();
    assert!(details.iter().all(|d| !d.contains(&credential)));
}

#[tokio::test]
async fn revoking_twice_is_a_conflict_and_rotation_replaces_the_credential() {
    let p = panel().await;
    let (_, body) = call(
        &p,
        "POST",
        &format!("/stores/{}/devices", p.store),
        json!({"label": "caixa-08"}),
    )
    .await;
    let device = body["device_id"].as_str().unwrap().to_string();
    let first = body["credential"].as_str().unwrap().to_string();

    let (rotated, rot) = call(&p, "POST", &format!("/devices/{device}/rotate"), json!({})).await;
    assert_eq!(rotated, StatusCode::OK);
    assert_ne!(rot["credential"].as_str().unwrap(), first);

    let (revoked, _) = call(&p, "POST", &format!("/devices/{device}/revoke"), json!({})).await;
    assert_eq!(revoked, StatusCode::NO_CONTENT);
    let (again, _) = call(&p, "POST", &format!("/devices/{device}/revoke"), json!({})).await;
    assert_eq!(again, StatusCode::CONFLICT);
    let (rotate_revoked, _) =
        call(&p, "POST", &format!("/devices/{device}/rotate"), json!({})).await;
    assert_eq!(rotate_revoked, StatusCode::CONFLICT);
}

#[tokio::test]
async fn gateway_is_enrolled_once_shown_and_revoked() {
    let p = panel().await;
    let (status, body) = call(
        &p,
        "POST",
        &format!("/stores/{}/gateways", p.store),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gateway = body["gateway_id"].as_str().unwrap().to_string();
    let token = body["token"].as_str().unwrap().to_string();
    let stored: String =
        sqlx::query_scalar("SELECT token_hash FROM store_gateways WHERE gateway_id = $1")
            .bind(gateway.parse::<Uuid>().unwrap())
            .fetch_one(&p.db)
            .await
            .unwrap();
    assert_eq!(stored, sync_contract::token_hash(&token));

    let (revoked, _) = call(
        &p,
        "POST",
        &format!("/gateways/{gateway}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoked, StatusCode::NO_CONTENT);
    let (again, _) = call(
        &p,
        "POST",
        &format!("/gateways/{gateway}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(again, StatusCode::CONFLICT);
}

#[tokio::test]
async fn roles_are_created_edited_and_deleted_from_the_panel() {
    let p = panel().await;
    let (status, body) = call(
        &p,
        "POST",
        "/roles",
        json!({"name": "caixa-chefe", "max_discount_bp": 300, "permissions": ["sales.perform", "cash.open"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let role = body["role_id"].as_str().unwrap().to_string();

    let (edited, _) = call(
        &p,
        "POST",
        &format!("/roles/{role}/permissions"),
        json!({"permissions": ["sales.perform"]}),
    )
    .await;
    assert_eq!(edited, StatusCode::NO_CONTENT);
    let (limited, _) = call(
        &p,
        "POST",
        &format!("/roles/{role}/limit"),
        json!({"max_discount_bp": 100}),
    )
    .await;
    assert_eq!(limited, StatusCode::NO_CONTENT);
    let (deleted, _) = call(&p, "POST", &format!("/roles/{role}/delete"), json!({})).await;
    assert_eq!(deleted, StatusCode::NO_CONTENT);

    let (unknown, _) = call(
        &p,
        "POST",
        "/roles",
        json!({"name": "estranha", "max_discount_bp": 0, "permissions": ["teletransporte"]}),
    )
    .await;
    assert_eq!(unknown, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn panel_cannot_touch_another_company() {
    let p = panel().await;
    let other = admin::create_tenant(&p.db, "alheia").await.unwrap();
    let foreign_store = admin::create_store(&p.db, other, "Loja alheia")
        .await
        .unwrap();
    let foreign = admin::create_employee(
        &p.db,
        other,
        &format!("x-{}", Uuid::now_v7()),
        "X",
        "senha-alheia-1",
        &[foreign_store],
    )
    .await
    .unwrap();
    let (dev, _) = admin::authorize_device(&p.db, other, foreign_store, "caixa alheio")
        .await
        .unwrap();
    let (gw, _) = admin::enroll_gateway(&p.db, other, foreign_store)
        .await
        .unwrap();
    let foreign_role = rbac::create_role(
        &p.db,
        other,
        "funcao alheia",
        0,
        &["stock.view".to_string()],
        None,
    )
    .await
    .unwrap();

    let (create_in_store, _) = call(
        &p,
        "POST",
        &format!("/stores/{foreign_store}/employees"),
        json!({"username": "intruso1", "display_name": "Intruso", "password": "senha-valida-1"}),
    )
    .await;
    assert_eq!(create_in_store, StatusCode::NOT_FOUND);
    let (block, _) = call(
        &p,
        "POST",
        &format!("/employees/{foreign}/blocked"),
        json!({"blocked": true}),
    )
    .await;
    assert_eq!(block, StatusCode::NOT_FOUND);
    let (rename, _) = call(
        &p,
        "POST",
        &format!("/employees/{foreign}/name"),
        json!({"name": "Nome novo"}),
    )
    .await;
    assert_eq!(rename, StatusCode::NOT_FOUND);
    let (revoke_dev, _) = call(&p, "POST", &format!("/devices/{dev}/revoke"), json!({})).await;
    assert_eq!(revoke_dev, StatusCode::NOT_FOUND);
    let (rotate_dev, _) = call(&p, "POST", &format!("/devices/{dev}/rotate"), json!({})).await;
    assert_eq!(rotate_dev, StatusCode::NOT_FOUND);
    let (revoke_gw, _) = call(&p, "POST", &format!("/gateways/{gw}/revoke"), json!({})).await;
    assert_eq!(revoke_gw, StatusCode::NOT_FOUND);
    let (role_edit, _) = call(
        &p,
        "POST",
        &format!("/roles/{foreign_role}/limit"),
        json!({"max_discount_bp": 10000}),
    )
    .await;
    assert_eq!(role_edit, StatusCode::NOT_FOUND);
    let (device_in_store, _) = call(
        &p,
        "POST",
        &format!("/stores/{foreign_store}/devices"),
        json!({"label": "intruso"}),
    )
    .await;
    assert_eq!(device_in_store, StatusCode::NOT_FOUND);
    let (assign_foreign_role, _) = call(
        &p,
        "POST",
        &format!("/employees/{}/roles", p.admin_id),
        json!({"store": p.store, "role_id": foreign_role, "assign": true}),
    )
    .await;
    assert_eq!(assign_foreign_role, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mutations_require_a_session() {
    let p = panel().await;
    let response = p
        .http
        .post(format!("{}/api/v1/admin/stores", p.base))
        .json(&json!({"name": "Sem sessão"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
