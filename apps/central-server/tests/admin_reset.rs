//! Redefinição de senha de administrador: troca do hash, revogação de sessões e limpeza de bloqueios,
//! tudo em uma transação. Requer DATABASE_URL apontando para um banco de teste.

use central_server::{
    admin,
    admin_auth::{self, AdminAuthError},
    migrate,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

const OLD: &str = "senha-antiga-1";
const NEW: &str = "senha-nova-22";

async fn db() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must point to a test PostgreSQL");
    let db = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .unwrap();
    migrate(&db).await.unwrap();
    db
}

/// Administrador novo, com nome único por teste (o contador de bloqueio é por nome).
async fn admin_user(db: &PgPool) -> String {
    let tenant = admin::create_tenant(db, "reset").await.unwrap();
    let name = format!("reset-{}", Uuid::now_v7().simple());
    admin_auth::create_admin(db, tenant, &name, OLD)
        .await
        .unwrap();
    name
}

async fn lock(db: &PgPool, name: &str) {
    for _ in 0..admin_auth::MAX_FAILURES {
        let _ = admin_auth::login(db, name, "errada-123").await;
    }
    assert_eq!(
        admin_auth::login(db, name, OLD).await.unwrap_err(),
        AdminAuthError::Locked
    );
}

#[tokio::test]
async fn reset_replaces_the_password() {
    let db = db().await;
    let name = admin_user(&db).await;
    assert!(admin_auth::login(&db, &name, OLD).await.is_ok());

    assert!(admin_auth::reset_admin_password(&db, &name, NEW)
        .await
        .unwrap());

    assert_eq!(
        admin_auth::login(&db, &name, OLD).await.unwrap_err(),
        AdminAuthError::InvalidCredentials
    );
    assert!(admin_auth::login(&db, &name, NEW).await.is_ok());
}

#[tokio::test]
async fn reset_revokes_every_existing_session() {
    let db = db().await;
    let name = admin_user(&db).await;
    let first = admin_auth::login(&db, &name, OLD).await.unwrap().token;
    let second = admin_auth::login(&db, &name, OLD).await.unwrap().token;
    assert!(admin_auth::authenticate(&db, &first)
        .await
        .unwrap()
        .is_some());

    admin_auth::reset_admin_password(&db, &name, NEW)
        .await
        .unwrap();

    assert!(admin_auth::authenticate(&db, &first)
        .await
        .unwrap()
        .is_none());
    assert!(admin_auth::authenticate(&db, &second)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn reset_clears_a_previous_lockout_in_the_same_operation() {
    let db = db().await;
    let name = admin_user(&db).await;
    lock(&db, &name).await;

    admin_auth::reset_admin_password(&db, &name, NEW)
        .await
        .unwrap();

    // Sem o DELETE em admin_login_attempts, a conta continuaria bloqueada até o prazo.
    assert!(admin_auth::login(&db, &name, NEW).await.is_ok());
    let leftover: i64 =
        sqlx::query_scalar("SELECT count(*) FROM admin_login_attempts WHERE username = $1")
            .bind(&name)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(leftover, 0);
}

#[tokio::test]
async fn unknown_user_changes_nothing() {
    let db = db().await;
    let ghost = format!("nao-existe-{}", Uuid::now_v7().simple());
    assert!(!admin_auth::reset_admin_password(&db, &ghost, NEW)
        .await
        .unwrap());
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM admin_users WHERE username = $1")
        .bind(&ghost)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn short_password_is_refused_and_leaves_everything_untouched() {
    let db = db().await;
    let name = admin_user(&db).await;
    let session = admin_auth::login(&db, &name, OLD).await.unwrap().token;

    let result = admin_auth::reset_admin_password(&db, &name, "curta").await;
    assert_eq!(result.unwrap_err(), AdminAuthError::PasswordTooShort);

    assert!(
        admin_auth::login(&db, &name, OLD).await.is_ok(),
        "senha antiga continua valendo"
    );
    assert!(
        admin_auth::authenticate(&db, &session)
            .await
            .unwrap()
            .is_some(),
        "sessão continua ativa"
    );
}

#[tokio::test]
async fn reset_error_never_echoes_the_password() {
    let db = db().await;
    let name = admin_user(&db).await;
    let typed = "123";
    let message = format!(
        "{:?}",
        admin_auth::reset_admin_password(&db, &name, typed)
            .await
            .unwrap_err()
    );
    assert!(!message.contains(typed));
}

#[tokio::test]
async fn username_is_matched_regardless_of_case_and_spaces() {
    let db = db().await;
    let name = admin_user(&db).await;
    let typed = format!("  {}  ", name.to_uppercase());
    assert!(admin_auth::reset_admin_password(&db, &typed, NEW)
        .await
        .unwrap());
    assert!(admin_auth::login(&db, &name, NEW).await.is_ok());
}

#[tokio::test]
async fn create_admin_reports_short_password_with_its_own_error() {
    let db = db().await;
    let tenant = admin::create_tenant(&db, "curta").await.unwrap();
    let result = admin_auth::create_admin(
        &db,
        tenant,
        &format!("c-{}", Uuid::now_v7().simple()),
        "1234567",
    )
    .await;
    assert_eq!(result.unwrap_err(), AdminAuthError::PasswordTooShort);
}
