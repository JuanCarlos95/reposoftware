//! Primeira inicialização concorrente do central em um banco novo.
//! Cria e remove um banco próprio do teste; não toca nos dados de DATABASE_URL.

use central_server::migrate;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[tokio::test]
async fn concurrent_first_migration_on_a_fresh_database_succeeds() {
    let base =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must point to a PostgreSQL server");
    let (prefix, _) = base
        .rsplit_once('/')
        .expect("DATABASE_URL must name a database");
    let name = format!("mig_{}", Uuid::now_v7().simple());

    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&format!("{prefix}/postgres"))
        .await
        .expect("connect to the maintenance database");
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin)
        .await
        .unwrap();

    let url = format!("{prefix}/{name}");
    // Oito inicializações simultâneas, cada uma com a própria conexão. join_all mantém a
    // concorrência de I/O sem tokio::spawn, porque o future de migração não é Send.
    let runs = (0..8).map(|_| {
        let url = url.clone();
        async move {
            let db = PgPoolOptions::new()
                .max_connections(2)
                .connect(&url)
                .await
                .unwrap();
            let result = migrate(&db).await;
            db.close().await;
            result
        }
    });
    for result in futures::future::join_all(runs).await {
        result.expect("migração concorrente não pode falhar");
    }

    let db = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(
        recorded as usize,
        central_server::migrations::migration_names().len()
    );
    db.close().await;

    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&admin)
        .await
        .unwrap();
}
