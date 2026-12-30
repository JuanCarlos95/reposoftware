//! Migrações versionadas do central. Cada migração roda uma vez, dentro de transação,
//! sob trava consultiva: duas instâncias iniciando juntas não se atropelam.

use sqlx::PgPool;

const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_sync_events",
        include_str!("../migrations/0001_sync_events.sql"),
    ),
    (
        "0002_devices",
        include_str!("../migrations/0002_devices.sql"),
    ),
    (
        "0003_gateways_devices",
        include_str!("../migrations/0003_gateways_devices.sql"),
    ),
    (
        "0004_employees",
        include_str!("../migrations/0004_employees.sql"),
    ),
    ("0005_rbac", include_str!("../migrations/0005_rbac.sql")),
    ("0006_admin", include_str!("../migrations/0006_admin.sql")),
];

const MIGRATION_LOCK_KEY: i64 = 724_001;

/// Nomes das migrações aplicadas, em ordem. Usado por testes.
pub fn migration_names() -> Vec<&'static str> {
    MIGRATIONS.iter().map(|(name, _)| *name).collect()
}

pub async fn migrate(db: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    // A trava vem antes de qualquer DDL: execuções concorrentes esperam, em vez de criar a mesma tabela.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            name TEXT PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )",
    )
    .execute(&mut *tx)
    .await?;

    for (name, sql) in MIGRATIONS {
        let applied: Option<String> =
            sqlx::query_scalar("SELECT name FROM schema_migrations WHERE name = $1")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        if applied.is_none() {
            sqlx::raw_sql(sql).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO schema_migrations (name) VALUES ($1)")
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await
}
