use anyhow::{anyhow, bail, Context, Result};
use central_server::{admin, build_router, migrate, rbac, AppState};
use sqlx::postgres::PgPoolOptions;
use std::{env, net::SocketAddr};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let database_url = env::var("DATABASE_URL").context("DATABASE_URL must point to PostgreSQL")?;
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    migrate(&db).await?;

    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {}
        Some("create-tenant") => {
            let id = admin::create_tenant(&db, &value(&args, "--name")?)
                .await
                .map_err(admin_err)?;
            println!("tenant: {id}");
            return Ok(());
        }
        Some("create-store") => {
            let id = admin::create_store(&db, flag(&args, "--tenant")?, &value(&args, "--name")?)
                .await
                .map_err(admin_err)?;
            println!("store: {id}");
            return Ok(());
        }
        Some("enroll-gateway") => {
            let (id, token) =
                admin::enroll_gateway(&db, flag(&args, "--tenant")?, flag(&args, "--store")?)
                    .await
                    .map_err(admin_err)?;
            println!("gateway: {id}");
            println!("token (exibido uma única vez, guarde com segurança): {token}");
            return Ok(());
        }
        Some("revoke-gateway") => {
            let done = admin::revoke_gateway(&db, flag(&args, "--gateway")?)
                .await
                .map_err(admin_err)?;
            println!("revoked: {done}");
            return Ok(());
        }
        Some("authorize-device") => {
            let (id, secret) = admin::authorize_device(
                &db,
                flag(&args, "--tenant")?,
                flag(&args, "--store")?,
                &value(&args, "--label")?,
            )
            .await
            .map_err(admin_err)?;
            println!("device: {id}");
            println!("credencial do caixa (exibida uma única vez; entregue ao caixa): {secret}");
            return Ok(());
        }
        Some("create-employee") => {
            let stores: Vec<Uuid> = values(&args, "--store")?
                .iter()
                .map(|v| Uuid::parse_str(v))
                .collect::<Result<_, _>>()?;
            let password = read_password()?;
            let id = admin::create_employee(
                &db,
                flag(&args, "--tenant")?,
                &value(&args, "--username")?,
                &value(&args, "--name")?,
                &password,
                &stores,
            )
            .await
            .map_err(admin_err)?;
            println!("employee: {id}");
            return Ok(());
        }
        Some("set-employee-password") => {
            let password = read_password()?;
            let done = admin::set_employee_password(&db, flag(&args, "--employee")?, &password)
                .await
                .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("rename-employee") => {
            let done = admin::set_employee_display_name(
                &db,
                flag(&args, "--employee")?,
                &value(&args, "--name")?,
            )
            .await
            .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("block-employee") | Some("unblock-employee") => {
            let blocked = args[0] == "block-employee";
            let done = admin::set_employee_blocked(&db, flag(&args, "--employee")?, blocked)
                .await
                .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("assign-employee") | Some("unassign-employee") => {
            let active = args[0] == "assign-employee";
            let done = admin::set_employee_assignment(
                &db,
                flag(&args, "--employee")?,
                flag(&args, "--store")?,
                active,
            )
            .await
            .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("create-role") => {
            let perms = values(&args, "--permission")?;
            let id = rbac::create_role(
                &db,
                flag(&args, "--tenant")?,
                &value(&args, "--name")?,
                value(&args, "--limit-bp")?.parse()?,
                &perms,
                actor_arg(&args)?,
            )
            .await
            .map_err(admin_err)?;
            println!("role: {id}");
            return Ok(());
        }
        Some("set-role-permissions") => {
            let perms = values(&args, "--permission")?;
            let done =
                rbac::set_role_permissions(&db, flag(&args, "--role")?, &perms, actor_arg(&args)?)
                    .await
                    .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("set-role-limit") => {
            let done = rbac::set_role_discount_limit(
                &db,
                flag(&args, "--role")?,
                value(&args, "--limit-bp")?.parse()?,
                actor_arg(&args)?,
            )
            .await
            .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("delete-role") => {
            let done = rbac::delete_role(&db, flag(&args, "--role")?, actor_arg(&args)?)
                .await
                .map_err(admin_err)?;
            println!("deleted: {done}");
            return Ok(());
        }
        Some("assign-role") | Some("unassign-role") => {
            let (employee, store, role) = (
                flag(&args, "--employee")?,
                flag(&args, "--store")?,
                flag(&args, "--role")?,
            );
            let done = if args[0] == "assign-role" {
                rbac::assign_role(&db, employee, store, role, actor_arg(&args)?).await
            } else {
                rbac::unassign_role(&db, employee, store, role, actor_arg(&args)?).await
            }
            .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("set-override") => {
            let effect = match value(&args, "--effect")?.as_str() {
                "none" => None,
                other => Some(other.to_string()),
            };
            let done = rbac::set_override(
                &db,
                flag(&args, "--employee")?,
                flag(&args, "--store")?,
                &value(&args, "--permission")?,
                effect.as_deref(),
                actor_arg(&args)?,
            )
            .await
            .map_err(admin_err)?;
            println!("updated: {done}");
            return Ok(());
        }
        Some("create-admin") => {
            let password = read_password()?;
            let id = central_server::admin_auth::create_admin(
                &db,
                flag(&args, "--tenant")?,
                &value(&args, "--username")?,
                &password,
            )
            .await
            .map_err(|e| anyhow!("could not create administrator: {e:?}"))?;
            println!("administrator: {id}");
            return Ok(());
        }
        Some("reset-admin-password") => {
            let password = read_password()?;
            let changed = central_server::admin_auth::reset_admin_password(
                &db,
                &value(&args, "--username")?,
                &password,
            )
            .await
            .map_err(|e| anyhow!("could not reset password: {e:?}"))?;
            if !changed {
                bail!("administrator not found; nothing was changed");
            }
            println!("password updated; existing sessions revoked; login attempts cleared");
            return Ok(());
        }
        Some("rotate-device") => {
            match admin::rotate_device(&db, flag(&args, "--device")?)
                .await
                .map_err(admin_err)?
            {
                Some(secret) => {
                    println!("nova credencial do caixa (exibida uma única vez; o caixa deve usá-la): {secret}");
                }
                None => bail!("device not found or not active"),
            }
            return Ok(());
        }
        Some("revoke-device") => {
            let done = admin::revoke_device(&db, flag(&args, "--device")?)
                .await
                .map_err(admin_err)?;
            println!("revoked: {done}");
            return Ok(());
        }
        Some(other) => bail!("unknown command: {other}"),
    }

    let address: SocketAddr = env::var("CENTRAL_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8081".into())
        .parse()
        .context("CENTRAL_BIND must be host:port")?;
    let tls = transport::tls_paths(
        env::var("CENTRAL_TLS_CERT").ok(),
        env::var("CENTRAL_TLS_KEY").ok(),
    )?;
    let mut app = build_router(AppState { db });
    if let Ok(origin) = env::var("CENTRAL_ADMIN_ORIGIN") {
        // Origem do painel (ex.: https://painel.exemplo.local). Sem ela, o navegador não acessa a API.
        app = central_server::admin_api::with_admin_cors(app, &origin).map_err(|e| anyhow!(e))?;
    }
    tracing::info!("central-server listening on {address}");
    transport::serve_with_optional_tls(app, address, tls).await?;
    Ok(())
}

fn admin_err(error: admin::AdminError) -> anyhow::Error {
    match error {
        admin::AdminError::NotFound(what) => anyhow!("{what} not found"),
        admin::AdminError::Invalid(why) => anyhow!("invalid request: {why}"),
        admin::AdminError::Forbidden(why) => anyhow!("forbidden: {why}"),
        admin::AdminError::Storage(e) => anyhow!("storage error: {e}"),
    }
}

fn value(args: &[String], name: &str) -> Result<String> {
    let index = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| anyhow!("missing {name}"))?;
    args.get(index + 1)
        .cloned()
        .ok_or_else(|| anyhow!("missing value for {name}"))
}

/// Ator opcional: sem `--actor`, a ação é do administrador de host (acesso ao banco e ao CLI).
fn actor_arg(args: &[String]) -> Result<Option<Uuid>> {
    if args.iter().any(|a| a == "--actor") {
        Ok(Some(flag(args, "--actor")?))
    } else {
        Ok(None)
    }
}

fn values(args: &[String], name: &str) -> Result<Vec<String>> {
    Ok(args
        .windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect())
}

/// Lê a senha da entrada padrão (primeira linha), para não expô-la no histórico do shell.
fn read_password() -> Result<String> {
    central_server::input::read_password_from(std::io::stdin().lock())
}

fn flag(args: &[String], name: &str) -> Result<Uuid> {
    Ok(Uuid::parse_str(&value(args, name)?)?)
}
