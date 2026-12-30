//! Aplicativo do caixa (Tauri 2). A lógica fica em `caixa-core`; aqui ficam só os comandos
//! que a interface chama e o estado da sessão do operador.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod secrets;

use caixa_core::{CoreError, LocalClient, SecretStore, Session, StationConfig};
use serde::Serialize;
use std::{fs, path::PathBuf, sync::Mutex};
use tauri::{AppHandle, Manager, State};

/// Sessão do operador atual. Não sai do processo: a interface só recebe identificador e validade.
#[derive(Default)]
pub struct OperatorState {
    session: Mutex<Option<Session>>,
}

#[derive(Serialize)]
pub struct OperatorView {
    pub employee_id: String,
    pub expires_at: i64,
}

#[derive(Serialize)]
pub struct StationStatus {
    pub configured: bool,
    pub has_credential: bool,
    pub station_label: Option<String>,
    pub local_base_url: Option<String>,
    pub operator: Option<OperatorView>,
}

fn config_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|_| "pasta de configuração indisponível".to_string())?;
    fs::create_dir_all(&dir)
        .map_err(|_| "não foi possível criar a pasta de configuração".to_string())?;
    Ok(dir.join("station.json"))
}

fn read_config(app: &AppHandle) -> Result<Option<StationConfig>, String> {
    let path = config_path(app)?;
    if !path.exists() {
        return Ok(None);
    }
    let text =
        fs::read_to_string(&path).map_err(|_| "configuração do caixa ilegível".to_string())?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|_| "configuração do caixa inválida".to_string())
}

fn secret_error(e: CoreError) -> String {
    e.to_string()
}

fn client_for(app: &AppHandle, config: &StationConfig) -> Result<LocalClient, String> {
    let credential = secrets::SystemSecretStore
        .load(secrets::CREDENTIAL_NAME)
        .map_err(secret_error)?
        .ok_or_else(|| {
            "este caixa ainda não tem credencial; faça a configuração inicial".to_string()
        })?;
    let _ = app;
    LocalClient::new(
        &config.local_base_url,
        config.ca_cert_pem.as_deref(),
        credential,
    )
    .map_err(secret_error)
}

#[tauri::command]
fn station_status(app: AppHandle, operator: State<OperatorState>) -> Result<StationStatus, String> {
    let config = read_config(&app)?;
    let has_credential = secrets::SystemSecretStore
        .load(secrets::CREDENTIAL_NAME)
        .map(|v| v.is_some())
        .unwrap_or(false);

    // Sessão expirada não é mantida: a interface volta para a tela de login.
    let mut guard = operator
        .session
        .lock()
        .map_err(|_| "estado indisponível".to_string())?;
    let now = chrono::Utc::now().timestamp();
    if guard.as_ref().is_some_and(|s| !s.is_valid_at(now)) {
        *guard = None;
    }
    let view = guard.as_ref().map(|s| OperatorView {
        employee_id: s.employee_id.to_string(),
        expires_at: s.expires_at,
    });

    Ok(StationStatus {
        configured: config.is_some(),
        has_credential,
        station_label: config.as_ref().map(|c| c.station_label.clone()),
        local_base_url: config.as_ref().map(|c| c.local_base_url.clone()),
        operator: view,
    })
}

/// Configuração inicial do caixa. Verifica o servidor local antes de gravar qualquer coisa.
#[tauri::command]
async fn save_station(
    app: AppHandle,
    config: StationConfig,
    credential: String,
) -> Result<(), String> {
    config.validate().map_err(secret_error)?;
    if credential.trim().len() < 32 {
        return Err("credencial do caixa inválida".into());
    }
    let client = LocalClient::new(
        &config.local_base_url,
        config.ca_cert_pem.as_deref(),
        credential.trim().to_string(),
    )
    .map_err(secret_error)?;
    client.health().await.map_err(secret_error)?;

    secrets::SystemSecretStore
        .save(secrets::CREDENTIAL_NAME, credential.trim())
        .map_err(secret_error)?;
    let text = serde_json::to_string_pretty(&config)
        .map_err(|_| "não foi possível gravar a configuração".to_string())?;
    fs::write(config_path(&app)?, text)
        .map_err(|_| "não foi possível gravar a configuração".to_string())?;
    Ok(())
}

#[tauri::command]
async fn login(
    app: AppHandle,
    operator: State<'_, OperatorState>,
    username: String,
    password: String,
) -> Result<OperatorView, String> {
    let config = read_config(&app)?.ok_or_else(|| "caixa não configurado".to_string())?;
    let client = client_for(&app, &config)?;
    let session = client
        .login(username.trim(), &password)
        .await
        .map_err(secret_error)?;
    let view = OperatorView {
        employee_id: session.employee_id.to_string(),
        expires_at: session.expires_at,
    };
    *operator
        .session
        .lock()
        .map_err(|_| "estado indisponível".to_string())? = Some(session);
    Ok(view)
}

#[tauri::command]
async fn logout(app: AppHandle, operator: State<'_, OperatorState>) -> Result<(), String> {
    let session = operator
        .session
        .lock()
        .map_err(|_| "estado indisponível".to_string())?
        .take();
    if let Some(session) = session {
        if let Some(config) = read_config(&app)? {
            let client = client_for(&app, &config)?;
            // Mesmo sem conexão, a sessão local é encerrada: o servidor a expira pelo prazo.
            let _ = client.logout(&session).await;
        }
    }
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .manage(OperatorState::default())
        .invoke_handler(tauri::generate_handler![
            station_status,
            save_station,
            login,
            logout
        ])
        .run(tauri::generate_context!())
        .expect("erro ao iniciar o aplicativo do caixa");
}
