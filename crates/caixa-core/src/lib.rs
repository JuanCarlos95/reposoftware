//! Lógica do caixa, sem interface gráfica: fala com o servidor local, guarda a sessão do operador
//! e abstrai o armazenamento seguro da credencial do caixa.
//!
//! A interface (Tauri) chama estas funções. Nada aqui depende de janela ou de sistema operacional.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// Erros que a interface pode mostrar. Mensagens não contêm senha, token nem credencial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Usuário ou senha incorretos, ou credencial do caixa não reconhecida.
    Unauthorized(String),
    /// Muitas tentativas. A conta está bloqueada neste caixa por um tempo.
    Locked(String),
    /// Funcionário bloqueado ou removido da loja.
    Forbidden(String),
    /// Servidor local inacessível (rede, serviço parado, certificado).
    Unreachable(String),
    /// Configuração inválida (ex.: URL que não é HTTPS).
    Config(String),
    /// Erro do armazenamento seguro da credencial.
    Secret(String),
    /// Resposta inesperada do servidor.
    Server(String),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreError::Unauthorized(m)
            | CoreError::Locked(m)
            | CoreError::Forbidden(m)
            | CoreError::Unreachable(m)
            | CoreError::Config(m)
            | CoreError::Secret(m)
            | CoreError::Server(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CoreError {}

/// Sessão do operador neste caixa. O token nunca é exibido nem persistido pela interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub token: String,
    pub employee_id: uuid::Uuid,
    pub expires_at: i64,
}

impl Session {
    /// Válida se ainda não expirou no instante informado (segundos Unix).
    pub fn is_valid_at(&self, now_unix: i64) -> bool {
        self.expires_at > now_unix
    }

    pub fn expires_at_utc(&self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(self.expires_at, 0)
    }
}

/// Cliente do servidor local. Usa a credencial do caixa como bearer e exige HTTPS.
pub struct LocalClient {
    base: String,
    device_secret: String,
    http: reqwest::Client,
}

#[derive(Serialize)]
struct LoginBody<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Deserialize)]
struct LoginReply {
    token: String,
    employee_id: uuid::Uuid,
    expires_at: i64,
}

impl LocalClient {
    /// `base` deve ser `https://...`. `ca_cert_pem` é a CA da loja; sem ela, usa as raízes públicas.
    pub fn new(
        base: &str,
        ca_cert_pem: Option<&str>,
        device_secret: String,
    ) -> Result<Self, CoreError> {
        transport::require_https(base).map_err(|e| CoreError::Config(e.to_string()))?;
        let http =
            transport::client_for(ca_cert_pem).map_err(|e| CoreError::Config(e.to_string()))?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            device_secret,
            http,
        })
    }

    /// Verifica se o servidor local responde. Não exige credencial.
    pub async fn health(&self) -> Result<(), CoreError> {
        let response = self
            .http
            .get(format!("{}/health", self.base))
            .send()
            .await
            .map_err(|_| unreachable_error())?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(CoreError::Server(format!(
                "servidor local respondeu {}",
                response.status()
            )))
        }
    }

    /// Autentica o funcionário neste caixa. A senha só é enviada por HTTPS.
    pub async fn login(&self, username: &str, password: &str) -> Result<Session, CoreError> {
        let response = self
            .http
            .post(format!("{}/api/v1/auth/login", self.base))
            .bearer_auth(&self.device_secret)
            .json(&LoginBody { username, password })
            .send()
            .await
            .map_err(|_| unreachable_error())?;
        match response.status().as_u16() {
            200 => {
                let reply: LoginReply = response
                    .json()
                    .await
                    .map_err(|_| CoreError::Server("resposta de login inválida".into()))?;
                Ok(Session {
                    token: reply.token,
                    employee_id: reply.employee_id,
                    expires_at: reply.expires_at,
                })
            }
            401 => Err(CoreError::Unauthorized(
                "Usuário ou senha incorretos, ou este caixa não está autorizado.".into(),
            )),
            403 => Err(CoreError::Forbidden(
                "Este funcionário está bloqueado nesta loja.".into(),
            )),
            423 => Err(CoreError::Locked(
                "Muitas tentativas. Aguarde alguns minutos antes de tentar de novo.".into(),
            )),
            other => Err(CoreError::Server(format!(
                "servidor local respondeu {other}"
            ))),
        }
    }

    /// Encerra a sessão no servidor local. Uma sessão já encerrada não é tratada como erro.
    pub async fn logout(&self, session: &Session) -> Result<(), CoreError> {
        let response = self
            .http
            .post(format!("{}/api/v1/auth/logout", self.base))
            .bearer_auth(&self.device_secret)
            .header("x-operator-session", &session.token)
            .send()
            .await
            .map_err(|_| unreachable_error())?;
        match response.status().as_u16() {
            204 | 401 => Ok(()),
            other => Err(CoreError::Server(format!(
                "servidor local respondeu {other}"
            ))),
        }
    }
}

fn unreachable_error() -> CoreError {
    CoreError::Unreachable("Não foi possível falar com o servidor local desta loja.".into())
}

/// Armazenamento da credencial do caixa. Em produção, a implementação usa o cofre do sistema
/// (Windows Credential Manager). `MemorySecretStore` existe só para testes.
pub trait SecretStore: Send + Sync {
    fn save(&self, name: &str, value: &str) -> Result<(), CoreError>;
    fn load(&self, name: &str) -> Result<Option<String>, CoreError>;
    fn delete(&self, name: &str) -> Result<(), CoreError>;
}

#[derive(Default)]
pub struct MemorySecretStore {
    values: Mutex<HashMap<String, String>>,
}

impl SecretStore for MemorySecretStore {
    fn save(&self, name: &str, value: &str) -> Result<(), CoreError> {
        self.values
            .lock()
            .map_err(|_| CoreError::Secret("armazenamento indisponível".into()))?
            .insert(name.to_string(), value.to_string());
        Ok(())
    }

    fn load(&self, name: &str) -> Result<Option<String>, CoreError> {
        Ok(self
            .values
            .lock()
            .map_err(|_| CoreError::Secret("armazenamento indisponível".into()))?
            .get(name)
            .cloned())
    }

    fn delete(&self, name: &str) -> Result<(), CoreError> {
        self.values
            .lock()
            .map_err(|_| CoreError::Secret("armazenamento indisponível".into()))?
            .remove(name);
        Ok(())
    }
}

/// Configuração não secreta do caixa: endereço do servidor local e a CA da loja (certificado público).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationConfig {
    pub local_base_url: String,
    pub ca_cert_pem: Option<String>,
    pub station_label: String,
}

impl StationConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        transport::require_https(&self.local_base_url)
            .map_err(|e| CoreError::Config(e.to_string()))?;
        if self.station_label.trim().len() < 2 {
            return Err(CoreError::Config("informe o nome do caixa".into()));
        }
        Ok(())
    }
}
