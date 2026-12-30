//! Armazenamento da credencial do caixa.
//!
//! No Windows, a credencial fica no Gerenciador de Credenciais (cofre do usuário do sistema).
//! Fora do Windows, o armazenamento não é oferecido: o app não grava credencial em arquivo.

use caixa_core::{CoreError, SecretStore};

#[cfg(windows)]
pub const SERVICE: &str = "com.lojasaas.caixa";
pub const CREDENTIAL_NAME: &str = "device-credential";

#[cfg(windows)]
pub struct SystemSecretStore;

#[cfg(windows)]
impl SecretStore for SystemSecretStore {
    fn save(&self, name: &str, value: &str) -> Result<(), CoreError> {
        let entry = keyring::Entry::new(SERVICE, name).map_err(secret_error)?;
        entry.set_password(value).map_err(secret_error)
    }

    fn load(&self, name: &str) -> Result<Option<String>, CoreError> {
        let entry = keyring::Entry::new(SERVICE, name).map_err(secret_error)?;
        match entry.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(secret_error(e)),
        }
    }

    fn delete(&self, name: &str) -> Result<(), CoreError> {
        let entry = keyring::Entry::new(SERVICE, name).map_err(secret_error)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(secret_error(e)),
        }
    }
}

#[cfg(windows)]
fn secret_error(_: keyring::Error) -> CoreError {
    // Não repassa o erro original: ele pode conter detalhes do cofre.
    CoreError::Secret("não foi possível acessar o armazenamento seguro do Windows".into())
}

/// Usado fora do Windows: recusa qualquer uso, para não gravar credencial em texto puro.
#[cfg(not(windows))]
pub struct SystemSecretStore;

#[cfg(not(windows))]
impl SecretStore for SystemSecretStore {
    fn save(&self, _: &str, _: &str) -> Result<(), CoreError> {
        Err(unsupported())
    }
    fn load(&self, _: &str) -> Result<Option<String>, CoreError> {
        Err(unsupported())
    }
    fn delete(&self, _: &str) -> Result<(), CoreError> {
        Err(unsupported())
    }
}

#[cfg(not(windows))]
fn unsupported() -> CoreError {
    CoreError::Secret("armazenamento seguro disponível apenas no Windows".into())
}
