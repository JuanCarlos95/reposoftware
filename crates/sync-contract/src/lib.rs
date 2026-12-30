//! Contrato de sincronização compartilhado entre caixas, gateway e central.
//!
//! Cada evento é assinado pelo próprio caixa (Ed25519). O gateway transporta o evento,
//! mas não consegue alterar nem reatribuir sua identidade sem invalidar a assinatura.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub mod password;
pub mod rbac;
pub mod registry;
pub use password::{hash_password, verify_password};

/// Versão 2: lotes com eventos de vários dispositivos; identidade por evento; assinatura obrigatória.
/// A versão 1 (lote com um único `device_id`) não é mais aceita.
pub const PROTOCOL_VERSION: u16 = 2;

/// Domínio das mensagens assinadas (muda a cada versão do formato de evento).
const SIGNING_DOMAIN: &[u8] = b"loja-sync-event-v2";

/// Salt público e fixo da derivação. Não é segredo: serve à separação de domínio.
pub const HKDF_SALT: &[u8] = b"loja-saas sync credential salt v1";
/// Prefixo do `info` da derivação. O `info` completo é este prefixo seguido do `device_id` (16 bytes).
pub const HKDF_INFO_PREFIX: &[u8] = b"loja-saas ed25519 event signing key v1|";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncEvent {
    pub event_id: Uuid,
    pub tenant_id: Uuid,
    pub store_id: Uuid,
    pub device_id: Uuid,
    pub device_sequence: i64,
    pub event_type: String,
    pub schema_version: u16,
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub payload: Value,
    /// Funcionário que executou a operação. Obrigatório quando o tipo exige operador.
    #[serde(default)]
    pub operator_id: Option<Uuid>,
    /// Assinatura Ed25519 (hex) feita pelo caixa sobre `canonical_bytes`.
    #[serde(default)]
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRequest {
    pub protocol_version: u16,
    pub events: Vec<SyncEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushResponse {
    pub protocol_version: u16,
    pub accepted: Vec<Uuid>,
    pub duplicates: Vec<Uuid>,
    pub rejected: Vec<RejectedEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedEvent {
    pub event_id: Uuid,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    Active,
    Revoked,
}

/// Caixa autorizado pelo central. Nunca contém a credencial em claro.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    pub store_id: Uuid,
    pub label: String,
    pub token_hash: String,
    pub public_key: String,
    pub status: DeviceStatus,
    /// Versão monotônica atribuída pelo central a cada alteração do caixa.
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicesPage {
    pub protocol_version: u16,
    pub devices: Vec<DeviceRecord>,
    /// Próximo cursor a pedir. Só avança quando o central confirma as versões retornadas.
    pub cursor: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmployeeStatus {
    Active,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssignmentStatus {
    Active,
    Removed,
}

/// Funcionário na visão de uma loja. Carrega o hash Argon2id, nunca a senha.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmployeeRecord {
    pub employee_id: Uuid,
    pub tenant_id: Uuid,
    pub store_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub password_hash: String,
    pub status: EmployeeStatus,
    pub assignment: AssignmentStatus,
    /// Permissões efetivas nesta loja (funções menos negações, mais concessões). Calculadas no central.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Maior limite de desconto (pontos-base) entre as funções da loja.
    #[serde(default)]
    pub discount_limit_bp: i32,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmployeesPage {
    pub protocol_version: u16,
    pub employees: Vec<EmployeeRecord>,
    pub cursor: i64,
}

/// Credencial nova de caixa ou gateway: 32 bytes aleatórios em hex (64 caracteres).
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Hash da credencial. É o único valor de credencial armazenado no servidor.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Deriva a semente Ed25519 do caixa a partir da credencial, por HKDF-SHA-256:
///
/// - IKM  = credencial (32 bytes aleatórios).
/// - salt = `HKDF_SALT` (público, fixo).
/// - info = `HKDF_INFO_PREFIX || device_id` (16 bytes). Liga a chave à identidade do caixa.
/// - L    = 32 bytes.
///
/// A credencial nunca é usada diretamente como chave privada, e o token bearer da API local
/// é independente desta derivação (só seu hash é armazenado).
pub fn derive_signing_seed(secret_hex: &str, device_id: Uuid) -> Result<[u8; 32]> {
    let raw = hex::decode(secret_hex).context("device credential must be hex")?;
    if raw.len() != 32 {
        bail!("device credential must be 32 bytes");
    }
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(HKDF_SALT), &raw);
    let mut info = HKDF_INFO_PREFIX.to_vec();
    info.extend_from_slice(device_id.as_bytes());
    let mut seed = [0u8; 32];
    hkdf.expand(&info, &mut seed)
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(seed)
}

fn signing_key(secret_hex: &str, device_id: Uuid) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&derive_signing_seed(
        secret_hex, device_id,
    )?))
}

/// Chave pública Ed25519 (hex) do caixa. É o único material de assinatura que o central guarda.
pub fn public_key_for_device(secret_hex: &str, device_id: Uuid) -> Result<String> {
    Ok(hex::encode(
        signing_key(secret_hex, device_id)?
            .verifying_key()
            .to_bytes(),
    ))
}

/// Bytes assinados. Campos em ordem fixa, com comprimento prefixado para evitar ambiguidade.
/// `occurred_at` é usado em microssegundos, a mesma precisão que o PostgreSQL guarda.
pub fn canonical_bytes(event: &SyncEvent) -> Result<Vec<u8>> {
    let parts = [
        event.event_id.to_string(),
        event.tenant_id.to_string(),
        event.store_id.to_string(),
        event.device_id.to_string(),
        event.device_sequence.to_string(),
        event.event_type.clone(),
        event.schema_version.to_string(),
        event.aggregate_type.clone(),
        event.aggregate_id.to_string(),
        event.occurred_at.timestamp_micros().to_string(),
        serde_json::to_string(&event.payload).context("event payload must serialize")?,
        event
            .operator_id
            .map(|id| id.to_string())
            .unwrap_or_default(),
    ];
    let mut out = SIGNING_DOMAIN.to_vec();
    for part in parts {
        out.extend((part.len() as u64).to_be_bytes());
        out.extend(part.as_bytes());
    }
    Ok(out)
}

impl SyncEvent {
    /// Assina o evento com a credencial do caixa (`device_id` do próprio evento).
    /// Substitui qualquer assinatura anterior.
    pub fn sign(mut self, device_secret_hex: &str) -> Result<Self> {
        let message = canonical_bytes(&self)?;
        let signature = signing_key(device_secret_hex, self.device_id)?.sign(&message);
        self.signature = hex::encode(signature.to_bytes());
        Ok(self)
    }

    /// Verifica a assinatura com a chave pública do caixa autorizado.
    pub fn verify(&self, public_key_hex: &str) -> Result<()> {
        let key_bytes: [u8; 32] = hex::decode(public_key_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
        let key = VerifyingKey::from_bytes(&key_bytes)?;
        let sig_bytes: [u8; 64] = hex::decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
        key.verify(&canonical_bytes(self)?, &Signature::from_bytes(&sig_bytes))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const DEVICE: &str = "0190e5f0-0000-7000-8000-000000000001";

    /// Vetor independente, calculado fora do Rust com HKDF-SHA-256 (RFC 5869):
    /// salt = "loja-saas sync credential salt v1",
    /// info = "loja-saas ed25519 event signing key v1|" || bytes(device_id), L = 32.
    /// Se este teste falhar, a derivação mudou: isso invalida todas as chaves existentes.
    const EXPECTED_SEED: &str = "ca20d799a786fe84de90079b73bf05c860f93d67209aa2be359e712cb67b77f9";

    #[test]
    fn hkdf_matches_independent_reference_vector() {
        let seed = derive_signing_seed(SECRET, DEVICE.parse().unwrap()).unwrap();
        assert_eq!(hex::encode(seed), EXPECTED_SEED);
    }

    #[test]
    fn seed_depends_on_device_identity() {
        let a = derive_signing_seed(SECRET, Uuid::now_v7()).unwrap();
        let b = derive_signing_seed(SECRET, Uuid::now_v7()).unwrap();
        assert_ne!(
            a, b,
            "o mesmo segredo em dois identificadores gera chaves diferentes"
        );
    }

    #[test]
    fn seed_depends_on_credential() {
        let id: Uuid = DEVICE.parse().unwrap();
        let other = generate_secret();
        assert_ne!(
            derive_signing_seed(SECRET, id).unwrap(),
            derive_signing_seed(&other, id).unwrap()
        );
    }

    #[test]
    fn credential_is_not_used_as_the_private_key_nor_its_hash() {
        let id: Uuid = DEVICE.parse().unwrap();
        let seed = derive_signing_seed(SECRET, id).unwrap();
        assert_ne!(
            hex::encode(seed),
            SECRET,
            "a credencial não é a chave privada"
        );
        assert_ne!(hex::encode(seed), token_hash(SECRET), "nem seu hash");
        let public = public_key_for_device(SECRET, id).unwrap();
        assert_ne!(public, token_hash(SECRET));
    }

    #[test]
    fn rejects_malformed_credentials() {
        let id: Uuid = DEVICE.parse().unwrap();
        assert!(derive_signing_seed("abcd", id).is_err(), "credencial curta");
        assert!(
            derive_signing_seed(&"zz".repeat(32), id).is_err(),
            "não hexadecimal"
        );
    }

    #[test]
    fn generated_credentials_have_256_bits() {
        let s = generate_secret();
        assert_eq!(s.len(), 64);
        assert!(hex::decode(&s).unwrap().len() == 32);
        assert_ne!(s, generate_secret());
    }
}
