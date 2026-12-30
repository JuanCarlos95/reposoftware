//! Senhas de funcionários: Argon2id com parâmetros padrão da biblioteca (OWASP) e salt aleatório.
//! Só o hash PHC é armazenado, no central e na réplica local.

use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| anyhow!("password hashing failed: {e}"))
}

/// Verifica a senha. Hash malformado é tratado como falha, nunca como sucesso.
pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verifies_only_the_right_password() {
        let hash = hash_password("senha-correta-123").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "senha-correta-123"));
        assert!(!verify_password(&hash, "senha-errada"));
    }

    #[test]
    fn same_password_gets_different_salts() {
        let a = hash_password("mesma").unwrap();
        let b = hash_password("mesma").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_hash_never_verifies() {
        assert!(!verify_password("nao-e-um-hash", "qualquer"));
    }
}
