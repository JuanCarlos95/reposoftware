//! Gera a PKI de uma loja. Uso: loja-pki init --dir <pasta> --san <ip-ou-nome> [--san ...]

use anyhow::{anyhow, bail, Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
};
use transport::create_store_pki;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("init") {
        bail!("usage: loja-pki init --dir <dir> --san <name-or-ip> [--san ...]");
    }

    let dir = PathBuf::from(value(&args, "--dir")?);
    let sans: Vec<String> = args
        .windows(2)
        .filter(|w| w[0] == "--san")
        .map(|w| w[1].clone())
        .collect();

    if dir.join("ca-key.pem").exists() {
        bail!(
            "PKI already exists in {}; refusing to overwrite",
            dir.display()
        );
    }
    fs::create_dir_all(&dir)?;

    let pki = create_store_pki(&sans)?;
    write(&dir, "ca-cert.pem", &pki.ca_cert_pem)?;
    write_private(&dir, "ca-key.pem", &pki.ca_key_pem)?;
    write(&dir, "server-cert.pem", &pki.server_cert_pem)?;
    write_private(&dir, "server-key.pem", &pki.server_key_pem)?;

    println!("PKI criada em {}", dir.display());
    println!("- ca-cert.pem: distribua aos caixas (é público).");
    println!("- ca-key.pem: NÃO copie para caixas nem para o repositório; proteger na etapa 2.");
    println!("- server-*.pem: usados pelo servidor local.");
    Ok(())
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

fn write(dir: &Path, name: &str, content: &str) -> Result<()> {
    let path = dir.join(name);
    fs::write(&path, content).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Chaves privadas: somente o dono do arquivo pode ler (0600) no Unix.
/// No Windows, a proteção será feita com DPAPI na etapa 2.
fn write_private(dir: &Path, name: &str, content: &str) -> Result<()> {
    let path = dir.join(name);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("create {}", path.display()))?;
        file.write_all(content.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, content).with_context(|| format!("write {}", path.display()))?;
    }
    Ok(())
}
