//! Transporte seguro da loja: PKI local, servidor TLS e clientes HTTPS.
//!
//! TLS protege o canal e permite que o cliente verifique o servidor. Ele não identifica
//! o dispositivo: essa identidade vem do token validado pela aplicação.

use anyhow::{bail, Context};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::Once,
};

static CRYPTO_PROVIDER: Once = Once::new();

/// Instala o provedor `ring` uma única vez. Sem ele, o rustls entra em pânico no primeiro uso.
pub fn ensure_crypto_provider() {
    CRYPTO_PROVIDER.call_once(|| {
        // Função marcada como depreciada pelo rustls (suporte pós-quântico em outro provedor).
        // ring é o provedor testado; reavaliar em atualização do rustls.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

/// Material da PKI de uma loja. A chave da CA deve ficar protegida (etapa 2: DPAPI).
pub struct StorePki {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
}

/// Cria uma CA própria da loja e um certificado de servidor assinado por ela.
/// `sans` são os nomes/IPs pelos quais os clientes acessam o servidor.
pub fn create_store_pki(sans: &[String]) -> anyhow::Result<StorePki> {
    anyhow::ensure!(
        !sans.is_empty(),
        "at least one subject alternative name is required"
    );

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Loja SaaS Store CA");
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let server_key = KeyPair::generate()?;
    let server_params = CertificateParams::new(sans.to_vec())?;
    let server_cert = server_params.signed_by(&server_key, &ca_cert, &ca_key)?;

    Ok(StorePki {
        ca_cert_pem: ca_cert.pem(),
        ca_key_pem: ca_key.serialize_pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
    })
}

/// Serve `router` em HTTPS sobre um listener já aberto.
pub async fn serve_tls(
    router: Router,
    listener: TcpListener,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
) -> anyhow::Result<()> {
    ensure_crypto_provider();
    listener.set_nonblocking(true)?;
    let config = RustlsConfig::from_pem(cert_pem, key_pem).await?;
    axum_server::from_tcp_rustls(listener, config)
        .serve(router.into_make_service())
        .await?;
    Ok(())
}

/// Serve em HTTPS quando há TLS configurado; caso contrário, apenas em loopback.
pub async fn serve_with_optional_tls(
    router: Router,
    address: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
) -> anyhow::Result<()> {
    ensure_safe_bind(address, tls.is_some())?;
    let listener = TcpListener::bind(address)?;
    match tls {
        Some((cert, key)) => {
            let cert = std::fs::read(&cert).with_context(|| format!("read {}", cert.display()))?;
            let key = std::fs::read(&key).with_context(|| format!("read {}", key.display()))?;
            serve_tls(router, listener, cert, key).await
        }
        None => {
            listener.set_nonblocking(true)?;
            axum::serve(tokio::net::TcpListener::from_std(listener)?, router).await?;
            Ok(())
        }
    }
}

/// Lê o par de caminhos TLS: ambos ou nenhum.
pub fn tls_paths(
    cert: Option<String>,
    key: Option<String>,
) -> anyhow::Result<Option<(PathBuf, PathBuf)>> {
    match (cert, key) {
        (Some(cert), Some(key)) => Ok(Some((PathBuf::from(cert), PathBuf::from(key)))),
        (None, None) => Ok(None),
        _ => bail!("configure both certificate and key paths, or neither"),
    }
}

/// Exige `https://`. Credenciais nunca são enviadas por HTTP simples.
pub fn require_https(url: &str) -> anyhow::Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(url).context("invalid URL")?;
    if parsed.scheme() != "https" {
        bail!("refusing to send credentials to a non-HTTPS URL: {url}");
    }
    Ok(parsed)
}

/// Cliente HTTPS.
/// - Com `ca_cert_pem`: confia somente na CA informada (PKI da loja ou da central).
/// - Sem CA: usa as raízes públicas padrão.
///
/// A validação do certificado e do nome do servidor é sempre ativa.
pub fn client_for(ca_cert_pem: Option<&str>) -> anyhow::Result<reqwest::Client> {
    ensure_crypto_provider();
    let builder = reqwest::Client::builder().https_only(true);
    match ca_cert_pem {
        Some(pem) => {
            let ca =
                reqwest::Certificate::from_pem(pem.as_bytes()).context("invalid CA certificate")?;
            Ok(builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(ca)
                .build()?)
        }
        None => Ok(builder.build()?),
    }
}

/// Atalho para clientes que confiam apenas na CA informada.
pub fn client_trusting(ca_cert_pem: &str) -> anyhow::Result<reqwest::Client> {
    client_for(Some(ca_cert_pem))
}

/// Só permite escutar fora do loopback quando há TLS configurado.
pub fn ensure_safe_bind(address: SocketAddr, tls_configured: bool) -> anyhow::Result<()> {
    if address.ip().is_loopback() || tls_configured {
        Ok(())
    } else {
        bail!("refusing to listen on {address} without TLS: configure the server certificate first")
    }
}
