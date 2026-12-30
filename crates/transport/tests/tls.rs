use axum::{routing::get, Router};
use std::net::TcpListener;
use transport::{client_trusting, create_store_pki, ensure_safe_bind, serve_tls};

async fn spawn_tls(sans: &[&str]) -> (u16, String) {
    let sans: Vec<String> = sans.iter().map(|s| s.to_string()).collect();
    let pki = create_store_pki(&sans).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new().route("/ping", get(|| async { "pong" }));
    tokio::spawn(serve_tls(
        app,
        listener,
        pki.server_cert_pem.into_bytes(),
        pki.server_key_pem.into_bytes(),
    ));
    // Pequena espera até o servidor aceitar conexões.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    (port, pki.ca_cert_pem)
}

#[tokio::test]
async fn client_trusting_store_ca_reaches_server() {
    let (port, ca) = spawn_tls(&["127.0.0.1"]).await;
    let client = client_trusting(&ca).unwrap();
    let body = client
        .get(format!("https://127.0.0.1:{port}/ping"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "pong");
}

#[tokio::test]
async fn client_trusting_another_ca_is_refused() {
    let (port, _ca) = spawn_tls(&["127.0.0.1"]).await;
    let (_other_port, other_ca) = spawn_tls(&["127.0.0.1"]).await;
    let client = client_trusting(&other_ca).unwrap();
    let result = client
        .get(format!("https://127.0.0.1:{port}/ping"))
        .send()
        .await;
    assert!(
        result.is_err(),
        "um servidor de outra loja não pode ser aceito"
    );
}

#[tokio::test]
async fn hostname_outside_certificate_is_refused() {
    let (port, ca) = spawn_tls(&["127.0.0.1"]).await;
    let client = client_trusting(&ca).unwrap();
    let result = client
        .get(format!("https://localhost:{port}/ping"))
        .send()
        .await;
    assert!(result.is_err(), "o nome localhost não está no certificado");
}

#[tokio::test]
async fn plain_http_to_tls_port_is_refused() {
    let (port, _ca) = spawn_tls(&["127.0.0.1"]).await;
    let client = reqwest::Client::new();
    let result = client
        .get(format!("http://127.0.0.1:{port}/ping"))
        .send()
        .await;
    let succeeded = matches!(result, Ok(ref r) if r.status().is_success());
    assert!(!succeeded, "não pode haver resposta útil em HTTP simples");
}

#[tokio::test]
async fn system_roots_do_not_trust_store_server() {
    let (port, _ca) = spawn_tls(&["127.0.0.1"]).await;
    let client = reqwest::Client::new();
    let result = client
        .get(format!("https://127.0.0.1:{port}/ping"))
        .send()
        .await;
    assert!(result.is_err(), "a CA da loja não é uma raiz pública");
}

#[test]
fn bind_outside_loopback_requires_tls() {
    let lan: std::net::SocketAddr = "192.168.0.10:8080".parse().unwrap();
    assert!(ensure_safe_bind(lan, false).is_err());
    assert!(ensure_safe_bind(lan, true).is_ok());
    let local: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert!(ensure_safe_bind(local, false).is_ok());
}

#[test]
fn pki_refuses_empty_san_list() {
    assert!(create_store_pki(&[]).is_err());
}
