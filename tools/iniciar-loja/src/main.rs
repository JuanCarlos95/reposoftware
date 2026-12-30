//! Lançador do ambiente de desenvolvimento da Loja SaaS.
//!
//! Uso:
//!   iniciar-loja            sobe o PostgreSQL (Docker), o servidor central e o painel, e abre o navegador
//!   iniciar-loja --parar    para o servidor central, o painel e o contêiner do PostgreSQL
//!
//! Não grava segredos: a senha do banco de desenvolvimento vem do docker-compose.yml.

use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

const DATABASE_URL: &str = "postgres://loja:loja_dev_only@127.0.0.1:5432/loja_saas";
const CENTRAL_BIND: &str = "127.0.0.1:8081";
const PANEL_URL: &str = "http://localhost:5173";
const POSTGRES_CONTAINER: &str = "loja-saas-spike-postgres-1";
const HEALTH_TIMEOUT: Duration = Duration::from_secs(120);
/// Arquivo, na raiz do projeto, com os PIDs dos processos que este lançador iniciou.
const ARQUIVO_PIDS: &str = ".iniciar-loja.pids";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acao {
    Iniciar,
    Parar,
}

/// Interpreta os argumentos da linha de comando. Qualquer argumento desconhecido é recusado.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Acao, String> {
    let mut acao = Acao::Iniciar;
    for arg in args {
        match arg.as_str() {
            "--parar" | "parar" => acao = Acao::Parar,
            "--iniciar" | "iniciar" => acao = Acao::Iniciar,
            "-h" | "--ajuda" => return Err(ajuda()),
            outro => return Err(format!("argumento desconhecido: {outro}\n\n{}", ajuda())),
        }
    }
    Ok(acao)
}

pub fn ajuda() -> String {
    "Uso: iniciar-loja [--iniciar | --parar]\n  --iniciar  sobe o banco, o servidor central e o painel (padrão)\n  --parar    para tudo que foi iniciado".to_string()
}

/// Procura a raiz do projeto: a pasta que contém docker-compose.yml, a partir do diretório atual
/// e depois a partir da pasta do executável.
pub fn encontrar_raiz(inicio: &Path) -> Option<PathBuf> {
    let mut atual = Some(inicio);
    while let Some(dir) = atual {
        if dir.join("docker-compose.yml").is_file() && dir.join("Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        atual = dir.parent();
    }
    None
}

/// Argumentos do `docker compose` para subir apenas o PostgreSQL.
pub fn comando_subir_banco() -> Vec<&'static str> {
    vec!["compose", "up", "-d", "postgres"]
}

pub fn comando_parar_banco() -> Vec<&'static str> {
    vec!["compose", "stop", "postgres"]
}

/// Estado de saúde do contêiner, conforme `docker inspect`.
pub fn banco_saudavel(saida_inspect: &str) -> bool {
    saida_inspect.trim() == "healthy"
}

fn log(mensagem: &str) {
    println!("[iniciar-loja] {mensagem}");
}

fn docker(raiz: &Path, args: &[&str]) -> Result<String, String> {
    let saida = Command::new("docker")
        .args(args)
        .current_dir(raiz)
        .output()
        .map_err(|_| {
            "o Docker não foi encontrado. Instale o Docker Desktop e tente de novo.".to_string()
        })?;
    if saida.status.success() {
        Ok(String::from_utf8_lossy(&saida.stdout).into_owned())
    } else {
        Err(format!(
            "o Docker recusou o comando (código {}). Verifique se o Docker Desktop está em execução.",
            saida.status.code().unwrap_or(-1)
        ))
    }
}

fn esperar_banco(raiz: &Path) -> Result<(), String> {
    let inicio = Instant::now();
    log("aguardando o PostgreSQL ficar pronto…");
    loop {
        let estado = Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{.State.Health.Status}}",
                POSTGRES_CONTAINER,
            ])
            .current_dir(raiz)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        if banco_saudavel(&estado) {
            log("PostgreSQL pronto.");
            return Ok(());
        }
        if inicio.elapsed() > HEALTH_TIMEOUT {
            return Err(
                "o PostgreSQL não ficou pronto a tempo. Veja: docker logs ".to_string()
                    + POSTGRES_CONTAINER,
            );
        }
        thread::sleep(Duration::from_secs(2));
    }
}

/// Converte o conteúdo do arquivo de PIDs. Linhas inválidas são ignoradas.
pub fn ler_pids(texto: &str) -> Vec<u32> {
    texto
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect()
}

/// Inicia um processo sem esperar por ele. Ele continua rodando depois que o lançador termina.
/// Devolve o PID, para que `--parar` encerre só este processo e os filhos dele.
fn iniciar_em_segundo_plano(
    raiz: &Path,
    programa: &str,
    args: &[&str],
    env_vars: &[(&str, &str)],
) -> Result<u32, String> {
    let mut comando = Command::new(programa);
    comando
        .args(args)
        .current_dir(raiz)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (chave, valor) in env_vars {
        comando.env(chave, valor);
    }
    comando.spawn().map(|filho| filho.id()).map_err(|_| {
        format!("não foi possível iniciar {programa}. Confira se ele está instalado e no PATH.")
    })
}

fn iniciar(raiz: &Path) -> Result<(), String> {
    log(&format!("projeto em {}", raiz.display()));
    docker(raiz, &comando_subir_banco())?;
    esperar_banco(raiz)?;

    log("iniciando o servidor central…");
    let central_env = [
        ("DATABASE_URL", DATABASE_URL),
        ("CENTRAL_BIND", CENTRAL_BIND),
        ("CENTRAL_ADMIN_ORIGIN", PANEL_URL),
    ];
    let central = iniciar_em_segundo_plano(
        raiz,
        "cargo",
        &["run", "-q", "-p", "central-server"],
        &central_env,
    )?;

    log("iniciando o painel administrativo…");
    let painel = iniciar_em_segundo_plano(
        raiz,
        "cmd",
        &["/C", "pnpm", "--filter", "@loja/admin-web", "dev"],
        &[("VITE_API_URL", "http://127.0.0.1:8081")],
    )?;
    std::fs::write(raiz.join(ARQUIVO_PIDS), format!("{central}\n{painel}\n"))
        .map_err(|_| "não foi possível registrar os processos iniciados".to_string())?;

    std::fs::write(raiz.join(ARQUIVO_PIDS), format!("{central}\n{painel}\n"))
        .map_err(|_| "não foi possível registrar os processos iniciados".to_string())?;
    log("aguarde alguns segundos e abra o painel em:");
    log(&format!("  {PANEL_URL}"));
    let _ = Command::new("cmd")
        .args(["/C", "start", "", PANEL_URL])
        .spawn();
    Ok(())
}

fn parar(raiz: &Path) -> Result<(), String> {
    log("parando o servidor central e o painel iniciados por este lançador…");
    let caminho = raiz.join(ARQUIVO_PIDS);
    match std::fs::read_to_string(&caminho) {
        Ok(texto) => {
            for pid in ler_pids(&texto) {
                // /T encerra também os filhos (cargo, node do Vite). Outros processos não são tocados.
                let _ = Command::new("taskkill")
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .output();
            }
            let _ = std::fs::remove_file(&caminho);
        }
        Err(_) => log("nenhum processo registrado por este lançador."),
    }
    log("parando o PostgreSQL…");
    docker(raiz, &comando_parar_banco())?;
    log("tudo parado. Os dados do banco continuam guardados no volume do Docker.");
    Ok(())
}

fn main() -> ExitCode {
    let acao = match parse_args(env::args().skip(1)) {
        Ok(acao) => acao,
        Err(texto) => {
            println!("{texto}");
            return ExitCode::from(2);
        }
    };
    let inicio = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let raiz = match encontrar_raiz(&inicio).or_else(|| {
        env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .and_then(|d| encontrar_raiz(&d))
    }) {
        Some(raiz) => raiz,
        None => {
            println!("Não encontrei o projeto (pasta com docker-compose.yml e Cargo.toml).");
            println!("Execute o lançador de dentro da pasta do projeto.");
            return ExitCode::from(1);
        }
    };
    let resultado = match acao {
        Acao::Iniciar => iniciar(&raiz),
        Acao::Parar => parar(&raiz),
    };
    match resultado {
        Ok(()) => ExitCode::SUCCESS,
        Err(erro) => {
            println!("[iniciar-loja] erro: {erro}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn default_action_is_start() {
        assert_eq!(parse_args(Vec::<String>::new()).unwrap(), Acao::Iniciar);
    }

    #[test]
    fn stop_flag_is_recognized() {
        assert_eq!(
            parse_args(vec!["--parar".to_string()]).unwrap(),
            Acao::Parar
        );
        assert_eq!(parse_args(vec!["parar".to_string()]).unwrap(), Acao::Parar);
    }

    #[test]
    fn unknown_argument_is_refused_with_help() {
        let erro = parse_args(vec!["--apagar-tudo".to_string()]).unwrap_err();
        assert!(erro.contains("argumento desconhecido"));
        assert!(erro.contains("Uso:"));
    }

    #[test]
    fn pid_file_ignores_garbage_lines() {
        assert_eq!(ler_pids("123\n  456 \nabc\n\n"), vec![123, 456]);
        assert!(ler_pids("").is_empty());
    }

    #[test]
    fn database_must_report_healthy() {
        assert!(banco_saudavel("healthy\n"));
        assert!(!banco_saudavel("starting\n"));
        assert!(!banco_saudavel(""));
    }

    #[test]
    fn compose_commands_touch_only_postgres() {
        assert_eq!(
            comando_subir_banco(),
            vec!["compose", "up", "-d", "postgres"]
        );
        assert_eq!(comando_parar_banco(), vec!["compose", "stop", "postgres"]);
    }

    #[test]
    fn database_url_has_no_secret_beyond_dev_compose() {
        assert!(DATABASE_URL.contains("loja_dev_only"));
        assert!(!DATABASE_URL.contains("producao"));
    }

    #[test]
    fn finds_project_root_walking_up() {
        let base = std::env::temp_dir().join(format!("iniciar-{}", std::process::id()));
        let sub = base.join("a").join("b");
        fs::create_dir_all(&sub).unwrap();
        fs::write(base.join("docker-compose.yml"), "services: {}").unwrap();
        fs::write(base.join("Cargo.toml"), "[workspace]").unwrap();
        assert_eq!(encontrar_raiz(&sub).as_deref(), Some(base.as_path()));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn no_root_when_project_is_absent() {
        let vazio = std::env::temp_dir().join(format!("sem-projeto-{}", std::process::id()));
        fs::create_dir_all(&vazio).unwrap();
        assert!(encontrar_raiz(&vazio).is_none());
        fs::remove_dir_all(&vazio).unwrap();
    }
}
