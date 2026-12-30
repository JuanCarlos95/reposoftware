//! Leitura de segredos digitados ou redirecionados para os comandos administrativos.
//!
//! Lê apenas a primeira linha, em bytes. Remove o BOM UTF-8 do início (o PowerShell 5.1 pode
//! acrescentá-lo ao enviar texto por pipe) e o fim de linha (LF ou CRLF). Não remove espaços:
//! eles podem fazer parte da senha.

use anyhow::{bail, Result};
use std::io::BufRead;

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Lê a primeira linha de `reader` e devolve o segredo.
pub fn read_password_from(mut reader: impl BufRead) -> Result<String> {
    let mut raw = Vec::new();
    reader.read_until(b'\n', &mut raw)?;
    parse_password_line(&raw)
}

/// Converte a primeira linha em bytes em senha. Função pura, para teste.
pub fn parse_password_line(raw: &[u8]) -> Result<String> {
    let raw = raw.strip_prefix(UTF8_BOM).unwrap_or(raw);
    let line = raw.strip_suffix(b"\n").unwrap_or(raw);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = match std::str::from_utf8(line) {
        Ok(text) => text,
        Err(_) => bail!("password must be valid UTF-8"),
    };
    if text.is_empty() {
        bail!("password must be provided on stdin");
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_line_is_the_password() {
        assert_eq!(parse_password_line(b"24250011\n").unwrap(), "24250011");
    }

    #[test]
    fn crlf_line_ending_is_removed() {
        assert_eq!(parse_password_line(b"24250011\r\n").unwrap(), "24250011");
    }

    #[test]
    fn utf8_bom_from_powershell_is_removed() {
        let raw = [UTF8_BOM, b"24250011\r\n"].concat();
        assert_eq!(parse_password_line(&raw).unwrap(), "24250011");
    }

    #[test]
    fn bom_without_newline_is_still_removed() {
        let raw = [UTF8_BOM, b"abcdefgh"].concat();
        assert_eq!(parse_password_line(&raw).unwrap(), "abcdefgh");
    }

    #[test]
    fn inner_and_trailing_spaces_are_kept() {
        assert_eq!(parse_password_line(b"ab cd \n").unwrap(), "ab cd ");
    }

    #[test]
    fn only_the_first_line_is_read() {
        let mut stream: &[u8] = b"primeira\nsegunda\n";
        assert_eq!(read_password_from(&mut stream).unwrap(), "primeira");
    }

    #[test]
    fn empty_input_is_refused() {
        assert!(parse_password_line(b"\n").is_err());
        assert!(parse_password_line(b"").is_err());
        assert!(parse_password_line(&[UTF8_BOM, b"\r\n"].concat()).is_err());
    }

    #[test]
    fn invalid_utf8_is_refused() {
        assert!(parse_password_line(&[0xFF, 0xFE, b'\n']).is_err());
    }

    #[test]
    fn accented_passwords_survive() {
        assert_eq!(
            parse_password_line("sênha-ção\r\n".as_bytes()).unwrap(),
            "sênha-ção"
        );
    }
}
