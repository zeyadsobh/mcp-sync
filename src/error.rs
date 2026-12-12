use crate::model::ClientId;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Exit codes used by the `mcp-sync` CLI.
pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_CONFLICT: i32 = 2;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("manifest validation error: {0}")]
    InvalidManifest(String),

    #[error("plaintext secret refused in {location}: {detail}")]
    PlaintextSecret { location: String, detail: String },

    #[error("invalid client config ({client}) at {path}: {detail}")]
    InvalidClientConfig {
        client: ClientId,
        path: PathBuf,
        detail: String,
    },

    #[error("invalid secret variable name '{0}': must match ^[A-Z_][A-Z0-9_]*$")]
    InvalidSecretName(String),

    #[error("secret value cannot be empty")]
    EmptySecretValue,

    #[error("secret vault error: {0}")]
    Vault(String),

    #[error(
        "{store} is not available: {detail}\n{hint}\n\
         Or opt in to plain-text file storage with `mcp-sync secret store file` (read the README's trade-offs first)."
    )]
    SecretStoreUnavailable {
        store: &'static str,
        hint: &'static str,
        detail: String,
    },

    #[error("settings error: {0}")]
    Settings(String),

    #[error("daemon error: {0}")]
    Daemon(String),

    #[error("watcher is already running (lock held at {0})")]
    AlreadyRunning(PathBuf),

    #[error("I/O error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Windows security API error ({operation}): win32 code {code}")]
    WindowsSecurity { operation: &'static str, code: u32 },

    #[error("watch error: {0}")]
    Watch(String),
}

pub type Result<T> = std::result::Result<T, SyncError>;

impl SyncError {
    pub fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }

    pub fn client_config(
        client: ClientId,
        path: impl AsRef<Path>,
        detail: impl Into<String>,
    ) -> Self {
        Self::InvalidClientConfig {
            client,
            path: path.as_ref().to_path_buf(),
            detail: detail.into(),
        }
    }
}

/// Describe a TOML parse error by line, column and a fixed reason only.
///
/// `toml_edit`'s `Display` quotes the offending source line, and a client's TOML file
/// can hold literal secrets, so the default message must never reach a log or terminal.
/// `message()` is a fixed category today ("duplicate key", "invalid string", and so
/// on), but a future version could add source text, so only known reasons are passed
/// through; anything else becomes "invalid TOML".
pub(crate) fn describe_toml_error(source: &str, err: &toml_edit::TomlError) -> String {
    let reason = safe_toml_reason(err.message());
    match err.span() {
        Some(span) => {
            let before = &source[..span.start.min(source.len())];
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            format!("line {line}, column {column}: {reason}")
        }
        None => reason.to_string(),
    }
}

/// The reason part of a TOML error if it is one of the parser's fixed descriptions,
/// otherwise a generic one. The parser appends ", expected ..." with literal tokens
/// (`` `=` ``, `` `]` ``), which are kept only when they are short punctuation or words.
fn safe_toml_reason(message: &str) -> &str {
    const KNOWN: &[&str] = &[
        "duplicate key",
        "invalid ",
        "unclosed ",
        "unexpected ",
        "missing ",
        "key with no value",
        "recursion limit",
        "integer number overflowed",
        "floating-point number overflowed",
        "cannot extend value of type ",
    ];
    let (head, expected) = match message.split_once(", expected ") {
        Some((h, e)) => (h, Some(e)),
        None => (message, None),
    };
    let head_ok = KNOWN.iter().any(|k| head.starts_with(k))
        && head.len() <= 64
        && head
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == ' ' || c == '-');
    let expected_ok = expected.is_none_or(|e| {
        e.len() <= 120
            && e.split(", ").all(|tok| {
                tok.len() <= 24
                    && (tok.starts_with('`') && tok.ends_with('`') && tok.len() <= 8
                        || tok
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c == ' ' || c == '-'))
            })
    });
    if head_ok && expected_ok {
        message
    } else {
        "invalid TOML"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_reasons_pass_through_only_when_fixed() {
        for ok in [
            "duplicate key",
            "invalid basic string, expected `\"`",
            "unclosed array, expected `]`",
            "key with no value, expected `=`",
            "invalid datetime",
            "cannot extend value of type table with a dotted key",
        ] {
            assert_eq!(safe_toml_reason(ok), ok);
        }
        for bad in [
            "duplicate key `fake-token-ghp_abc`",
            "duplicate key fake_token_ghp_abc",
            "invalid value fake-token-ghp-abcdefghijklmnopqrstuvwxyz-0123456789-abcdefghijklmnop",
            "some new message: fake-token",
            "invalid string, expected `fake-token-ghp`",
        ] {
            assert_eq!(safe_toml_reason(bad), "invalid TOML", "{bad}");
        }
    }
}
