use std::path::PathBuf;
use thiserror::Error;

/// Core error type shared across AgentSweep crates.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error{}: {source}", path.as_ref().map(|p| format!(" at {}", p.display())).unwrap_or_default())]
    Io {
        path: Option<PathBuf>,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML configuration: {0}")]
    ConfigParse(#[from] toml::de::Error),

    #[error("failed to serialize TOML configuration: {0}")]
    ConfigSerialize(#[from] toml::ser::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("unable to determine OS application configuration directory")]
    ConfigDirUnavailable,

    #[error("operation was cancelled")]
    Cancelled,

    #[error("invalid path {}: {reason}", path.display())]
    InvalidPath { path: PathBuf, reason: String },

    #[error("{0}")]
    Other(String),
}

impl CoreError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    pub fn io_plain(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
