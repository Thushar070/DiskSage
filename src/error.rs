use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::format::format_path_for_display;

/// Process exit code for invalid CLI arguments or usage errors.
pub const EXIT_USAGE: u8 = 2;

/// Process exit code for invalid or inaccessible target paths.
pub const EXIT_INVALID_PATH: u8 = 3;

/// Process exit code for operations cancelled via interrupt signal (128 + SIGINT).
pub const EXIT_CANCELLED: u8 = 130;

/// Specific reason a user-supplied path failed validation.
#[derive(Debug)]
pub enum PathValidationError {
    Empty,
    NotFound,
    BrokenSymlink,
    NotADirectory,
    PermissionDenied,
    Metadata(io::Error),
}

impl fmt::Display for PathValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("path must not be empty"),
            Self::NotFound => f.write_str("path does not exist"),
            Self::BrokenSymlink => f.write_str("symbolic link target does not exist"),
            Self::NotADirectory => f.write_str("path is not a directory"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::Metadata(err) => write!(f, "failed to inspect path metadata: {err}"),
        }
    }
}

impl Error for PathValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Metadata(err) => Some(err),
            _ => None,
        }
    }
}

/// Top-level structured application error.
#[derive(Debug)]
pub enum AppError {
    CliUsage(String),
    InvalidPath {
        path: PathBuf,
        reason: PathValidationError,
    },
    Io {
        operation: &'static str,
        path: Option<PathBuf>,
        source: io::Error,
    },
    Cancelled,
}

impl AppError {
    /// Maps the error to a deterministic process exit code.
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::CliUsage(_) => ExitCode::from(EXIT_USAGE),
            Self::InvalidPath { .. } => ExitCode::from(EXIT_INVALID_PATH),
            Self::Io { .. } => ExitCode::FAILURE,
            Self::Cancelled => ExitCode::from(EXIT_CANCELLED),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CliUsage(msg) => f.write_str(msg),
            Self::InvalidPath { path, reason } => {
                write!(
                    f,
                    "invalid path '{}': {reason}",
                    format_path_for_display(path)
                )
            }
            Self::Io {
                operation,
                path: Some(path),
                source,
            } => write!(
                f,
                "{operation} failed for '{}': {source}",
                format_path_for_display(path)
            ),
            Self::Io {
                operation,
                path: None,
                source,
            } => write!(f, "{operation} failed: {source}"),
            Self::Cancelled => f.write_str("operation cancelled by interrupt signal"),
        }
    }
}

impl Error for AppError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CliUsage(_) | Self::Cancelled => None,
            Self::InvalidPath { reason, .. } => Some(reason),
            Self::Io { source, .. } => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_mapping_is_consistent() {
        assert_eq!(
            AppError::CliUsage("bad flag".to_owned()).exit_code(),
            ExitCode::from(EXIT_USAGE)
        );
        assert_eq!(
            AppError::InvalidPath {
                path: PathBuf::from("/missing"),
                reason: PathValidationError::NotFound,
            }
            .exit_code(),
            ExitCode::from(EXIT_INVALID_PATH)
        );
        assert_eq!(
            AppError::Io {
                operation: "write stdout",
                path: None,
                source: io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"),
            }
            .exit_code(),
            ExitCode::FAILURE
        );
        assert_eq!(
            AppError::Cancelled.exit_code(),
            ExitCode::from(EXIT_CANCELLED)
        );
    }

    #[test]
    fn error_display_and_source_preserve_context() {
        let io_err = io::Error::other("disk error");
        let path_err = AppError::InvalidPath {
            path: PathBuf::from("/tmp/x\x1b[31my"),
            reason: PathValidationError::Metadata(io_err),
        };
        let rendered = path_err.to_string();
        assert!(rendered.contains("invalid path"));
        assert!(!rendered.contains('\x1b'));
        assert!(path_err.source().is_some());
    }
}
