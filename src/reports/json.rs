use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::Path;

use crate::error::AppError;
use crate::reports::{MAX_REPORT_INPUT_BYTES, REPORT_SCHEMA_VERSION, ReportModel};

/// Serializes a `ReportModel` to pretty-printed JSON.
pub fn to_json_bytes(report: &ReportModel) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec_pretty(report).map_err(|err| AppError::Io {
        operation: "serialize JSON report",
        path: None,
        source: io::Error::new(io::ErrorKind::InvalidData, err),
    })
}

/// Safely reads and validates a versioned JSON `ReportModel` from disk.
pub fn read_json_report(path: &Path) -> Result<ReportModel, AppError> {
    let meta = fs::metadata(path).map_err(|source| AppError::Io {
        operation: "inspect JSON report",
        path: Some(path.to_path_buf()),
        source,
    })?;

    if meta.len() > MAX_REPORT_INPUT_BYTES {
        return Err(AppError::Io {
            operation: "read JSON report",
            path: Some(path.to_path_buf()),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "report exceeds maximum allowed size ({} > {} bytes)",
                    meta.len(),
                    MAX_REPORT_INPUT_BYTES
                ),
            ),
        });
    }

    let file = File::open(path).map_err(|source| AppError::Io {
        operation: "open JSON report",
        path: Some(path.to_path_buf()),
        source,
    })?;
    let reader = BufReader::new(file.take(MAX_REPORT_INPUT_BYTES));
    let report: ReportModel = serde_json::from_reader(reader).map_err(|err| AppError::Io {
        operation: "parse JSON report",
        path: Some(path.to_path_buf()),
        source: io::Error::new(io::ErrorKind::InvalidData, err),
    })?;

    if report.schema_version != REPORT_SCHEMA_VERSION {
        return Err(AppError::Io {
            operation: "validate JSON report schema",
            path: Some(path.to_path_buf()),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unsupported report schema version {} (expected {})",
                    report.schema_version, REPORT_SCHEMA_VERSION
                ),
            ),
        });
    }

    Ok(report)
}
