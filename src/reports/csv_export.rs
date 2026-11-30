use std::io;

use crate::error::AppError;
use crate::reports::ReportModel;

const CSV_HEADERS: &[&str] = &[
    "record_type",
    "path",
    "category_or_kind",
    "completeness",
    "unique_bytes",
    "apparent_bytes",
    "file_count",
    "dir_count",
    "detail",
];

/// Serializes a `ReportModel` into deterministic RFC-4180 CSV bytes.
pub fn to_csv_bytes(report: &ReportModel) -> Result<Vec<u8>, AppError> {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());

    writer.write_record(CSV_HEADERS).map_err(csv_err)?;

    writer
        .write_record([
            "summary",
            &report.root.display,
            "root",
            &report.completeness,
            &report.summary.unique_logical_bytes.to_string(),
            &report.summary.apparent_logical_bytes.to_string(),
            &report.summary.total_files.to_string(),
            &report.summary.total_directories.to_string(),
            &format!("schema_v={}", report.schema_version),
        ])
        .map_err(csv_err)?;

    for dir in &report.directories {
        writer
            .write_record([
                "directory",
                &dir.path.display,
                "directory",
                &dir.completeness,
                &dir.unique_bytes.to_string(),
                &dir.apparent_bytes.to_string(),
                &dir.file_count.to_string(),
                &dir.dir_count.to_string(),
                "",
            ])
            .map_err(csv_err)?;
    }

    for file in &report.largest_files {
        writer
            .write_record([
                "largest_file",
                &file.path.display,
                "file",
                &report.completeness,
                &file.logical_bytes.to_string(),
                &file.logical_bytes.to_string(),
                "1",
                "0",
                "",
            ])
            .map_err(csv_err)?;
    }

    for ext in &report.distribution {
        writer
            .write_record([
                "extension",
                "",
                &ext.category,
                &report.completeness,
                &ext.unique_bytes.to_string(),
                &ext.apparent_bytes.to_string(),
                &ext.file_count.to_string(),
                "0",
                "",
            ])
            .map_err(csv_err)?;
    }

    if let Some(dup) = &report.duplicates {
        for group in &dup.groups {
            let paths: Vec<&str> = group.files.iter().map(|f| f.display.as_str()).collect();
            writer
                .write_record([
                    "duplicate_group",
                    &group.digest_hex,
                    &dup.algorithm,
                    &dup.completeness,
                    &group.file_bytes.to_string(),
                    &group.reclaimable_bytes.to_string(),
                    &group.files.len().to_string(),
                    "0",
                    &paths.join(" | "),
                ])
                .map_err(csv_err)?;
        }
    }

    for err in &report.errors {
        writer
            .write_record([
                "error",
                "",
                "warning",
                &report.completeness,
                "0",
                "0",
                "0",
                "0",
                err,
            ])
            .map_err(csv_err)?;
    }

    writer.into_inner().map_err(|err| AppError::Io {
        operation: "finalize CSV report",
        path: None,
        source: err.into_error(),
    })
}

fn csv_err(err: csv::Error) -> AppError {
    AppError::Io {
        operation: "write CSV report",
        path: None,
        source: io::Error::new(io::ErrorKind::InvalidData, err),
    }
}
