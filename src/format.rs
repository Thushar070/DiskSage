use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use crate::analyzer::{AnalysisResult, SizeTotal};
use crate::cleanup::{CleanupMode, CleanupPlan, CleanupReport};
use crate::domain::{ByteSize, ScanOptions, UnitSystem};
use crate::duplicates::{DuplicateError, DuplicateReport};
use crate::reports::ReportModel;
use crate::reports::compare::ComparisonResult;
use crate::reports::history::HistoryListing;
use crate::scanner::{ScanError, ScanResult};

const BINARY_UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
const DECIMAL_UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB", "EB"];

/// Formats an integer byte count deterministically for human-readable output.
///
/// Values strictly below the unit base (`1024` for binary, `1000` for decimal)
/// are formatted as exact integer bytes (`e.g. "0 B"`, `"1023 B"`). Larger
/// values are rounded half-up to two decimal places using `u128` arithmetic
/// and promoted to the next unit when rounding reaches the base.
pub fn format_byte_size(size: ByteSize, system: UnitSystem) -> String {
    let bytes = size.as_u64();
    let (base, units): (u128, &[&str]) = match system {
        UnitSystem::Binary => (1024, BINARY_UNITS),
        UnitSystem::Decimal => (1000, DECIMAL_UNITS),
    };

    if (bytes as u128) < base {
        return format!("{bytes} B");
    }

    let bytes_u128 = bytes as u128;
    let mut unit_idx = 0usize;
    let mut divisor = 1u128;

    while unit_idx + 1 < units.len() {
        let Some(next_divisor) = divisor.checked_mul(base) else {
            break;
        };
        if bytes_u128 < next_divisor {
            break;
        }
        divisor = next_divisor;
        unit_idx += 1;
    }

    let mut scaled = (bytes_u128 * 100 + divisor / 2) / divisor;
    if scaled >= base * 100 && unit_idx + 1 < units.len() {
        divisor *= base;
        unit_idx += 1;
        scaled = (bytes_u128 * 100 + divisor / 2) / divisor;
    }

    let whole = scaled / 100;
    let frac = scaled % 100;
    format!("{whole}.{frac:02} {}", units[unit_idx])
}

/// Formats a filesystem path for terminal display without emitting control sequences.
pub fn format_path_for_display(path: &Path) -> String {
    let lossy = path.to_string_lossy();
    let mut sanitized = String::with_capacity(lossy.len());
    for ch in lossy.chars() {
        if ch.is_control() {
            for escaped in ch.escape_default() {
                sanitized.push(escaped);
            }
        } else {
            sanitized.push(ch);
        }
    }
    sanitized
}

/// Formats a `Duration` concisely for CLI summaries.
pub fn format_duration(duration: Duration) -> String {
    let ms = duration.as_millis();
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.2}s", duration.as_secs_f64())
    }
}

/// Formats the filesystem traversal summary for stdout.
pub fn format_scan_summary(options: &ScanOptions, result: &ScanResult) -> String {
    let stats = &result.stats;
    format!(
        "Scan {} ({})\n  root: {}\n  symlinks: {}\n  mounts: {}\n  units: {}\n  entries: {} (files: {}, dirs: {}, symlinks: {}, broken: {}, other: {})\n  skipped mounts: {}, excluded: {}\n  duration: {}\n  errors: {}",
        stats.completeness().as_str(),
        if stats.errors == 0 {
            "all discovered entries inspected"
        } else {
            "some entries could not be inspected"
        },
        format_path_for_display(options.root.as_path()),
        options.symlink_policy.as_str(),
        options.mount_policy.as_str(),
        options.unit_system.as_str(),
        stats.entries_processed,
        stats.files,
        stats.directories,
        stats.symlinks,
        stats.broken_symlinks,
        stats.other_entries,
        stats.skipped_mount_boundaries,
        stats.skipped_exclusions,
        format_duration(result.duration),
        stats.errors,
    )
}

/// Formats a `SizeTotal`, marking overflow explicitly if it occurred.
pub fn format_size_total(total: SizeTotal, system: UnitSystem) -> String {
    let formatted = format_byte_size(total.bytes, system);
    if total.overflowed {
        format!("{formatted} (overflowed)")
    } else {
        formatted
    }
}

/// Formats the full Phase 3 storage analysis summary for stdout.
pub fn format_analysis_summary(options: &ScanOptions, analysis: &AnalysisResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Analysis {} (root: {})",
        analysis.completeness.as_str(),
        format_path_for_display(&analysis.root),
    );
    let _ = writeln!(
        out,
        "  unique logical size: {} ({} B)",
        format_size_total(analysis.total_unique_size, options.unit_system),
        analysis.total_unique_size.bytes.as_u64(),
    );
    let _ = writeln!(
        out,
        "  apparent logical size: {} ({} B)",
        format_size_total(analysis.total_apparent_size, options.unit_system),
        analysis.total_apparent_size.bytes.as_u64(),
    );
    let _ = writeln!(
        out,
        "  files: {}, directories: {}, hard links deduplicated: {}",
        analysis.total_files, analysis.total_directories, analysis.hard_links_deduplicated,
    );

    append_largest_entries(&mut out, options, analysis);

    let _ = writeln!(out, "Extension distribution:");
    if analysis.distribution.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for ext in &analysis.distribution {
            let _ = writeln!(
                out,
                "  {:<16} {:>6} files  {}",
                ext.category,
                ext.file_count,
                format_size_total(ext.unique_size, options.unit_system),
            );
        }
    }

    out.trim_end().to_owned()
}

/// Formats the Phase 3 largest files and directories summary for stdout.
pub fn format_largest_summary(options: &ScanOptions, analysis: &AnalysisResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Largest entries ({}, root: {})",
        analysis.completeness.as_str(),
        format_path_for_display(&analysis.root),
    );
    append_largest_entries(&mut out, options, analysis);
    out.trim_end().to_owned()
}

fn append_largest_entries(out: &mut String, options: &ScanOptions, analysis: &AnalysisResult) {
    let _ = writeln!(out, "Largest files:");
    if analysis.largest_files.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for file in &analysis.largest_files {
            let _ = writeln!(
                out,
                "  {:>12}  {}",
                format_byte_size(file.logical_size, options.unit_system),
                format_path_for_display(&file.path),
            );
        }
    }

    let _ = writeln!(out, "Largest directories:");
    if analysis.largest_directories.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for dir in &analysis.largest_directories {
            let _ = writeln!(
                out,
                "  {:>12}  {} [{}]",
                format_size_total(dir.unique_size, options.unit_system),
                format_path_for_display(&dir.path),
                dir.completeness.as_str(),
            );
        }
    }
}

/// Formats traversal errors for stderr without emitting raw control characters.
pub fn format_scan_errors(errors: &[ScanError]) -> String {
    let mut out = String::new();
    for err in errors {
        out.push_str("warning: ");
        out.push_str(&err.to_string());
        out.push('\n');
    }
    out
}

/// Formats duplicate-verification errors for stderr without emitting raw control characters.
pub fn format_duplicate_errors(errors: &[DuplicateError]) -> String {
    let mut out = String::new();
    for err in errors {
        out.push_str("warning: ");
        out.push_str(&err.to_string());
        out.push('\n');
    }
    out
}

/// Formats the Phase 5 duplicate-detection report for stdout.
pub fn format_duplicates_report(options: &ScanOptions, report: &DuplicateReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Duplicates {} (algorithm: {}, root: {})",
        report.completeness.as_str(),
        report.algorithm,
        format_path_for_display(options.root.as_path()),
    );
    let _ = writeln!(
        out,
        "  confirmed groups: {}, duplicate files: {}",
        report.total_groups, report.total_duplicate_files,
    );
    let _ = writeln!(
        out,
        "  total duplicate size: {} ({} B)",
        format_size_total(report.total_logical_size, options.unit_system),
        report.total_logical_size.bytes.as_u64(),
    );
    let _ = writeln!(
        out,
        "  reclaimable size: {} ({} B)",
        format_size_total(report.total_reclaimable_size, options.unit_system),
        report.total_reclaimable_size.bytes.as_u64(),
    );
    let _ = writeln!(
        out,
        "  files hashed: {}, hard links deduplicated: {}, verification errors: {}",
        report.files_hashed,
        report.hard_links_skipped,
        report.errors.len(),
    );

    if report.groups.is_empty() {
        let _ = writeln!(out, "No duplicate files found.");
    } else {
        for (idx, group) in report.groups.iter().enumerate() {
            let _ = writeln!(
                out,
                "Group {} ({} each, {} files, reclaimable: {}, blake3: {}):",
                idx + 1,
                format_byte_size(group.file_size, options.unit_system),
                group.files.len(),
                format_size_total(group.reclaimable_size, options.unit_system),
                group.digest_hex,
            );
            for file in &group.files {
                let _ = write!(out, "  {}", format_path_for_display(&file.path));
                if !file.hard_link_paths.is_empty() {
                    let links: Vec<String> = file
                        .hard_link_paths
                        .iter()
                        .map(|p| format_path_for_display(p))
                        .collect();
                    let _ = write!(out, " [hard links: {}]", links.join(", "));
                }
                let _ = writeln!(out);
            }
        }
    }

    out.trim_end().to_owned()
}

/// Formats a signed byte delta using the selected `UnitSystem`.
pub fn format_signed_bytes_delta(delta: i128, system: UnitSystem) -> String {
    if delta == 0 {
        return "0 B".to_owned();
    }
    let sign = if delta > 0 { "+" } else { "-" };
    let abs = delta.unsigned_abs();
    let clamped = abs.min(u64::MAX as u128) as u64;
    format!("{sign}{}", format_byte_size(ByteSize::new(clamped), system))
}

/// Formats a `HistoryListing` for CLI stdout.
pub fn format_history_listing(listing: &HistoryListing, system: UnitSystem) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Scan history ({} records):", listing.records.len());
    if listing.records.is_empty() {
        let _ = writeln!(out, "  (no saved history records)");
    } else {
        for rec in &listing.records {
            let _ = writeln!(
                out,
                "  {}  [{}]  ts={}  {}  files={} dirs={}  root={}",
                rec.id,
                rec.completeness,
                rec.generated_at_unix_secs,
                format_byte_size(ByteSize::new(rec.unique_logical_bytes), system),
                rec.total_files,
                rec.total_directories,
                rec.root_display,
            );
        }
    }
    out.trim_end().to_owned()
}

/// Formats a single stored `ReportModel` summary for `history --show`.
pub fn format_stored_report_summary(report: &ReportModel, system: UnitSystem) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Report (schema v{}, {}, ts={})",
        report.schema_version, report.completeness, report.generated_at_unix_secs
    );
    let _ = writeln!(out, "  root: {}", report.root.display);
    let _ = writeln!(
        out,
        "  unique logical size: {} ({} B)",
        format_byte_size(ByteSize::new(report.summary.unique_logical_bytes), system),
        report.summary.unique_logical_bytes
    );
    let _ = writeln!(
        out,
        "  apparent logical size: {} ({} B)",
        format_byte_size(ByteSize::new(report.summary.apparent_logical_bytes), system),
        report.summary.apparent_logical_bytes
    );
    let _ = writeln!(
        out,
        "  files: {}, directories: {}, errors: {}",
        report.summary.total_files, report.summary.total_directories, report.summary.error_count
    );
    out.trim_end().to_owned()
}

/// Formats a `ComparisonResult` for CLI stdout.
pub fn format_comparison(cmp: &ComparisonResult, system: UnitSystem) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Comparison:\n  A (older): {} (ts={})\n  B (newer): {} (ts={})",
        cmp.older_root, cmp.older_timestamp, cmp.newer_root, cmp.newer_timestamp
    );
    for w in &cmp.warnings {
        let _ = writeln!(out, "  warning: {w}");
    }
    let _ = writeln!(
        out,
        "  unique size delta: {} ({:+} B)",
        format_signed_bytes_delta(cmp.unique_bytes_delta, system),
        cmp.unique_bytes_delta
    );
    let _ = writeln!(
        out,
        "  apparent size delta: {} ({:+} B)",
        format_signed_bytes_delta(cmp.apparent_bytes_delta, system),
        cmp.apparent_bytes_delta
    );
    let _ = writeln!(
        out,
        "  files delta: {:+}, directories delta: {:+}",
        cmp.files_delta, cmp.directories_delta
    );
    let _ = writeln!(
        out,
        "  directories: +{} added, -{} removed, ~{} changed",
        cmp.added_directories.len(),
        cmp.removed_directories.len(),
        cmp.changed_directories.len()
    );
    for d in cmp.changed_directories.iter().take(10) {
        let _ = writeln!(
            out,
            "    ~ {} ({}, {:+} files)",
            d.path,
            format_signed_bytes_delta(d.unique_bytes_delta, system),
            d.files_delta
        );
    }
    out.trim_end().to_owned()
}

/// Formats a `CleanupPlan` for dry-run preview or confirmation display.
pub fn format_cleanup_plan(plan: &CleanupPlan, mode: CleanupMode, system: UnitSystem) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Cleanup plan ({}):", mode.label());
    let _ = writeln!(
        out,
        "  candidates: {}, total size: {}, estimated reclaimable: {}, rejected: {}",
        plan.candidates.len(),
        format_byte_size(plan.total_candidate_bytes, system),
        format_byte_size(plan.total_reclaimable_bytes, system),
        plan.rejected.len(),
    );

    if plan.candidates.is_empty() && plan.rejected.is_empty() {
        let _ = writeln!(out, "  No cleanup candidates found.");
    }

    for candidate in &plan.candidates {
        let _ = writeln!(
            out,
            "  [{}] {} — {} (reclaimable: {}) | {}",
            candidate.category.label(),
            format_path_for_display(&candidate.path),
            format_byte_size(candidate.size, system),
            format_byte_size(candidate.reclaimable_size, system),
            candidate.reason,
        );
        if let Some(note) = &candidate.safety_note {
            let _ = writeln!(out, "      note: {note}");
        }
    }

    for rejected in &plan.rejected {
        let _ = writeln!(
            out,
            "  REJECTED: {} — {}",
            format_path_for_display(&rejected.path),
            rejected.reason
        );
    }

    out.trim_end().to_owned()
}

/// Formats a `CleanupReport` after executing (or dry-running) cleanup.
pub fn format_cleanup_report(report: &CleanupReport, system: UnitSystem) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Cleanup report ({}):", report.mode.label());
    let _ = writeln!(
        out,
        "  succeeded: {}, failed: {}, skipped: {}, reclaimed: {} / {}",
        report.succeeded_count,
        report.failed_count,
        report.skipped_count,
        format_byte_size(report.reclaimed_bytes, system),
        format_byte_size(report.attempted_bytes, system),
    );
    for item in &report.results {
        let _ = writeln!(
            out,
            "  [{}] {} ({}) — {}",
            item.status.label(),
            format_path_for_display(&item.path),
            format_byte_size(item.reclaimable_size, system),
            item.detail,
        );
    }
    out.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_byte_formatting_boundaries_and_rounding() {
        assert_eq!(format_byte_size(ByteSize::ZERO, UnitSystem::Binary), "0 B");
        assert_eq!(
            format_byte_size(ByteSize::new(1023), UnitSystem::Binary),
            "1023 B"
        );
        assert_eq!(
            format_byte_size(ByteSize::new(1024), UnitSystem::Binary),
            "1.00 KiB"
        );
        assert_eq!(
            format_byte_size(ByteSize::new(1536), UnitSystem::Binary),
            "1.50 KiB"
        );
        // 1024 * 1024 - 1 = 1048575 -> 1023.999... KiB -> promotes to 1.00 MiB
        assert_eq!(
            format_byte_size(ByteSize::new(1_048_575), UnitSystem::Binary),
            "1.00 MiB"
        );
        assert_eq!(
            format_byte_size(ByteSize::new(1_048_576), UnitSystem::Binary),
            "1.00 MiB"
        );
        assert_eq!(
            format_byte_size(ByteSize::new(u64::MAX), UnitSystem::Binary),
            "16.00 EiB"
        );
    }

    #[test]
    fn decimal_byte_formatting_boundaries_and_rounding() {
        assert_eq!(
            format_byte_size(ByteSize::new(999), UnitSystem::Decimal),
            "999 B"
        );
        assert_eq!(
            format_byte_size(ByteSize::new(1000), UnitSystem::Decimal),
            "1.00 KB"
        );
        // 999_999 -> 999.999 KB -> promotes to 1.00 MB
        assert_eq!(
            format_byte_size(ByteSize::new(999_999), UnitSystem::Decimal),
            "1.00 MB"
        );
        assert_eq!(
            format_byte_size(ByteSize::new(u64::MAX), UnitSystem::Decimal),
            "18.45 EB"
        );
    }

    #[test]
    fn path_display_escapes_control_characters() {
        let malicious = Path::new("/tmp/bad\x1b[31m\nname");
        let rendered = format_path_for_display(malicious);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\n'));
        assert!(rendered.contains("\\u{1b}"));
        assert!(rendered.contains("\\n"));
    }
}
