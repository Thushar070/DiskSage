use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use rayon::prelude::*;

use crate::analyzer::SizeTotal;
use crate::domain::ByteSize;
use crate::format::format_path_for_display;
use crate::scanner::{EntryKind, ScanCompleteness, ScanEntry, ScanResult};

/// Fixed 64 KiB streaming read buffer size per worker.
pub const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Default upper bound on concurrent hashing workers.
pub const DEFAULT_MAX_WORKERS: usize = 8;

/// Hard upper bound on configurable hashing workers.
pub const MAX_WORKERS_CAP: usize = 32;

/// Digest algorithm used for content verification.
pub const DIGEST_ALGORITHM: &str = "BLAKE3";

/// Bounded concurrency configuration for duplicate hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParallelConfig {
    pub workers: usize,
}

impl ParallelConfig {
    pub fn new(workers: usize) -> Self {
        Self {
            workers: workers.clamp(1, MAX_WORKERS_CAP),
        }
    }

    /// Maximum combined streaming-buffer memory across all workers.
    pub const fn max_buffer_bytes(self) -> usize {
        self.workers * HASH_BUFFER_SIZE
    }
}

impl Default for ParallelConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        Self::new(cpus.min(DEFAULT_MAX_WORKERS))
    }
}

/// A confirmed duplicate file entry (representing one unique underlying inode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub hard_link_paths: Vec<PathBuf>,
}

/// A confirmed group of distinct files sharing identical verified content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub digest_hex: String,
    pub file_size: ByteSize,
    pub files: Vec<DuplicateFile>,
    pub total_logical_size: SizeTotal,
    pub reclaimable_size: SizeTotal,
}

/// Specific reason a candidate file could not be verified.
#[derive(Debug)]
pub enum DuplicateErrorKind {
    NotFound,
    PermissionDenied,
    ChangedDuringHashing,
    Cancelled,
    Io(io::Error),
}

impl fmt::Display for DuplicateErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("file disappeared before hashing"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::ChangedDuringHashing => {
                f.write_str("file changed during hashing; excluded from confirmed duplicates")
            }
            Self::Cancelled => f.write_str("hashing cancelled before completion"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

/// Non-fatal verification error for a duplicate candidate.
#[derive(Debug)]
pub struct DuplicateError {
    pub path: PathBuf,
    pub kind: DuplicateErrorKind,
}

impl fmt::Display for DuplicateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hash '{}': {}",
            format_path_for_display(&self.path),
            self.kind
        )
    }
}

/// Complete duplicate-detection report derived from a `ScanResult`.
#[derive(Debug)]
pub struct DuplicateReport {
    pub algorithm: &'static str,
    pub groups: Vec<DuplicateGroup>,
    pub total_groups: u64,
    pub total_duplicate_files: u64,
    pub total_logical_size: SizeTotal,
    pub total_reclaimable_size: SizeTotal,
    pub files_hashed: u64,
    pub hard_links_skipped: u64,
    pub errors: Vec<DuplicateError>,
    pub completeness: ScanCompleteness,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum InodeBucketKey {
    Inode(u64, u64),
    Path(PathBuf),
}

struct CandidateInode {
    representative: PathBuf,
    hard_link_paths: Vec<PathBuf>,
}

struct HashedCandidate {
    size: ByteSize,
    candidate: CandidateInode,
    outcome: Result<[u8; 32], DuplicateErrorKind>,
}

/// Sequential reference implementation for duplicate-content detection.
pub fn find_duplicates(scan: &ScanResult) -> DuplicateReport {
    let cancel = AtomicBool::new(false);
    find_duplicates_parallel_with_cancel(scan, ParallelConfig::new(1), &cancel)
}

/// Bounded parallel duplicate-content detection using a dedicated Rayon pool.
pub fn find_duplicates_parallel(scan: &ScanResult, config: ParallelConfig) -> DuplicateReport {
    let cancel = AtomicBool::new(false);
    find_duplicates_parallel_with_cancel(scan, config, &cancel)
}

/// Bounded parallel duplicate-content detection supporting cooperative cancellation.
pub fn find_duplicates_parallel_with_cancel(
    scan: &ScanResult,
    config: ParallelConfig,
    cancel: &AtomicBool,
) -> DuplicateReport {
    let mut size_buckets: BTreeMap<u64, Vec<&ScanEntry>> = BTreeMap::new();
    for entry in &scan.entries {
        if entry.kind == EntryKind::RegularFile {
            size_buckets
                .entry(entry.logical_size.as_u64())
                .or_default()
                .push(entry);
        }
    }

    let mut hard_links_skipped = 0u64;
    let mut work_items: Vec<(ByteSize, CandidateInode)> = Vec::new();

    for (size, mut entries) in size_buckets {
        if entries.len() < 2 {
            continue;
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let candidates = group_by_inode(&entries, &mut hard_links_skipped);
        if candidates.len() < 2 {
            continue;
        }
        let expected_size = ByteSize::new(size);
        for candidate in candidates {
            work_items.push((expected_size, candidate));
        }
    }

    let hashed_items = hash_work_items(work_items, config, cancel);
    build_report(scan, hashed_items, hard_links_skipped, cancel)
}

fn hash_work_items(
    work_items: Vec<(ByteSize, CandidateInode)>,
    config: ParallelConfig,
    cancel: &AtomicBool,
) -> Vec<HashedCandidate> {
    if config.workers <= 1 || work_items.len() < 2 {
        let mut buf = vec![0u8; HASH_BUFFER_SIZE];
        return work_items
            .into_iter()
            .map(|(size, candidate)| {
                let outcome =
                    hash_file_streaming(&candidate.representative, size, &mut buf, cancel);
                HashedCandidate {
                    size,
                    candidate,
                    outcome,
                }
            })
            .collect();
    }

    let Ok(pool) = rayon::ThreadPoolBuilder::new()
        .num_threads(config.workers)
        .build()
    else {
        // Fall back to sequential execution if OS thread creation fails.
        let mut buf = vec![0u8; HASH_BUFFER_SIZE];
        return work_items
            .into_iter()
            .map(|(size, candidate)| {
                let outcome =
                    hash_file_streaming(&candidate.representative, size, &mut buf, cancel);
                HashedCandidate {
                    size,
                    candidate,
                    outcome,
                }
            })
            .collect();
    };

    pool.install(|| {
        work_items
            .into_par_iter()
            .map_init(
                || vec![0u8; HASH_BUFFER_SIZE],
                |buf, (size, candidate)| {
                    let outcome = hash_file_streaming(&candidate.representative, size, buf, cancel);
                    HashedCandidate {
                        size,
                        candidate,
                        outcome,
                    }
                },
            )
            .collect()
    })
}

fn build_report(
    scan: &ScanResult,
    hashed_items: Vec<HashedCandidate>,
    hard_links_skipped: u64,
    cancel: &AtomicBool,
) -> DuplicateReport {
    let mut by_size_and_digest: BTreeMap<(u64, [u8; 32]), Vec<DuplicateFile>> = BTreeMap::new();
    let mut errors = Vec::new();
    let mut files_hashed = 0u64;
    let mut any_cancelled = cancel.load(AtomicOrdering::Relaxed);

    for item in hashed_items {
        match item.outcome {
            Ok(digest) => {
                files_hashed = files_hashed.saturating_add(1);
                by_size_and_digest
                    .entry((item.size.as_u64(), digest))
                    .or_default()
                    .push(DuplicateFile {
                        path: item.candidate.representative,
                        hard_link_paths: item.candidate.hard_link_paths,
                    });
            }
            Err(DuplicateErrorKind::Cancelled) => {
                any_cancelled = true;
                errors.push(DuplicateError {
                    path: item.candidate.representative,
                    kind: DuplicateErrorKind::Cancelled,
                });
            }
            Err(kind) => {
                files_hashed = files_hashed.saturating_add(1);
                errors.push(DuplicateError {
                    path: item.candidate.representative,
                    kind,
                });
            }
        }
    }

    errors.sort_by(|a, b| a.path.cmp(&b.path));

    let mut groups = Vec::new();
    for ((size, digest), mut files) in by_size_and_digest {
        if files.len() < 2 {
            continue;
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let expected_size = ByteSize::new(size);

        let mut total_logical_size = SizeTotal::ZERO;
        for _ in 0..files.len() {
            total_logical_size.add(expected_size);
        }

        let mut reclaimable_size = SizeTotal::ZERO;
        for _ in 0..(files.len() - 1) {
            reclaimable_size.add(expected_size);
        }

        groups.push(DuplicateGroup {
            digest_hex: encode_hex(&digest),
            file_size: expected_size,
            files,
            total_logical_size,
            reclaimable_size,
        });
    }

    groups.sort_by(compare_groups_desc);

    let total_groups = groups.len() as u64;
    let mut total_duplicate_files = 0u64;
    let mut total_logical_size = SizeTotal::ZERO;
    let mut total_reclaimable_size = SizeTotal::ZERO;

    for group in &groups {
        total_duplicate_files = total_duplicate_files.saturating_add(group.files.len() as u64);
        add_size_total(&mut total_logical_size, group.total_logical_size);
        add_size_total(&mut total_reclaimable_size, group.reclaimable_size);
    }

    let completeness = if scan.stats.completeness() == ScanCompleteness::Partial
        || !errors.is_empty()
        || any_cancelled
    {
        ScanCompleteness::Partial
    } else {
        ScanCompleteness::Complete
    };

    DuplicateReport {
        algorithm: DIGEST_ALGORITHM,
        groups,
        total_groups,
        total_duplicate_files,
        total_logical_size,
        total_reclaimable_size,
        files_hashed,
        hard_links_skipped,
        errors,
        completeness,
        cancelled: any_cancelled,
    }
}

fn group_by_inode(entries: &[&ScanEntry], hard_links_skipped: &mut u64) -> Vec<CandidateInode> {
    let mut map: BTreeMap<InodeBucketKey, CandidateInode> = BTreeMap::new();
    for entry in entries {
        let key = match (entry.device_id, entry.inode, entry.link_count) {
            (Some(dev), Some(ino), link) if link != Some(1) => InodeBucketKey::Inode(dev, ino),
            _ => InodeBucketKey::Path(entry.path.clone()),
        };

        match map.get_mut(&key) {
            Some(existing) => {
                *hard_links_skipped = hard_links_skipped.saturating_add(1);
                existing.hard_link_paths.push(entry.path.clone());
            }
            None => {
                map.insert(
                    key,
                    CandidateInode {
                        representative: entry.path.clone(),
                        hard_link_paths: Vec::new(),
                    },
                );
            }
        }
    }
    map.into_values().collect()
}

fn hash_file_streaming(
    path: &Path,
    expected_size: ByteSize,
    buf: &mut [u8],
    cancel: &AtomicBool,
) -> Result<[u8; 32], DuplicateErrorKind> {
    if cancel.load(AtomicOrdering::Relaxed) {
        return Err(DuplicateErrorKind::Cancelled);
    }

    let pre_meta = fs::symlink_metadata(path).map_err(classify_io_error)?;
    if !pre_meta.file_type().is_file() || pre_meta.len() != expected_size.as_u64() {
        return Err(DuplicateErrorKind::ChangedDuringHashing);
    }

    let mut file = File::open(path).map_err(classify_io_error)?;
    let mut hasher = blake3::Hasher::new();
    let mut bytes_read = 0u64;

    loop {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Err(DuplicateErrorKind::Cancelled);
        }
        match file.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                bytes_read = bytes_read.saturating_add(n as u64);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(classify_io_error(err)),
        }
    }

    let post_meta = file.metadata().map_err(classify_io_error)?;
    if bytes_read != expected_size.as_u64()
        || post_meta.len() != expected_size.as_u64()
        || file_changed(&pre_meta, &post_meta)
    {
        return Err(DuplicateErrorKind::ChangedDuringHashing);
    }

    Ok(*hasher.finalize().as_bytes())
}

#[cfg(unix)]
fn file_changed(pre: &Metadata, post: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    pre.dev() != post.dev()
        || pre.ino() != post.ino()
        || pre.modified().ok() != post.modified().ok()
}

#[cfg(not(unix))]
fn file_changed(pre: &Metadata, post: &Metadata) -> bool {
    pre.modified().ok() != post.modified().ok()
}

fn classify_io_error(err: io::Error) -> DuplicateErrorKind {
    match err.kind() {
        io::ErrorKind::NotFound => DuplicateErrorKind::NotFound,
        io::ErrorKind::PermissionDenied => DuplicateErrorKind::PermissionDenied,
        _ => DuplicateErrorKind::Io(err),
    }
}

fn add_size_total(dst: &mut SizeTotal, src: SizeTotal) {
    dst.add(src.bytes);
    if src.overflowed {
        dst.overflowed = true;
    }
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn compare_groups_desc(a: &DuplicateGroup, b: &DuplicateGroup) -> Ordering {
    b.reclaimable_size
        .bytes
        .cmp(&a.reclaimable_size.bytes)
        .then_with(|| b.file_size.cmp(&a.file_size))
        .then_with(|| a.digest_hex.cmp(&b.digest_hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::ScanStats;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "disksage-dup-unit-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("failed to create temp test directory");
        dir
    }

    #[test]
    fn parallel_config_bounds_workers_and_buffer_memory() {
        assert_eq!(ParallelConfig::new(0).workers, 1);
        assert_eq!(ParallelConfig::new(1000).workers, MAX_WORKERS_CAP);
        assert_eq!(
            ParallelConfig::new(4).max_buffer_bytes(),
            4 * HASH_BUFFER_SIZE
        );
    }

    #[test]
    fn blake3_streaming_matches_official_empty_and_known_vectors() {
        let dir = unique_temp_dir("vectors");
        let empty = dir.join("empty.bin");
        let abc = dir.join("abc.bin");
        fs::write(&empty, b"").expect("write empty");
        fs::write(&abc, b"abc").expect("write abc");

        let cancel = AtomicBool::new(false);
        let mut buf = vec![0u8; HASH_BUFFER_SIZE];
        let empty_digest =
            hash_file_streaming(&empty, ByteSize::ZERO, &mut buf, &cancel).expect("hash empty");
        assert_eq!(
            encode_hex(&empty_digest),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        let abc_digest =
            hash_file_streaming(&abc, ByteSize::new(3), &mut buf, &cancel).expect("hash abc");
        assert_eq!(
            encode_hex(&abc_digest),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn size_mismatch_between_scan_and_hash_is_flagged_as_changed() {
        let dir = unique_temp_dir("changed");
        let file = dir.join("changing.bin");
        fs::write(&file, b"12345").expect("write initial");

        let scan = ScanResult {
            root: dir.clone(),
            entries: vec![
                ScanEntry {
                    path: file.clone(),
                    kind: EntryKind::RegularFile,
                    logical_size: ByteSize::new(5),
                    device_id: Some(1),
                    inode: Some(10),
                    link_count: Some(1),
                },
                ScanEntry {
                    path: dir.join("other.bin"),
                    kind: EntryKind::RegularFile,
                    logical_size: ByteSize::new(5),
                    device_id: Some(1),
                    inode: Some(11),
                    link_count: Some(1),
                },
            ],
            errors: Vec::new(),
            stats: ScanStats {
                files: 2,
                directories: 1,
                entries_processed: 3,
                ..Default::default()
            },
            duration: Duration::ZERO,
        };

        fs::write(&file, b"123456789").expect("mutate file");
        fs::write(dir.join("other.bin"), b"12345").expect("write other");

        let report = find_duplicates(&scan);
        assert_eq!(report.completeness, ScanCompleteness::Partial);
        assert!(report.groups.is_empty());
        assert_eq!(report.errors.len(), 1);
        assert!(matches!(
            report.errors[0].kind,
            DuplicateErrorKind::ChangedDuringHashing
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancellation_stops_hashing_and_marks_report_partial() {
        let dir = unique_temp_dir("cancel");
        let f1 = dir.join("a.bin");
        let f2 = dir.join("b.bin");
        fs::write(&f1, b"hello").expect("write a");
        fs::write(&f2, b"hello").expect("write b");

        let scan = ScanResult {
            root: dir.clone(),
            entries: vec![
                ScanEntry {
                    path: f1,
                    kind: EntryKind::RegularFile,
                    logical_size: ByteSize::new(5),
                    device_id: Some(1),
                    inode: Some(20),
                    link_count: Some(1),
                },
                ScanEntry {
                    path: f2,
                    kind: EntryKind::RegularFile,
                    logical_size: ByteSize::new(5),
                    device_id: Some(1),
                    inode: Some(21),
                    link_count: Some(1),
                },
            ],
            errors: Vec::new(),
            stats: ScanStats {
                files: 2,
                directories: 1,
                entries_processed: 3,
                ..Default::default()
            },
            duration: Duration::ZERO,
        };

        let cancel = AtomicBool::new(true);
        let report = find_duplicates_parallel_with_cancel(&scan, ParallelConfig::new(2), &cancel);
        assert!(report.cancelled);
        assert_eq!(report.completeness, ScanCompleteness::Partial);
        assert!(report.groups.is_empty());
        assert_eq!(report.files_hashed, 0);
        assert_eq!(report.errors.len(), 2);
        assert!(
            report
                .errors
                .iter()
                .all(|e| matches!(e.kind, DuplicateErrorKind::Cancelled))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
