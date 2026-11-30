use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use crate::domain::ByteSize;
use crate::scanner::{EntryKind, ScanCompleteness, ScanOperation, ScanResult};

/// Accumulated byte total with explicit overflow tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SizeTotal {
    pub bytes: ByteSize,
    pub overflowed: bool,
}

impl SizeTotal {
    pub const ZERO: Self = Self {
        bytes: ByteSize::ZERO,
        overflowed: false,
    };

    pub fn add(&mut self, amount: ByteSize) {
        if self.overflowed {
            return;
        }
        match self.bytes.checked_add(amount) {
            Some(sum) => self.bytes = sum,
            None => {
                self.bytes = ByteSize::new(u64::MAX);
                self.overflowed = true;
            }
        }
    }
}

/// Policy for counting hard-linked regular files in storage totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HardLinkPolicy {
    /// Count each unique `(device_id, inode)` once per subtree and overall total.
    #[default]
    DeduplicateByInode,
    /// Count every directory entry independently (`unique_size == apparent_size`).
    CountAllLinks,
}

/// Configuration for Phase 3 storage analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnalysisOptions {
    pub top_n: usize,
    pub hard_link_policy: HardLinkPolicy,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            top_n: 10,
            hard_link_policy: HardLinkPolicy::DeduplicateByInode,
        }
    }
}

/// Aggregated storage metrics for a single scanned directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryAggregate {
    pub path: PathBuf,
    pub unique_size: SizeTotal,
    pub apparent_size: SizeTotal,
    pub file_count: u64,
    pub dir_count: u64,
    pub completeness: ScanCompleteness,
}

/// Summary record for an individual regular file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: PathBuf,
    pub logical_size: ByteSize,
}

/// Metadata/filename-based extension category for regular files.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtensionCategory {
    Extension(String),
    NoExtension,
    NonUtf8,
}

impl fmt::Display for ExtensionCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Extension(ext) => write!(f, ".{ext}"),
            Self::NoExtension => f.write_str("(no extension)"),
            Self::NonUtf8 => f.write_str("(non-utf8)"),
        }
    }
}

/// Aggregated file count and sizes for a single extension category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionStats {
    pub category: ExtensionCategory,
    pub file_count: u64,
    pub unique_size: SizeTotal,
    pub apparent_size: SizeTotal,
}

/// Deterministic storage analysis derived from a `ScanResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisResult {
    pub root: PathBuf,
    pub total_unique_size: SizeTotal,
    pub total_apparent_size: SizeTotal,
    pub total_files: u64,
    pub total_directories: u64,
    pub hard_links_deduplicated: u64,
    pub completeness: ScanCompleteness,
    pub directories: Vec<DirectoryAggregate>,
    pub largest_files: Vec<FileEntry>,
    pub largest_directories: Vec<DirectoryAggregate>,
    pub distribution: Vec<ExtensionStats>,
}

#[derive(Default)]
struct DirAccumulator {
    unique_size: SizeTotal,
    apparent_size: SizeTotal,
    file_count: u64,
    dir_count: u64,
    partial: bool,
    seen_inodes: HashSet<(u64, u64)>,
}

#[derive(Default)]
struct ExtAccumulator {
    file_count: u64,
    unique_size: SizeTotal,
    apparent_size: SizeTotal,
}

/// Categorizes a regular file by its filename extension without reading file contents.
///
/// - Dotfiles without a secondary extension (e.g. `.gitignore`) -> `NoExtension`.
/// - Multi-extension names (e.g. `archive.tar.gz`) -> final extension (`"gz"`).
/// - Extensions are normalized to ASCII lowercase.
pub fn categorize_extension(path: &Path) -> ExtensionCategory {
    let Some(ext) = path.extension() else {
        return ExtensionCategory::NoExtension;
    };
    match ext.to_str() {
        Some(s) if !s.is_empty() => ExtensionCategory::Extension(s.to_ascii_lowercase()),
        Some(_) => ExtensionCategory::NoExtension,
        None => ExtensionCategory::NonUtf8,
    }
}

/// Computes deterministic directory totals, largest entries, and extension distribution.
pub fn analyze(scan: &ScanResult, options: AnalysisOptions) -> AnalysisResult {
    let mut dir_map: HashMap<PathBuf, DirAccumulator> = HashMap::new();
    let mut file_entries = Vec::new();

    // Sort entries by path so hard-link deduplication and tie-breaking are
    // independent of filesystem `read_dir` order.
    let mut sorted_entries: Vec<&_> = scan.entries.iter().collect();
    sorted_entries.sort_by(|a, b| a.path.cmp(&b.path));

    for entry in &sorted_entries {
        if entry.kind == EntryKind::Directory {
            dir_map.entry(entry.path.clone()).or_default();
        }
    }
    dir_map.entry(scan.root.clone()).or_default();

    for err in &scan.errors {
        let start_dir = match err.operation {
            ScanOperation::ReadDir | ScanOperation::ReadDirEntry => Some(err.path.as_path()),
            ScanOperation::Metadata => err.path.parent(),
        };
        if let Some(dir) = start_dir {
            mark_ancestors_partial(dir, &scan.root, &mut dir_map);
        } else if let Some(root_acc) = dir_map.get_mut(&scan.root) {
            root_acc.partial = true;
        }
    }

    let mut total_unique_size = SizeTotal::ZERO;
    let mut total_apparent_size = SizeTotal::ZERO;
    let mut total_files = 0u64;
    let mut total_directories = 0u64;
    let mut hard_links_deduplicated = 0u64;
    let mut global_seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut ext_seen_inodes: HashMap<ExtensionCategory, HashSet<(u64, u64)>> = HashMap::new();
    let mut ext_map: HashMap<ExtensionCategory, ExtAccumulator> = HashMap::new();

    for entry in sorted_entries {
        match entry.kind {
            EntryKind::Directory => {
                total_directories = total_directories.saturating_add(1);
                if entry.path != scan.root {
                    for ancestor in entry.path.ancestors().skip(1) {
                        if let Some(acc) = dir_map.get_mut(ancestor) {
                            acc.dir_count = acc.dir_count.saturating_add(1);
                        }
                        if ancestor == scan.root {
                            break;
                        }
                    }
                }
            }
            EntryKind::RegularFile => {
                total_files = total_files.saturating_add(1);
                total_apparent_size.add(entry.logical_size);

                let inode_key = hard_link_key(
                    options.hard_link_policy,
                    entry.device_id,
                    entry.inode,
                    entry.link_count,
                );

                let count_global_unique = match inode_key {
                    Some(key) => global_seen_inodes.insert(key),
                    None => true,
                };
                if count_global_unique {
                    total_unique_size.add(entry.logical_size);
                } else {
                    hard_links_deduplicated = hard_links_deduplicated.saturating_add(1);
                }

                let category = categorize_extension(&entry.path);
                let ext_acc = ext_map.entry(category.clone()).or_default();
                ext_acc.file_count = ext_acc.file_count.saturating_add(1);
                ext_acc.apparent_size.add(entry.logical_size);
                let count_ext_unique = match inode_key {
                    Some(key) => ext_seen_inodes.entry(category).or_default().insert(key),
                    None => true,
                };
                if count_ext_unique {
                    ext_acc.unique_size.add(entry.logical_size);
                }

                for ancestor in entry.path.ancestors().skip(1) {
                    if let Some(acc) = dir_map.get_mut(ancestor) {
                        acc.file_count = acc.file_count.saturating_add(1);
                        acc.apparent_size.add(entry.logical_size);
                        let count_dir_unique = match inode_key {
                            Some(key) => acc.seen_inodes.insert(key),
                            None => true,
                        };
                        if count_dir_unique {
                            acc.unique_size.add(entry.logical_size);
                        }
                    }
                    if ancestor == scan.root {
                        break;
                    }
                }

                file_entries.push(FileEntry {
                    path: entry.path.clone(),
                    logical_size: entry.logical_size,
                });
            }
            EntryKind::Symlink | EntryKind::BrokenSymlink | EntryKind::Other => {}
        }
    }

    let mut directories: Vec<DirectoryAggregate> = dir_map
        .into_iter()
        .map(|(path, acc)| DirectoryAggregate {
            path,
            unique_size: acc.unique_size,
            apparent_size: acc.apparent_size,
            file_count: acc.file_count,
            dir_count: acc.dir_count,
            completeness: if acc.partial {
                ScanCompleteness::Partial
            } else {
                ScanCompleteness::Complete
            },
        })
        .collect();
    directories.sort_by(|a, b| a.path.cmp(&b.path));

    let largest_files = select_top_n(file_entries, options.top_n, compare_files_desc);
    let largest_directories =
        select_top_n(directories.clone(), options.top_n, compare_directories_desc);

    let mut distribution: Vec<ExtensionStats> = ext_map
        .into_iter()
        .map(|(category, acc)| ExtensionStats {
            category,
            file_count: acc.file_count,
            unique_size: acc.unique_size,
            apparent_size: acc.apparent_size,
        })
        .collect();
    distribution.sort_by(compare_extensions_desc);

    let completeness = if scan.stats.completeness() == ScanCompleteness::Partial
        || directories
            .iter()
            .any(|d| d.completeness == ScanCompleteness::Partial)
    {
        ScanCompleteness::Partial
    } else {
        ScanCompleteness::Complete
    };

    AnalysisResult {
        root: scan.root.clone(),
        total_unique_size,
        total_apparent_size,
        total_files,
        total_directories,
        hard_links_deduplicated,
        completeness,
        directories,
        largest_files,
        largest_directories,
        distribution,
    }
}

fn hard_link_key(
    policy: HardLinkPolicy,
    device_id: Option<u64>,
    inode: Option<u64>,
    link_count: Option<u64>,
) -> Option<(u64, u64)> {
    if policy == HardLinkPolicy::CountAllLinks {
        return None;
    }
    if link_count == Some(1) {
        return None;
    }
    match (device_id, inode) {
        (Some(dev), Some(ino)) => Some((dev, ino)),
        _ => None,
    }
}

fn mark_ancestors_partial(
    start_dir: &Path,
    root: &Path,
    dir_map: &mut HashMap<PathBuf, DirAccumulator>,
) {
    for ancestor in start_dir.ancestors() {
        if let Some(acc) = dir_map.get_mut(ancestor) {
            acc.partial = true;
        }
        if ancestor == root {
            break;
        }
    }
}

fn select_top_n<T, F>(mut items: Vec<T>, top_n: usize, cmp: F) -> Vec<T>
where
    F: Fn(&T, &T) -> Ordering,
{
    if top_n == 0 || items.is_empty() {
        return Vec::new();
    }
    if items.len() > top_n {
        items.select_nth_unstable_by(top_n - 1, &cmp);
        items.truncate(top_n);
    }
    items.sort_by(cmp);
    items
}

fn compare_files_desc(a: &FileEntry, b: &FileEntry) -> Ordering {
    b.logical_size
        .cmp(&a.logical_size)
        .then_with(|| a.path.cmp(&b.path))
}

fn compare_directories_desc(a: &DirectoryAggregate, b: &DirectoryAggregate) -> Ordering {
    b.unique_size
        .bytes
        .cmp(&a.unique_size.bytes)
        .then_with(|| b.apparent_size.bytes.cmp(&a.apparent_size.bytes))
        .then_with(|| a.path.cmp(&b.path))
}

fn compare_extensions_desc(a: &ExtensionStats, b: &ExtensionStats) -> Ordering {
    b.unique_size
        .bytes
        .cmp(&a.unique_size.bytes)
        .then_with(|| b.file_count.cmp(&a.file_count))
        .then_with(|| a.category.cmp(&b.category))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{ScanEntry, ScanError, ScanErrorKind, ScanStats};

    fn make_file(path: &str, size: u64) -> ScanEntry {
        ScanEntry {
            path: PathBuf::from(path),
            kind: EntryKind::RegularFile,
            logical_size: ByteSize::new(size),
            device_id: Some(1),
            inode: Some(100),
            link_count: Some(1),
        }
    }

    fn make_dir(path: &str) -> ScanEntry {
        ScanEntry {
            path: PathBuf::from(path),
            kind: EntryKind::Directory,
            logical_size: ByteSize::ZERO,
            device_id: Some(1),
            inode: Some(10),
            link_count: Some(2),
        }
    }

    #[test]
    fn extension_categorization_handles_edge_cases() {
        assert_eq!(
            categorize_extension(Path::new("/tmp/main.RS")),
            ExtensionCategory::Extension("rs".to_owned())
        );
        assert_eq!(
            categorize_extension(Path::new("/tmp/archive.tar.gz")),
            ExtensionCategory::Extension("gz".to_owned())
        );
        assert_eq!(
            categorize_extension(Path::new("/tmp/.gitignore")),
            ExtensionCategory::NoExtension
        );
        assert_eq!(
            categorize_extension(Path::new("/tmp/.config.json")),
            ExtensionCategory::Extension("json".to_owned())
        );
        assert_eq!(
            categorize_extension(Path::new("/tmp/Makefile")),
            ExtensionCategory::NoExtension
        );
    }

    #[test]
    fn overflow_is_tracked_explicitly_without_wrapping() {
        let scan = ScanResult {
            root: PathBuf::from("/root"),
            entries: vec![
                make_dir("/root"),
                make_file("/root/a.bin", u64::MAX),
                make_file("/root/b.bin", 10),
            ],
            errors: Vec::new(),
            stats: ScanStats {
                files: 2,
                directories: 1,
                entries_processed: 3,
                ..Default::default()
            },
            duration: std::time::Duration::ZERO,
        };

        let analysis = analyze(&scan, AnalysisOptions::default());
        assert!(analysis.total_unique_size.overflowed);
        assert_eq!(analysis.total_unique_size.bytes, ByteSize::new(u64::MAX));
        assert!(analysis.total_apparent_size.overflowed);
    }

    #[test]
    fn equal_sizes_and_reordered_inputs_produce_deterministic_results() {
        let entries_a = vec![
            make_dir("/root"),
            make_dir("/root/b_dir"),
            make_dir("/root/a_dir"),
            make_file("/root/b_dir/z.txt", 100),
            make_file("/root/a_dir/a.txt", 100),
            make_file("/root/a_dir/m.txt", 100),
        ];
        let mut entries_b = entries_a.clone();
        entries_b.reverse();

        let stats = ScanStats {
            files: 3,
            directories: 3,
            entries_processed: 6,
            ..Default::default()
        };

        let res_a = analyze(
            &ScanResult {
                root: PathBuf::from("/root"),
                entries: entries_a,
                errors: Vec::new(),
                stats,
                duration: std::time::Duration::ZERO,
            },
            AnalysisOptions {
                top_n: 2,
                ..Default::default()
            },
        );
        let res_b = analyze(
            &ScanResult {
                root: PathBuf::from("/root"),
                entries: entries_b,
                errors: Vec::new(),
                stats,
                duration: std::time::Duration::ZERO,
            },
            AnalysisOptions {
                top_n: 2,
                ..Default::default()
            },
        );

        assert_eq!(res_a, res_b);
        assert_eq!(res_a.largest_files.len(), 2);
        assert_eq!(
            res_a.largest_files[0].path,
            PathBuf::from("/root/a_dir/a.txt")
        );
        assert_eq!(
            res_a.largest_files[1].path,
            PathBuf::from("/root/a_dir/m.txt")
        );
    }

    #[test]
    fn partial_scan_propagates_to_parent_directories_only() {
        let scan = ScanResult {
            root: PathBuf::from("/root"),
            entries: vec![
                make_dir("/root"),
                make_dir("/root/clean"),
                make_dir("/root/broken"),
                make_dir("/root/broken/locked"),
                make_file("/root/clean/ok.txt", 50),
            ],
            errors: vec![ScanError {
                operation: ScanOperation::ReadDir,
                path: PathBuf::from("/root/broken/locked"),
                kind: ScanErrorKind::PermissionDenied,
            }],
            stats: ScanStats {
                files: 1,
                directories: 4,
                entries_processed: 5,
                errors: 1,
                ..Default::default()
            },
            duration: std::time::Duration::ZERO,
        };

        let analysis = analyze(&scan, AnalysisOptions::default());
        assert_eq!(analysis.completeness, ScanCompleteness::Partial);

        let status_of = |p: &str| {
            analysis
                .directories
                .iter()
                .find(|d| d.path == Path::new(p))
                .expect("dir present")
                .completeness
        };
        assert_eq!(status_of("/root"), ScanCompleteness::Partial);
        assert_eq!(status_of("/root/broken"), ScanCompleteness::Partial);
        assert_eq!(status_of("/root/broken/locked"), ScanCompleteness::Partial);
        assert_eq!(status_of("/root/clean"), ScanCompleteness::Complete);
    }
}
