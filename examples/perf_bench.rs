use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use disksage::analyzer::{AnalysisOptions, analyze};
use disksage::domain::{ScanOptions, UnitSystem, ValidatedPath};
use disksage::duplicates::{ParallelConfig, find_duplicates, find_duplicates_parallel};
use disksage::scanner::scan;

fn unique_bench_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-bench-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create bench dir");
    dir
}

fn write_filled_file(path: &Path, size: usize, seed: u8) {
    let mut file = File::create(path).expect("create file");
    let chunk = [seed; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let to_write = remaining.min(chunk.len());
        file.write_all(&chunk[..to_write]).expect("write chunk");
        remaining -= to_write;
    }
}

fn bench_dataset(name: &str, dir: &Path) {
    let root = ValidatedPath::directory(dir).expect("validate bench dir");
    let options = ScanOptions::new(root, UnitSystem::Binary);

    let t_scan = Instant::now();
    let scan_res = scan(&options).expect("scan");
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;

    let t_analyze = Instant::now();
    let _analysis = analyze(&scan_res, AnalysisOptions::default());
    let analyze_ms = t_analyze.elapsed().as_secs_f64() * 1000.0;

    let t_dup = Instant::now();
    let dup_seq = find_duplicates(&scan_res);
    let dup_seq_ms = t_dup.elapsed().as_secs_f64() * 1000.0;

    let t_par4 = Instant::now();
    let dup_par4 = find_duplicates_parallel(&scan_res, ParallelConfig::new(4));
    let dup_par4_ms = t_par4.elapsed().as_secs_f64() * 1000.0;

    let t_par8 = Instant::now();
    let dup_par8 = find_duplicates_parallel(&scan_res, ParallelConfig::new(8));
    let dup_par8_ms = t_par8.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(dup_seq.groups, dup_par4.groups);
    assert_eq!(dup_seq.groups, dup_par8.groups);

    println!(
        "{:<24} | entries={:<5} hashed={:<4} | scan={:>6.2}ms analyze={:>5.2}ms | seq={:>7.2}ms par4={:>7.2}ms par8={:>7.2}ms | groups={}",
        name,
        scan_res.stats.entries_processed,
        dup_seq.files_hashed,
        scan_ms,
        analyze_ms,
        dup_seq_ms,
        dup_par4_ms,
        dup_par8_ms,
        dup_seq.total_groups,
    );
}

fn main() {
    println!("DiskSage Sequential Baseline Benchmark");
    println!(
        "-------------------------------------------------------------------------------------------------------------------"
    );

    // 1. Small tree
    let small = unique_bench_dir("small");
    for d in 0..5 {
        let sub = small.join(format!("d{d}"));
        fs::create_dir(&sub).expect("mkdir");
        for f in 0..10 {
            write_filled_file(&sub.join(format!("f{f}.bin")), 1024, (d * 10 + f) as u8);
        }
    }
    bench_dataset("1_small_tree", &small);
    let _ = fs::remove_dir_all(&small);

    // 2. Large tree (5000 files, 100 dirs)
    let large = unique_bench_dir("large");
    for d in 0..100 {
        let sub = large.join(format!("d{d:03}"));
        fs::create_dir(&sub).expect("mkdir");
        for f in 0..50 {
            write_filled_file(&sub.join(format!("f{f:02}.bin")), 256, f as u8);
        }
    }
    bench_dataset("2_large_tree_5000", &large);
    let _ = fs::remove_dir_all(&large);

    // 3. Deeply nested (50 levels, 200 files)
    let deep = unique_bench_dir("deep");
    let mut cur = deep.clone();
    for lvl in 0..50 {
        cur = cur.join(format!("l{lvl:02}"));
        fs::create_dir(&cur).expect("mkdir");
        for f in 0..4 {
            write_filled_file(&cur.join(format!("f{f}.bin")), 512, f as u8);
        }
    }
    bench_dataset("3_deep_nested_50", &deep);
    let _ = fs::remove_dir_all(&deep);

    // 4. Many small files (2000 x 128 B)
    let many_small = unique_bench_dir("many_small");
    for f in 0..2000 {
        write_filled_file(
            &many_small.join(format!("s{f:04}.bin")),
            128,
            (f % 16) as u8,
        );
    }
    bench_dataset("4_many_small_2000", &many_small);
    let _ = fs::remove_dir_all(&many_small);

    // 5. Fewer large files (16 x 4 MiB = 64 MiB, 8 pairs)
    let few_large = unique_bench_dir("few_large");
    for f in 0..16 {
        write_filled_file(
            &few_large.join(format!("big{f:02}.bin")),
            4 * 1024 * 1024,
            (f % 8) as u8,
        );
    }
    bench_dataset("5_fewer_large_64MiB", &few_large);
    let _ = fs::remove_dir_all(&few_large);

    // 6. Duplicate-heavy (20 x 2 MiB = 40 MiB)
    let dup_heavy = unique_bench_dir("dup_heavy");
    for f in 0..20 {
        write_filled_file(
            &dup_heavy.join(format!("dup{f:02}.bin")),
            2 * 1024 * 1024,
            (f % 4) as u8,
        );
    }
    bench_dataset("6_dup_heavy_40MiB", &dup_heavy);
    let _ = fs::remove_dir_all(&dup_heavy);

    // 7. Mostly unique sizes (1000 distinct sizes)
    let uniq = unique_bench_dir("unique_sizes");
    for f in 0..1000 {
        write_filled_file(&uniq.join(format!("u{f:04}.bin")), 100 + f, 0xAA);
    }
    bench_dataset("7_unique_sizes_1000", &uniq);
    let _ = fs::remove_dir_all(&uniq);

    // 8. Large streaming files (8 x 8 MiB = 64 MiB)
    let stream = unique_bench_dir("streaming_64MiB");
    for f in 0..8 {
        write_filled_file(
            &stream.join(format!("st{f:02}.bin")),
            8 * 1024 * 1024,
            (f % 2) as u8,
        );
    }
    bench_dataset("8_large_streaming_64MiB", &stream);
    let _ = fs::remove_dir_all(&stream);
}
