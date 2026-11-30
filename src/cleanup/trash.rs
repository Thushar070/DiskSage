use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::AppError;
use crate::format::format_path_for_display;

/// FreeDesktop.org Trash directory handler (`files/` + `info/<name>.trashinfo`).
#[derive(Debug, Clone)]
pub struct TrashStore {
    root: PathBuf,
}

impl TrashStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn open_default() -> Result<Self, AppError> {
        Ok(Self::new(default_trash_dir()?))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Moves `target` into `Trash/files` and writes `Trash/info/<entry>.trashinfo`.
    ///
    /// Never silently falls back to permanent deletion if moving or metadata creation fails.
    pub fn move_to_trash(&self, target: &Path) -> Result<PathBuf, String> {
        let files_dir = self.root.join("files");
        let info_dir = self.root.join("info");
        fs::create_dir_all(&files_dir)
            .map_err(|e| format!("failed to create trash files dir: {e}"))?;
        fs::create_dir_all(&info_dir)
            .map_err(|e| format!("failed to create trash info dir: {e}"))?;

        let orig_name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| "target has no filename".to_owned())?;

        let abs_target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        let deletion_date = format_unix_iso8601(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        );
        let trashinfo = format!(
            "[Trash Info]\nPath={}\nDeletionDate={deletion_date}\n",
            percent_encode_path(&abs_target)
        );

        let (trash_name, info_file) =
            reserve_trash_info(&files_dir, &info_dir, &orig_name, &trashinfo)?;
        let dest_file = files_dir.join(&trash_name);

        if let Err(rename_err) = fs::rename(target, &dest_file) {
            if is_cross_device(&rename_err) {
                if let Err(copy_err) = copy_then_remove(target, &dest_file) {
                    let _ = fs::remove_file(&info_file);
                    return Err(format!("cross-filesystem trash move failed: {copy_err}"));
                }
            } else {
                let _ = fs::remove_file(&info_file);
                return Err(format!(
                    "failed to move '{}' to trash: {rename_err}",
                    format_path_for_display(target)
                ));
            }
        }

        Ok(dest_file)
    }
}

fn reserve_trash_info(
    files_dir: &Path,
    info_dir: &Path,
    orig_name: &str,
    trashinfo: &str,
) -> Result<(String, PathBuf), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for attempt in 0..16u32 {
        let candidate = if attempt == 0
            && fs::symlink_metadata(files_dir.join(orig_name)).is_err()
            && fs::symlink_metadata(info_dir.join(format!("{orig_name}.trashinfo"))).is_err()
        {
            orig_name.to_owned()
        } else {
            format!("{orig_name}.{}.{nanos}.{attempt}", std::process::id())
        };

        let dest_candidate = files_dir.join(&candidate);
        if fs::symlink_metadata(&dest_candidate).is_ok() {
            continue;
        }

        let info_file = info_dir.join(format!("{candidate}.trashinfo"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&info_file)
        {
            Ok(mut info) => {
                if let Err(e) = info
                    .write_all(trashinfo.as_bytes())
                    .and_then(|()| info.flush())
                {
                    let _ = fs::remove_file(&info_file);
                    return Err(format!("failed to write trashinfo: {e}"));
                }
                return Ok((candidate, info_file));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to create trashinfo: {e}")),
        }
    }

    Err("failed to reserve unique trash entry name after retries".to_owned())
}

pub fn default_trash_dir() -> Result<PathBuf, AppError> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("Trash"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("Trash"));
        }
    }
    Err(AppError::Io {
        operation: "resolve default Trash directory",
        path: None,
        source: io::Error::new(
            io::ErrorKind::NotFound,
            "neither XDG_DATA_HOME nor HOME is set",
        ),
    })
}

#[cfg(unix)]
fn is_cross_device(err: &io::Error) -> bool {
    err.raw_os_error() == Some(18) // EXDEV
}

#[cfg(not(unix))]
fn is_cross_device(_err: &io::Error) -> bool {
    false
}

fn copy_then_remove(src: &Path, dst: &Path) -> io::Result<()> {
    let lmeta = fs::symlink_metadata(src)?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is not a regular file",
        ));
    }

    let mut reader = File::open(src)?;
    let rmeta = reader.metadata()?;
    if !same_file_identity(&lmeta, &rmeta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source file identity changed while opening",
        ));
    }
    let expected_len = rmeta.len();

    let mut writer = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let mut buf = [0u8; 64 * 1024];
    let mut total_written = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = fs::remove_file(dst);
                return Err(e);
            }
        };
        if let Err(e) = writer.write_all(&buf[..n]) {
            let _ = fs::remove_file(dst);
            return Err(e);
        }
        total_written = total_written.saturating_add(n as u64);
    }

    if total_written != expected_len {
        let _ = fs::remove_file(dst);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("copied byte count mismatch: expected {expected_len}, wrote {total_written}"),
        ));
    }

    if let Err(e) = writer.flush().and_then(|()| writer.sync_all()) {
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    let _ = fs::set_permissions(dst, lmeta.permissions());

    if let Err(e) = fs::remove_file(src) {
        // Clean up the destination copy so no orphaned incomplete trash entry remains;
        // `src` is untouched and remains intact.
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok(())
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino() && a.len() == b.len()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len()
    }
}

fn percent_encode_path(path: &Path) -> String {
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let bytes = path.to_string_lossy().as_bytes().to_vec();

    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_digit(b >> 4));
            out.push(hex_digit(b & 0x0f));
        }
    }
    out
}

fn hex_digit(v: u8) -> char {
    match v {
        0..=9 => (b'0' + v) as char,
        _ => (b'A' + (v - 10)) as char,
    }
}

fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}
