//! sigmaos-needrestart — restart-needed detection.
//!
//! Scans /proc/*/maps for shared objects mapped with the " (deleted)"
//! suffix — processes still running code/pages from libraries that have
//! been replaced on disk. Also compares the running kernel release
//! against installed modules and /boot images, and flags services whose
//! binary or library deps changed since process start (via /proc stat
//! starttime vs file mtimes, best-effort).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DeletedLib {
    pub pid: u32,
    pub comm: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct KernelStatus {
    pub running: String,
    pub installed_modules: Vec<String>,
    pub boot_images: Vec<String>,
    /// true when running release != newest installed module dir
    pub outdated: bool,
}

#[derive(Debug)]
pub enum ScanError {
    Io(std::io::Error),
    Parse(String),
}
impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Io(e) => write!(f, "{e}"),
            ScanError::Parse(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for ScanError {}
impl From<std::io::Error> for ScanError {
    fn from(e: std::io::Error) -> Self {
        ScanError::Io(e)
    }
}

fn proc_root() -> PathBuf {
    PathBuf::from("/proc")
}

fn comm_of(pid_dir: &Path) -> String {
    fs::read_to_string(pid_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "?".into())
}

/// All deleted-but-mapped files across /proc/*/maps.
/// Returns deduplicated (pid, comm, path) rows sorted by path.
pub fn deleted_libs() -> Result<Vec<DeletedLib>, ScanError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(proc_root())? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid_s) = name.to_str() else { continue };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        let maps = match fs::read_to_string(entry.path().join("maps")) {
            Ok(m) => m,
            Err(_) => continue, // kernel threads / exited
        };
        let comm = comm_of(&entry.path());
        let mut seen = std::collections::HashSet::new();
        for line in maps.lines() {
            let Some(path) = parse_deleted_path(line) else {
                continue;
            };
            if !seen.insert(path.clone()) {
                continue;
            }
            out.push(DeletedLib {
                pid,
                comm: comm.clone(),
                path: path.to_string(),
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path).then(a.pid.cmp(&b.pid)));
    Ok(out)
}

/// Extract the pathname from a /proc/*/maps line, or None when the
/// mapping is not a deleted file. The pathname is the 6th whitespace
/// field onward and may itself contain spaces.
fn parse_deleted_path(line: &str) -> Option<String> {
    if !line.contains("(deleted)") {
        return None;
    }
    let pathfield = line.splitn(6, ' ').nth(5)?;
    let trimmed = pathfield.trim_end();
    let path = trimmed
        .strip_suffix("(deleted)")
        .unwrap_or(trimmed)
        .trim_end()
        .to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Group deleted libs by owning process for restart hints.
pub fn by_process(libs: &[DeletedLib]) -> BTreeMap<(u32, String), Vec<String>> {
    let mut m: BTreeMap<(u32, String), Vec<String>> = BTreeMap::new();
    for l in libs {
        m.entry((l.pid, l.comm.clone()))
            .or_default()
            .push(l.path.clone());
    }
    m
}

/// Kernel release from uname vs installed module trees.
pub fn kernel_status() -> Result<KernelStatus, ScanError> {
    let running = uts_release()?;
    let mut modules = Vec::new();
    if let Ok(rd) = fs::read_dir("/lib/modules") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str() {
                if n != "modules.alias" && !n.starts_with('.') {
                    modules.push(n.to_string());
                }
            }
        }
    }
    modules.sort();
    let mut images = Vec::new();
    // /boot plus versioned module trees (/lib/modules/<rel>/vmlinuz*)
    let mut scan_dirs = vec![PathBuf::from("/boot")];
    if let Ok(rd) = fs::read_dir("/lib/modules") {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                scan_dirs.push(e.path());
            }
        }
    }
    for dir in scan_dirs {
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    if n.starts_with("vmlinuz") || n.starts_with("bzImage") {
                        images.push(format!("{}/{}", dir.display(), n));
                    }
                }
            }
        }
    }
    // running release "6.8.0-45-generic" -> module dir "6.8.0-45-generic"
    let outdated = !modules.is_empty() && !modules.iter().any(|m| m == &running);
    Ok(KernelStatus {
        running,
        installed_modules: modules,
        boot_images: images,
        outdated,
    })
}

fn uts_release() -> Result<String, ScanError> {
    // /proc/sys/kernel/osrelease avoids libc dependency
    Ok(fs::read_to_string("/proc/sys/kernel/osrelease")?
        .trim()
        .to_string())
}

/// Best-effort: processes whose executable is newer than the process
/// start time, plus any process still mapping deleted libraries.
pub fn stale_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    // processes holding deleted-but-mapped libraries always need restart
    if let Ok(libs) = deleted_libs() {
        for l in libs {
            out.push((l.pid, l.comm));
        }
    }
    let boot_time = proc_boot_time_secs();
    let ticks = proc_ticks_per_sec();
    for entry in fs::read_dir(proc_root()).into_iter().flatten().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        // field 22 = starttime in clock ticks after boot; comm may contain
        // spaces/parens — take everything after last ')'
        let after = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
        let fields: Vec<&str> = after.split_whitespace().collect();
        // after ')' the fields start at state(3); starttime is field 22 => index 19
        let Ok(start_ticks) = fields.get(19).unwrap_or(&"0").parse::<u64>() else {
            continue;
        };
        let start_secs = boot_time + start_ticks / ticks;
        let exe = fs::read_link(entry.path().join("exe")).ok();
        let mut newest_mtime = 0u64;
        if let Some(e) = &exe {
            if let Ok(md) = fs::metadata(e) {
                newest_mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
            }
        }
        if newest_mtime > start_secs {
            out.push((pid, comm_of(&entry.path())));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn proc_boot_time_secs() -> u64 {
    fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("btime "))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn proc_ticks_per_sec() -> u64 {
    // USER_HZ is 100 on Linux
    100
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_process_groups() {
        let libs = vec![
            DeletedLib {
                pid: 1,
                comm: "a".into(),
                path: "/x.so".into(),
            },
            DeletedLib {
                pid: 1,
                comm: "a".into(),
                path: "/y.so".into(),
            },
            DeletedLib {
                pid: 2,
                comm: "b".into(),
                path: "/x.so".into(),
            },
        ];
        let m = by_process(&libs);
        assert_eq!(m.len(), 2);
        assert_eq!(m[&(1, "a".into())].len(), 2);
    }

    #[test]
    fn deleted_maps_line_parsing_aaa() {
        // Arrange — realistic /proc/pid/maps lines
        let del = "7f9c0000-7f9c1000 r-xp 00000000 08:01 12345 /usr/lib/libc.so.6 (deleted)";
        let spaced = "7f9c0000-7f9c1000 r--p 00000000 08:01 12346 /opt/my libs/libfoo.so (deleted)";
        let live = "7f9c0000-7f9c1000 r-xp 00000000 08:01 12347 /usr/lib/libc.so.6";
        // Act & Assert
        assert_eq!(
            parse_deleted_path(del).as_deref(),
            Some("/usr/lib/libc.so.6")
        );
        assert_eq!(
            parse_deleted_path(spaced).as_deref(),
            Some("/opt/my libs/libfoo.so")
        );
        assert_eq!(parse_deleted_path(live), None);
        assert_eq!(parse_deleted_path("garbage"), None);
    }

    #[test]
    fn kernel_status_shape() {
        let k = kernel_status().expect("kernel status");
        assert!(!k.running.is_empty());
    }
}
