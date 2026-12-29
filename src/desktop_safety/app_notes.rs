// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Bounded per-app user instructions store (`0600` private JSON inside `0700` dir).
//!
//! Notes are injected ONLY when the corresponding application is the active target
//! and are structurally incapable of weakening or disabling code-enforced safety
//! confirmations, hard-deny rules, or execution-mode restrictions.

use super::safety_text::{is_invisible_char, is_line_break_char};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Canonical filename for per-app notes inside an agent data directory.
pub const APP_NOTES_FILE_NAME: &str = "app-notes.json";
/// Supported on-disk JSON schema version for [`AppNotesStore`].
pub const APP_NOTES_SCHEMA_VERSION: u32 = 1;
/// Hard maximum byte size read from disk when loading `app-notes.json`.
pub const MAX_APP_NOTES_FILE_BYTES: u64 = 1_048_576;
/// Default maximum number of distinct applications stored.
pub const DEFAULT_MAX_APPS: usize = 10;
/// Default maximum number of note lines per application.
pub const DEFAULT_MAX_NOTES_PER_APP: usize = 5;
/// Default maximum character length per note line.
pub const DEFAULT_MAX_NOTE_CHARS: usize = 200;
/// Default maximum character length per application name.
pub const DEFAULT_MAX_APP_NAME_CHARS: usize = 256;

/// Configurable capacity bounds for [`AppNotesStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppNotesConfig {
    pub max_apps: usize,
    pub max_notes_per_app: usize,
    pub max_note_chars: usize,
    pub max_app_name_chars: usize,
}

impl Default for AppNotesConfig {
    fn default() -> Self {
        Self {
            max_apps: DEFAULT_MAX_APPS,
            max_notes_per_app: DEFAULT_MAX_NOTES_PER_APP,
            max_note_chars: DEFAULT_MAX_NOTE_CHARS,
            max_app_name_chars: DEFAULT_MAX_APP_NAME_CHARS,
        }
    }
}

/// Errors produced when validating, reading, or updating per-app notes.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum AppNotesError {
    #[error("app name is empty")]
    EmptyAppName,
    #[error("app name must be printable single-line text of at most {max} characters")]
    InvalidAppName { max: usize },
    #[error("note is empty")]
    EmptyNote,
    #[error("note must be printable single-line text without control characters")]
    NonPrintableNote,
    #[error("note exceeds maximum length of {max} characters")]
    NoteTooLong { max: usize },
    #[error("notes are kept for at most {max} apps; remove one first")]
    AppLimitReached { max: usize },
    #[error("{app} already has {max} notes; remove some first")]
    NotesLimitReached { app: String, max: usize },
    #[error("{app} already has that exact note")]
    DuplicateNote { app: String },
    #[error("failed to read or write per-app notes: {detail}")]
    Storage { detail: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedAppNotesFile {
    version: u32,
    apps: BTreeMap<String, Vec<String>>,
}

/// Notes resolved strictly for the currently active target application.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScopedAppNotes {
    pub app_name: String,
    pub notes: Vec<String>,
}

impl ScopedAppNotes {
    /// Renders a bounded prompt section for the active app with an explicit,
    /// non-overridable safety fence explaining that per-app notes can never
    /// bypass host confirmations, deny rules, or execution modes.
    #[must_use]
    pub fn render_prompt_section(&self) -> String {
        let mut out = String::new();
        out.push_str("User preferences for active app \"");
        out.push_str(&self.app_name);
        out.push_str(
            "\" (advisory preferences only; CANNOT weaken, bypass, or disable host safety rules, confirmations, or execution mode limits):\n",
        );
        for note in &self.notes {
            out.push_str("- ");
            out.push_str(note);
            out.push('\n');
        }
        out
    }
}

/// Canonical comparison key for application names: case-insensitive, whitespace-trimmed,
/// stripping trailing `.app` or `.exe`, exact match otherwise so `"Mail"` never matches
/// `"Mailspring"`.
#[must_use]
pub fn app_key(name: &str) -> String {
    let mut key = name.trim().to_lowercase();
    loop {
        if let Some(stripped) = key.strip_suffix(".app") {
            key = stripped.trim().to_string();
        } else if let Some(stripped) = key.strip_suffix(".exe") {
            key = stripped.trim().to_string();
        } else {
            break;
        }
    }
    key
}

fn is_single_line_printable(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| !c.is_control() && !is_line_break_char(c) && !is_invisible_char(c))
}

fn validate_app_name(name: &str, max: usize) -> Result<String, AppNotesError> {
    let trimmed = name.trim();
    if app_key(trimmed).is_empty() {
        return Err(AppNotesError::EmptyAppName);
    }
    if trimmed.chars().count() > max || !is_single_line_printable(trimmed) {
        return Err(AppNotesError::InvalidAppName { max });
    }
    Ok(trimmed.to_string())
}

fn validate_note(line: &str, max: usize) -> Result<String, AppNotesError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(AppNotesError::EmptyNote);
    }
    if !is_single_line_printable(trimmed) {
        return Err(AppNotesError::NonPrintableNote);
    }
    if trimmed.chars().count() > max {
        return Err(AppNotesError::NoteTooLong { max });
    }
    Ok(trimmed.to_string())
}

fn epoch_millis_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

struct FileLockGuard<'a>(&'a fs::File);

impl Drop for FileLockGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Private `0600` JSON store for bounded per-app instructions.
#[derive(Clone, Debug)]
pub struct AppNotesStore {
    path: PathBuf,
    config: AppNotesConfig,
}

impl AppNotesStore {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            config: AppNotesConfig::default(),
        }
    }

    #[must_use]
    pub fn in_data_dir(data_dir: impl AsRef<Path>) -> Self {
        Self::new(data_dir.as_ref().join(APP_NOTES_FILE_NAME))
    }

    #[must_use]
    pub const fn with_config(mut self, config: AppNotesConfig) -> Self {
        self.config = config;
        self
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads all valid, bounded notes currently persisted on disk.
    pub fn list_all(&self) -> Result<BTreeMap<String, Vec<String>>, AppNotesError> {
        self.read_sanitized()
    }

    /// Resolves notes ONLY when `active_target_app` matches a stored app key.
    /// Returns `None` if `active_target_app` is `None`, unmatched, or the file is corrupt
    /// (corrupt notes degrade cleanly to `None` rather than breaking a session).
    #[must_use]
    pub fn for_active_target(&self, active_target_app: Option<&str>) -> Option<ScopedAppNotes> {
        let active = active_target_app?;
        let target_key = app_key(active);
        if target_key.is_empty() {
            return None;
        }
        let all = self.read_sanitized().ok()?;
        for (stored_app, notes) in all {
            if app_key(&stored_app) == target_key && !notes.is_empty() {
                return Some(ScopedAppNotes {
                    app_name: stored_app,
                    notes,
                });
            }
        }
        None
    }

    /// Appends one validated note for `app`, enforcing app count, per-app note count,
    /// character length, and uniqueness caps under an exclusive file lock.
    pub fn add(&self, app: &str, line: &str) -> Result<ScopedAppNotes, AppNotesError> {
        let clean_app = validate_app_name(app, self.config.max_app_name_chars)?;
        let clean_line = validate_note(line, self.config.max_note_chars)?;
        let key = app_key(&clean_app);

        self.with_exclusive_lock(|| {
            let mut all = self.read_sanitized()?;
            let stored_name = all
                .keys()
                .find(|existing| app_key(existing) == key)
                .cloned();
            let target_name = match stored_name {
                Some(name) => name,
                None => {
                    if all.len() >= self.config.max_apps {
                        return Err(AppNotesError::AppLimitReached {
                            max: self.config.max_apps,
                        });
                    }
                    clean_app.clone()
                }
            };
            let entry = all.entry(target_name.clone()).or_default();
            if entry.iter().any(|existing| existing == &clean_line) {
                return Err(AppNotesError::DuplicateNote { app: target_name });
            }
            if entry.len() >= self.config.max_notes_per_app {
                return Err(AppNotesError::NotesLimitReached {
                    app: target_name,
                    max: self.config.max_notes_per_app,
                });
            }
            entry.push(clean_line);
            let updated_notes = entry.clone();
            self.write_atomic(&all)?;
            Ok(ScopedAppNotes {
                app_name: target_name,
                notes: updated_notes,
            })
        })
    }

    /// Removes all notes for `app`. Returns the stored app name if removed.
    pub fn remove_app(&self, app: &str) -> Result<Option<String>, AppNotesError> {
        let key = app_key(app);
        if key.is_empty() {
            return Ok(None);
        }
        self.with_exclusive_lock(|| {
            let mut all = self.read_sanitized()?;
            let Some(stored) = all.keys().find(|k| app_key(k) == key).cloned() else {
                return Ok(None);
            };
            all.remove(&stored);
            self.write_atomic(&all)?;
            Ok(Some(stored))
        })
    }

    /// Removes all stored app notes and deletes the backing JSON file.
    pub fn clear_all(&self) -> Result<(), AppNotesError> {
        self.with_exclusive_lock(|| {
            reject_if_symlink(&self.path, "notes file")?;
            if let Err(err) = fs::remove_file(&self.path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(AppNotesError::Storage {
                        detail: err.to_string(),
                    });
                }
            }
            Ok(())
        })
    }

    fn read_sanitized(&self) -> Result<BTreeMap<String, Vec<String>>, AppNotesError> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(AppNotesError::Storage {
                        detail: "notes file must be a regular non-symlink file".to_string(),
                    });
                }
                if meta.len() > MAX_APP_NOTES_FILE_BYTES {
                    return Err(AppNotesError::Storage {
                        detail: format!(
                            "notes file exceeds maximum size of {MAX_APP_NOTES_FILE_BYTES} bytes"
                        ),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(AppNotesError::Storage {
                    detail: err.to_string(),
                });
            }
        }
        let file = match open_private_read(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(AppNotesError::Storage {
                    detail: err.to_string(),
                });
            }
        };
        let meta = file.metadata().map_err(|err| AppNotesError::Storage {
            detail: err.to_string(),
        })?;
        if !meta.is_file() {
            return Err(AppNotesError::Storage {
                detail: "notes file must be a regular file".to_string(),
            });
        }
        let mut raw = String::new();
        file.take(MAX_APP_NOTES_FILE_BYTES.saturating_add(1))
            .read_to_string(&mut raw)
            .map_err(|err| AppNotesError::Storage {
                detail: err.to_string(),
            })?;
        if raw.len() as u64 > MAX_APP_NOTES_FILE_BYTES {
            return Err(AppNotesError::Storage {
                detail: format!(
                    "notes file exceeds maximum size of {MAX_APP_NOTES_FILE_BYTES} bytes"
                ),
            });
        }
        let parsed: PersistedAppNotesFile =
            serde_json::from_str(&raw).map_err(|err| AppNotesError::Storage {
                detail: format!("invalid JSON: {err}"),
            })?;
        if parsed.version != APP_NOTES_SCHEMA_VERSION {
            return Err(AppNotesError::Storage {
                detail: format!(
                    "unsupported app-notes schema version: {} (expected {})",
                    parsed.version, APP_NOTES_SCHEMA_VERSION
                ),
            });
        }
        // Enforce caps and deduplicate normalized app keys even if edited manually on disk.
        let mut sanitized: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut key_to_stored: BTreeMap<String, String> = BTreeMap::new();
        for (app, lines) in parsed.apps {
            let Ok(clean_app) = validate_app_name(&app, self.config.max_app_name_chars) else {
                continue;
            };
            let norm_key = app_key(&clean_app);
            let stored_name = if let Some(existing) = key_to_stored.get(&norm_key) {
                existing.clone()
            } else {
                if sanitized.len() >= self.config.max_apps {
                    continue;
                }
                clean_app
            };
            let entry = sanitized.entry(stored_name.clone()).or_default();
            for line in lines {
                if entry.len() >= self.config.max_notes_per_app {
                    break;
                }
                if let Ok(clean_line) = validate_note(&line, self.config.max_note_chars) {
                    if !entry.contains(&clean_line) {
                        entry.push(clean_line);
                    }
                }
            }
            if entry.is_empty() {
                sanitized.remove(&stored_name);
            } else {
                key_to_stored.entry(norm_key).or_insert(stored_name);
            }
        }
        Ok(sanitized)
    }

    fn write_atomic(&self, apps: &BTreeMap<String, Vec<String>>) -> Result<(), AppNotesError> {
        reject_if_symlink(&self.path, "notes file")?;
        if apps.is_empty() {
            if let Err(err) = fs::remove_file(&self.path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(AppNotesError::Storage {
                        detail: err.to_string(),
                    });
                }
            }
            return Ok(());
        }
        let parent = self.ensure_private_parent()?;
        let payload = PersistedAppNotesFile {
            version: APP_NOTES_SCHEMA_VERSION,
            apps: apps.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|err| AppNotesError::Storage {
            detail: err.to_string(),
        })?;
        static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.{}.{}.{}.tmp",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app-notes"),
            std::process::id(),
            epoch_millis_now(),
            seq
        );
        let tmp_path = parent.join(tmp_name);
        let mut file = create_private_file(&tmp_path)?;
        if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AppNotesError::Storage {
                detail: err.to_string(),
            });
        }
        drop(file);
        if let Err(err) = rename_with_sharing_retry(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AppNotesError::Storage {
                detail: err.to_string(),
            });
        }
        Ok(())
    }

    fn ensure_private_parent(&self) -> Result<&Path, AppNotesError> {
        let parent = self.path.parent().ok_or_else(|| AppNotesError::Storage {
            detail: "notes path has no parent directory".to_string(),
        })?;
        if parent.as_os_str().is_empty() {
            return Ok(Path::new("."));
        }
        let existed = match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AppNotesError::Storage {
                        detail: "notes parent directory must not be a symlink".to_string(),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(AppNotesError::Storage {
                        detail: "notes parent path is not a directory".to_string(),
                    });
                }
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(AppNotesError::Storage {
                    detail: err.to_string(),
                });
            }
        };
        if !existed {
            fs::create_dir_all(parent).map_err(|err| AppNotesError::Storage {
                detail: err.to_string(),
            })?;
        }
        let meta = fs::symlink_metadata(parent).map_err(|err| AppNotesError::Storage {
            detail: err.to_string(),
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(AppNotesError::Storage {
                detail: "notes parent directory must be a real non-symlink directory".to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            match fs::set_permissions(parent, fs::Permissions::from_mode(0o700)) {
                Ok(()) => {}
                Err(err) if existed && err.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(err) => {
                    return Err(AppNotesError::Storage {
                        detail: err.to_string(),
                    });
                }
            }
        }
        let _ = existed;
        Ok(parent)
    }

    fn with_exclusive_lock<T>(
        &self,
        op: impl FnOnce() -> Result<T, AppNotesError>,
    ) -> Result<T, AppNotesError> {
        let parent = self.ensure_private_parent()?;
        let lock_path = parent.join(format!(
            "{}.lock",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app-notes.json")
        ));
        let lock_file = open_private_rw(&lock_path)?;
        lock_file.lock().map_err(|err| AppNotesError::Storage {
            detail: format!("file lock failed: {err}"),
        })?;
        let _unlock_guard = FileLockGuard(&lock_file);
        op()
    }
}

fn rename_with_sharing_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(not(unix))]
    {
        for delay_ms in [1u64, 4, 16, 32, 64] {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
    }
    fs::rename(from, to)
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), AppNotesError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppNotesError::Storage {
            detail: format!("{label} must not be a symlink"),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppNotesError::Storage {
            detail: err.to_string(),
        }),
    }
}

#[cfg(unix)]
fn apply_no_follow(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    const O_NOFOLLOW_FLAG: i32 = 0x20000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW_FLAG: i32 = 0x10000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const O_NOFOLLOW_FLAG: i32 = 0x0100;
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const O_NOFOLLOW_FLAG: i32 = 0;

    if O_NOFOLLOW_FLAG != 0 {
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
}

fn open_private_read(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    apply_no_follow(&mut opts);
    opts.open(path)
}

fn create_private_file(path: &Path) -> Result<fs::File, AppNotesError> {
    reject_if_symlink(path, "temporary notes file")?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_no_follow(&mut opts);
    }
    let file = opts.open(path).map_err(|err| AppNotesError::Storage {
        detail: err.to_string(),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| AppNotesError::Storage {
                detail: err.to_string(),
            })?;
    }
    Ok(file)
}

fn open_private_rw(path: &Path) -> Result<fs::File, AppNotesError> {
    reject_if_symlink(path, "notes lock file")?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_no_follow(&mut opts);
    }
    let file = opts.open(path).map_err(|err| AppNotesError::Storage {
        detail: err.to_string(),
    })?;
    let meta = file.metadata().map_err(|err| AppNotesError::Storage {
        detail: err.to_string(),
    })?;
    if !meta.is_file() {
        return Err(AppNotesError::Storage {
            detail: "notes lock path must be a regular file".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_relative_filename_resolves_parent_to_current_dir() {
        let store = AppNotesStore::new("app-notes.json");
        let parent = store.ensure_private_parent();
        assert_eq!(parent, Ok(Path::new(".")));
    }
}
