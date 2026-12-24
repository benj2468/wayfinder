//! `std`-backed [`DurableStore`]: a file, written atomically via a `.tmp`
//! sibling + `rename`.

use std::io::Write;
use std::io::{self};
use std::path::Path;
use std::path::PathBuf;

use crate::DurableStore;

/// A [`DurableStore`] backed by a single file at a fixed path.
///
/// `save` writes to a `.tmp` sibling, flushes it, then renames it over the
/// target — atomic on the same filesystem, so a crash mid-write leaves the
/// previous blob (or nothing, on the first save), never a torn one. A failure
/// best-effort removes the `.tmp`; if even that fails, it is logged and the
/// original write error returned, since a lingering `.tmp` costs disk space
/// rather than correctness.
///
/// On Unix the directory is flushed too, so a `save` that returned `Ok` also
/// outlasts a power cut, unless the filesystem has no way to flush a directory.
/// If that flush fails, `save` returns the error with the new blob already in
/// place.
pub struct FileStore {
    path: PathBuf,
    /// Unix permission bits to stamp on the file, when the blob is sensitive
    /// enough that the process umask is not a safe default. `None` leaves the
    /// mode to the umask, which is right for everything that isn't a secret.
    mode: Option<u32>,
}

impl FileStore {
    /// A store backed by `path`. The file need not exist yet — the first
    /// `load` will see it as an empty store (`Ok(None)`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            mode: None,
        }
    }

    /// Restrict the stored file to `mode` (Unix permission bits, e.g.
    /// `0o600`), for a blob that carries a secret — a node identity seed, say.
    ///
    /// Applied to the `.tmp` file *before* the rename, so the blob is never
    /// briefly world-readable: the rename carries the temporary file's
    /// permissions onto the target, and re-applies them on every save rather
    /// than only when the file is first created. A no-op on non-Unix targets,
    /// where the mode has no meaning.
    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = Some(mode);
        self
    }

    /// The path this store is backed by, for callers naming it in their own
    /// messages — this type's [`DurableStore::Error`] is a bare [`io::Error`],
    /// which cannot carry it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn tmp_path(&self) -> PathBuf {
        let mut tmp = self.path.as_os_str().to_os_string();
        tmp.push(".tmp");
        PathBuf::from(tmp)
    }
}

impl DurableStore for FileStore {
    type Error = io::Error;

    fn load(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if bytes.len() > out.len() {
            return Err(io::Error::other(format!(
                "durable blob at {} is {} bytes, exceeds the {}-byte read buffer",
                self.path.display(),
                bytes.len(),
                out.len()
            )));
        }
        out[..bytes.len()].copy_from_slice(&bytes);
        Ok(Some(bytes.len()))
    }

    fn save(&mut self, data: &[u8]) -> Result<(), Self::Error> {
        let tmp_path = self.tmp_path();
        let result = save_via_tmp(&tmp_path, &self.path, data, self.mode, sync_dir);
        if let Err(write_err) = &result
            && let Err(cleanup_err) = std::fs::remove_file(&tmp_path)
            && cleanup_err.kind() != io::ErrorKind::NotFound
        {
            // `NotFound` means the write failed before creating the `.tmp` at
            // all — nothing to clean up. Anything else means one exists and
            // could not be removed.
            tracing::warn!(
                path = %tmp_path.display(),
                write_error = %write_err,
                cleanup_error = %cleanup_err,
                "failed to clean up a stale .tmp file after a failed durable write; \
                 it will be overwritten by the next successful save"
            );
        }
        result
    }

    /// Removes a `.tmp` sibling left behind by an interrupted save.
    ///
    /// This was originally the trait's default no-op, on the argument that a
    /// completed `save` renames its temporary away and so leaves no second
    /// copy. True of a *completed* save — but one interrupted between
    /// `write_all` and the `rename` leaves `<path>.tmp` holding the blob in
    /// full, its cleanup is best-effort, and it does not run at all if the
    /// process was killed or the host lost power. For a blob carrying a node
    /// identity seed, that stray file is exactly the superseded readable copy
    /// [`DurableStore::scrub`] exists to remove.
    fn scrub(&mut self) -> Result<(), Self::Error> {
        if remove_if_present(&self.tmp_path())? {
            sync_dir(dir_of(&self.path))?;
        }
        Ok(())
    }

    /// Removes the file, and any `.tmp` sibling with it — see
    /// [`scrub`](Self::scrub), which is where the second copy comes from.
    ///
    /// A missing file is success, not `NotFound`: the store is already in the
    /// state this asks for.
    fn erase(&mut self) -> Result<(), Self::Error> {
        let removed = remove_if_present(&self.path)?;
        if remove_if_present(&self.tmp_path())? || removed {
            sync_dir(dir_of(&self.path))?;
        }
        Ok(())
    }
}

/// Remove `path`, treating "it was not there" as success. Returns whether it
/// was.
fn remove_if_present(path: &Path) -> io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The directory holding `path`, which may be a bare file name.
fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Flush the directory `dir`, making renames and removals in it durable.
///
/// Some network and FUSE filesystems cannot flush a directory and say
/// `EINVAL` or "unsupported". That is not an error here: nothing better is to
/// be had there, and failing would refuse every save.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    match std::fs::File::open(dir)?.sync_all() {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            tracing::debug!(dir = %dir.display(), error = %e, "filesystem cannot flush a directory");
            Ok(())
        }
        result => result,
    }
}

/// Elsewhere a directory cannot be opened as a file.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Write `data` to `tmp_path`, flush it, rename it over `path`, then make that
/// durable with `sync_dir`.
/// Factored out of [`DurableStore::save`] so the `.tmp`-cleanup-on-failure
/// step in the caller has a single fallible operation to wrap.
///
/// `mode`, when set, is on the temporary file before any of the blob is, so
/// the blob is restricted for as long as it exists, under either name (see
/// [`FileStore::with_mode`]).
fn save_via_tmp(
    tmp_path: &Path,
    path: &Path,
    data: &[u8],
    mode: Option<u32>,
    sync_dir: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut tmp = create_tmp(tmp_path, mode)?;
    tmp.write_all(data)?;
    tmp.sync_all()?;
    std::fs::rename(tmp_path, path)?;
    sync_dir(dir_of(path))
}

/// Create `tmp_path` empty, or empty one an interrupted save left there, with
/// `mode` already on it when one is set.
fn create_tmp(tmp_path: &Path, mode: Option<u32>) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let tmp = options.open(tmp_path)?;
    // The mode above applies only to a file the open created, and is narrowed
    // by the umask; this covers a leftover, and makes it exact.
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        tmp.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(tmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_path(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "wayfinder-storage-test-{}-{label}-{n}.bin",
            std::process::id()
        ))
    }

    /// A store with nothing saved yet reads as a legitimately fresh store,
    /// not an error.
    #[test]
    fn load_before_any_save_is_none() {
        let path = unique_path("fresh");
        let mut store = FileStore::new(&path);
        let mut buf = [0u8; 64];

        assert_eq!(store.load(&mut buf).unwrap(), None);
    }

    /// A saved blob round-trips through load byte-for-byte.
    #[test]
    fn save_then_load_round_trips() {
        let path = unique_path("roundtrip");
        let mut store = FileStore::new(&path);
        let data = b"the quick brown fox";

        store.save(data).unwrap();

        let mut buf = [0u8; 64];
        let n = store.load(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], data);

        std::fs::remove_file(&path).ok();
    }

    /// A second save replaces the first, not appends to it.
    #[test]
    fn second_save_replaces_first() {
        let path = unique_path("replace");
        let mut store = FileStore::new(&path);

        store.save(b"version one").unwrap();
        store.save(b"v2").unwrap();

        let mut buf = [0u8; 64];
        let n = store.load(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"v2");

        std::fs::remove_file(&path).ok();
    }

    /// A blob larger than the caller's read buffer is an error, not a
    /// silent truncation.
    #[test]
    fn load_rejects_undersized_buffer() {
        let path = unique_path("oversized");
        let mut store = FileStore::new(&path);
        store
            .save(b"this string is longer than four bytes")
            .unwrap();

        let mut tiny = [0u8; 4];
        assert!(store.load(&mut tiny).is_err());

        std::fs::remove_file(&path).ok();
    }

    /// `save` never leaves a `.tmp` sibling behind after a successful write
    /// — it should have been renamed away, not merely copied.
    #[test]
    fn successful_save_leaves_no_tmp_sibling() {
        let path = unique_path("no-tmp-litter");
        let mut store = FileStore::new(&path);

        store.save(b"data").unwrap();

        assert!(
            !store.tmp_path().exists(),
            "a successful save must rename its .tmp file away, not leave a copy"
        );
        std::fs::remove_file(&path).ok();
    }

    /// The rename, not only the contents, has to outlast a power cut: until the
    /// directory is flushed the previous blob can come back.
    #[test]
    fn a_save_flushes_the_directory_once_the_file_is_in_place() {
        let path = unique_path("dir-sync");
        let mut flushed = Vec::new();
        save_via_tmp(&path.with_extension("tmp"), &path, b"new", None, |dir| {
            flushed.push((dir.to_path_buf(), std::fs::read(&path)?));
            Ok(())
        })
        .unwrap();
        assert_eq!(flushed, [(std::env::temp_dir(), b"new".to_vec())]);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_save_whose_directory_was_not_flushed_is_an_error() {
        let path = unique_path("dir-sync-fails");
        let fails = |_: &Path| Err(io::Error::other("no"));
        save_via_tmp(&path.with_extension("tmp"), &path, b"new", None, fails).unwrap_err();
        std::fs::remove_file(&path).unwrap();
    }

    /// A blob may be configured by a bare file name.
    #[test]
    fn the_directory_of_any_path_can_be_flushed() {
        for path in [Path::new("bare-name"), &unique_path("absolute")] {
            sync_dir(dir_of(path)).unwrap();
        }
        #[cfg(unix)]
        sync_dir(dir_of(Path::new("/no/such/directory/x"))).unwrap_err();
    }

    /// A store carrying a secret must land on disk already restricted: the
    /// mode is applied to the `.tmp` file *before* the rename, since the
    /// rename carries the temporary file's permissions onto the target. A
    /// mode set only after the rename would leave a window in which the
    /// secret is readable by everyone.
    #[cfg(unix)]
    #[test]
    fn save_with_a_mode_applies_it_to_the_renamed_file() {
        use std::os::unix::fs::PermissionsExt;

        let path = unique_path("mode");
        let mut store = FileStore::new(&path).with_mode(0o600);

        store.save(b"a secret").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "a store given a mode must restrict the file it renames into place"
        );

        std::fs::remove_file(&path).ok();
    }

    /// The temporary file is restricted while it is still empty, also when an
    /// interrupted save left one behind with a wider mode.
    #[cfg(unix)]
    #[test]
    fn the_tmp_file_is_restricted_before_anything_is_written() {
        use std::os::unix::fs::PermissionsExt;

        let tmp_path = unique_path("mode-tmp");
        for leftover in [false, true] {
            if leftover {
                std::fs::write(&tmp_path, b"half a secret").unwrap();
                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644))
                    .unwrap();
            }

            let tmp = create_tmp(&tmp_path, Some(0o600)).unwrap();

            let metadata = tmp.metadata().unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            assert_eq!(metadata.len(), 0);
            std::fs::remove_file(&tmp_path).unwrap();
        }
    }

    /// Re-saving over an existing file keeps the restricted mode: the second
    /// save renames a fresh `.tmp` over the target, so the mode has to be
    /// re-applied every time rather than only on creation.
    #[cfg(unix)]
    #[test]
    fn resave_with_a_mode_keeps_the_file_restricted() {
        use std::os::unix::fs::PermissionsExt;

        let path = unique_path("mode-resave");
        let mut store = FileStore::new(&path).with_mode(0o600);

        store.save(b"first").unwrap();
        store.save(b"second").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        std::fs::remove_file(&path).ok();
    }

    /// A `save` into a directory that doesn't exist fails (no directory
    /// auto-creation — that's a caller decision, this type doesn't guess),
    /// and does not fabricate a saved blob: a subsequent `load` still finds
    /// nothing.
    #[test]
    fn save_into_missing_directory_fails_cleanly() {
        let path = std::env::temp_dir()
            .join(format!(
                "wayfinder-storage-test-{}-no-such-dir",
                std::process::id()
            ))
            .join("deep")
            .join("file.bin");
        let mut store = FileStore::new(&path);

        assert!(store.save(b"data").is_err());

        let mut buf = [0u8; 64];
        assert_eq!(store.load(&mut buf).unwrap(), None);
    }

    /// `erase` returns the store to never-written, and takes the file with
    /// it: a blob holding a secret must not survive as an unreferenced file
    /// on disk.
    #[test]
    fn erase_removes_the_file() {
        let path = unique_path("erase");
        let mut store = FileStore::new(&path);
        store.save(b"a secret").unwrap();

        store.erase().unwrap();

        assert!(!path.exists(), "erase must remove the backing file");
        let mut buf = [0u8; 64];
        assert_eq!(store.load(&mut buf).unwrap(), None);
    }

    /// `erase` on a store that was never written is not an error — the
    /// desired end state already holds, and a caller erasing before minting
    /// a fresh identity must not have to special-case a fresh device.
    #[test]
    fn erase_on_a_missing_file_is_ok() {
        let path = unique_path("erase-missing");
        let mut store = FileStore::new(&path);

        store.erase().unwrap();

        let mut buf = [0u8; 64];
        assert_eq!(store.load(&mut buf).unwrap(), None);
    }

    /// **A `.tmp` left by an interrupted save is a complete second copy of the
    /// blob**, and `scrub`/`erase` must both remove it.
    ///
    /// `save` writes the temporary, then renames. Interrupted in between — a
    /// killed process, a power cut — it leaves the file behind holding
    /// everything, including a node identity seed, and its best-effort cleanup
    /// never ran.
    #[test]
    fn a_stray_tmp_from_an_interrupted_save_is_removed() {
        let path = unique_path("stray-tmp");
        let mut store = FileStore::new(&path);
        store.save(b"the current secret").unwrap();
        // What an interrupted save leaves: the temporary, written in full,
        // never renamed.
        std::fs::write(store.tmp_path(), b"a superseded secret").unwrap();

        store.scrub().unwrap();
        assert!(
            !store.tmp_path().exists(),
            "scrub must remove a stray temporary; it holds the whole blob"
        );

        std::fs::write(store.tmp_path(), b"a superseded secret").unwrap();
        store.erase().unwrap();
        assert!(!store.tmp_path().exists(), "and so must erase");
        assert!(!path.exists());
    }

    /// `scrub` leaves the current blob alone — it removes superseded copies,
    /// not the value.
    #[test]
    fn scrub_keeps_the_current_blob_and_leaves_no_sibling() {
        let path = unique_path("scrub");
        let mut store = FileStore::new(&path);
        store.save(b"an old secret").unwrap();
        store.save(b"the new secret").unwrap();

        store.scrub().unwrap();

        let mut buf = [0u8; 64];
        let n = store.load(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"the new secret");
        assert!(!store.tmp_path().exists());

        std::fs::remove_file(&path).ok();
    }
}
