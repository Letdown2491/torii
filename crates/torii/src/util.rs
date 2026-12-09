//! Small helpers used across torii.

use std::io::Write as _;
use std::path::Path;

use nostr::prelude::*;

/// The value of the first tag named `name`.
pub fn tag_value<'a>(ev: &'a Event, name: &str) -> Option<&'a str> {
    ev.tags
        .iter()
        .find(|t| t.as_slice().first().is_some_and(|k| k == name))
        .and_then(|t| t.content())
}

/// The name a profile goes by: its `name`, else its `display_name`.
pub fn profile_name(md: &Metadata) -> Option<String> {
    [md.name.as_deref(), md.display_name.as_deref()]
        .into_iter()
        .flatten()
        .find(|n| !n.is_empty())
        .map(str::to_string)
}

/// `N` random bytes, hex-encoded. rand's thread generator is a CSPRNG
/// seeded from the operating system.
pub fn random_hex<const N: usize>() -> String {
    let mut b = [0u8; N];
    rand::fill(&mut b);
    hex::encode(b)
}

/// Replace a file's contents durably: a uniquely named, synced temp file
/// beside it, renamed over it, and the directory synced. The temp file is
/// removed if anything fails.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", random_hex::<6>()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Lock a mutex, recovering it if a thread panicked while holding it.
/// torii's shared state is caches and counters that stay usable after a
/// panicked update, and one panic must not turn into a panic on every later
/// request.
pub trait Locked<T> {
    fn locked(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> Locked<T> for std::sync::Mutex<T> {
    fn locked(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// [`Locked`] for a read-write lock.
pub trait Shared<T> {
    fn reading(&self) -> std::sync::RwLockReadGuard<'_, T>;
    fn writing(&self) -> std::sync::RwLockWriteGuard<'_, T>;
}

impl<T> Shared<T> for std::sync::RwLock<T> {
    fn reading(&self) -> std::sync::RwLockReadGuard<'_, T> {
        self.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn writing(&self) -> std::sync::RwLockWriteGuard<'_, T> {
        self.write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
