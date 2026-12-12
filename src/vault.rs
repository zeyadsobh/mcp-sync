//! Secret storage.
//!
//! Production code stores secrets in the operating system's secret store through
//! [`OsSecretStore`]: Windows Credential Manager, the macOS login keychain, or the
//! freedesktop Secret Service on Linux and the BSDs. When no such store is reachable
//! (a headless Linux box, WSL without a keyring daemon), every call fails with a
//! [`SyncError::SecretStoreUnavailable`] that explains how to fix it. There is no
//! silent in-memory fallback.
//!
//! [`FileSecretStore`] is an explicit opt-in for machines without a secret store. It
//! keeps secrets as plain text in a file that only the current user can read, the same
//! trade-off `gh --insecure-storage` and Docker's `config.json` make.

use crate::error::{Result, SyncError};
use crate::fs_atomic::atomic_write;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// Service name under which every secret is stored in the OS secret store.
///
/// On Windows each secret is a generic credential whose target name is
/// `<VAR>.mcp-sync`. On macOS it is a generic password with service `mcp-sync` and
/// account `<VAR>`. On Linux it is a Secret Service item with the attributes
/// `service = mcp-sync` and `username = <VAR>`.
pub const CREDENTIAL_SERVICE: &str = "mcp-sync";

/// A place secrets can be read from and written to.
///
/// Tests use `MemoryVault` so they never touch a real secret store.
pub trait SecretVault: Send + Sync {
    fn get(&self, var: &str) -> Result<Option<String>>;
    fn set(&self, var: &str, value: &str) -> Result<()>;
    fn delete(&self, var: &str) -> Result<bool>;

    /// Which store this is (`"os"`, `"file:<path>"`, ...). The state ledger records it
    /// with the vault's secret hashes, so switching stores is noticed: the other store's
    /// values are then compared with every other copy instead of being trusted.
    fn store_id(&self) -> String;
}

/// Which backend holds secrets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretStoreKind {
    /// The operating system's secret store.
    #[default]
    Os,
    /// A plain-text file readable only by the current user. Opt-in only.
    File,
}

impl SecretStoreKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretStoreKind::Os => "os",
            SecretStoreKind::File => "file",
        }
    }
}

impl fmt::Display for SecretStoreKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecretStoreKind {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "os" => Ok(SecretStoreKind::Os),
            "file" => Ok(SecretStoreKind::File),
            other => Err(format!(
                "invalid secret store '{other}' (expected 'os' or 'file')"
            )),
        }
    }
}

/// Opens the configured secret store the first time it's used.
///
/// The CLI builds one of these for every command, but only commands that touch secrets
/// call into it. So `daemon stop` or `secret store os` still work when `config.toml`
/// is broken, which is exactly when you need them to fix it.
pub struct LazyVault<F> {
    open: F,
    vault: OnceLock<Box<dyn SecretVault>>,
}

impl<F> LazyVault<F>
where
    F: Fn() -> Result<Box<dyn SecretVault>> + Send + Sync,
{
    pub fn new(open: F) -> Self {
        Self {
            open,
            vault: OnceLock::new(),
        }
    }

    fn inner(&self) -> Result<&dyn SecretVault> {
        if let Some(v) = self.vault.get() {
            return Ok(v.as_ref());
        }
        let v = (self.open)()?;
        Ok(self.vault.get_or_init(|| v).as_ref())
    }
}

impl<F> SecretVault for LazyVault<F>
where
    F: Fn() -> Result<Box<dyn SecretVault>> + Send + Sync,
{
    fn get(&self, var: &str) -> Result<Option<String>> {
        self.inner()?.get(var)
    }
    fn set(&self, var: &str, value: &str) -> Result<()> {
        self.inner()?.set(var, value)
    }
    fn delete(&self, var: &str) -> Result<bool> {
        self.inner()?.delete(var)
    }
    fn store_id(&self) -> String {
        self.inner().map(|v| v.store_id()).unwrap_or_default()
    }
}

/// Open the secret store of the given kind. `secrets_file` is only used for
/// [`SecretStoreKind::File`].
pub fn open_secret_store(kind: SecretStoreKind, secrets_file: &Path) -> Box<dyn SecretVault> {
    match kind {
        SecretStoreKind::Os => Box::new(OsSecretStore::new()),
        SecretStoreKind::File => Box::new(FileSecretStore::new(secrets_file.to_path_buf())),
    }
}

/// Secrets in the operating system's secret store, via `keyring-core` and the
/// platform's store crate.
///
/// The platform store is opened lazily on first use, so a command that never touches
/// secrets never needs a working store. Only a successful open is cached: if the store
/// isn't reachable yet (the daemon started before the keyring unlocked), the next call
/// tries again.
#[derive(Default)]
pub struct OsSecretStore {
    store: OnceLock<Arc<keyring_core::CredentialStore>>,
    /// Serialises open attempts so two threads don't both open the store.
    opening: Mutex<()>,
}

impl fmt::Debug for OsSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsSecretStore").finish_non_exhaustive()
    }
}

impl OsSecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn store(&self) -> Result<&Arc<keyring_core::CredentialStore>> {
        if let Some(store) = self.store.get() {
            return Ok(store);
        }
        let _guard = self.opening.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(store) = self.store.get() {
            return Ok(store);
        }
        let store = platform_store().map_err(|e| SyncError::SecretStoreUnavailable {
            store: PLATFORM_STORE_NAME,
            hint: PLATFORM_STORE_HINT,
            detail: e.to_string(),
        })?;
        Ok(self.store.get_or_init(|| store))
    }

    fn entry(&self, var: &str) -> Result<keyring_core::Entry> {
        self.store()?
            .build(CREDENTIAL_SERVICE, var, None)
            .map_err(|e| vault_error("open", var, &e))
    }
}

impl SecretVault for OsSecretStore {
    fn store_id(&self) -> String {
        SecretStoreKind::Os.to_string()
    }

    fn get(&self, var: &str) -> Result<Option<String>> {
        match self.entry(var)?.get_password() {
            Ok(val) => Ok(Some(val)),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(vault_error("read", var, &e)),
        }
    }

    fn set(&self, var: &str, value: &str) -> Result<()> {
        self.entry(var)?
            .set_password(value)
            .map_err(|e| vault_error("store", var, &e))
    }

    fn delete(&self, var: &str) -> Result<bool> {
        match self.entry(var)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring_core::Error::NoEntry) => Ok(false),
            Err(e) => Err(vault_error("delete", var, &e)),
        }
    }
}

/// Map a `keyring-core` error to ours. Only `Display` is used: some variants carry the
/// raw secret bytes in their `Debug` output (`BadEncoding`, `BadDataFormat`), so this
/// must never format with `{:?}`.
fn vault_error(action: &str, var: &str, err: &keyring_core::Error) -> SyncError {
    SyncError::Vault(format!(
        "failed to {action} '{var}' in {PLATFORM_STORE_NAME}: {err}"
    ))
}

#[cfg(windows)]
const PLATFORM_STORE_NAME: &str = "Windows Credential Manager";
#[cfg(target_os = "macos")]
const PLATFORM_STORE_NAME: &str = "the macOS keychain";
#[cfg(all(unix, not(target_os = "macos")))]
const PLATFORM_STORE_NAME: &str = "the Secret Service";

#[cfg(windows)]
const PLATFORM_STORE_HINT: &str =
    "Make sure you are running in a normal user session (Credential Manager is per-user).";
#[cfg(target_os = "macos")]
const PLATFORM_STORE_HINT: &str =
    "Make sure you are logged in to a GUI session and your login keychain is unlocked.";
#[cfg(all(unix, not(target_os = "macos")))]
const PLATFORM_STORE_HINT: &str = "Start a Secret Service provider such as gnome-keyring or KeePassXC, \
     and make sure DBUS_SESSION_BUS_ADDRESS is set in this session.";

#[cfg(windows)]
fn platform_store() -> keyring_core::Result<Arc<keyring_core::CredentialStore>> {
    Ok(windows_native_keyring_store::Store::new()?)
}

#[cfg(target_os = "macos")]
fn platform_store() -> keyring_core::Result<Arc<keyring_core::CredentialStore>> {
    Ok(apple_native_keyring_store::keychain::Store::new()?)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_store() -> keyring_core::Result<Arc<keyring_core::CredentialStore>> {
    Ok(zbus_secret_service_keyring_store::Store::new()?)
}

/// Secrets kept as plain text in a JSON file that only the current user can read
/// (mode `0600` on Unix, an owner-only DACL on Windows).
///
/// This is weaker than an OS secret store: any process running as you, and anyone who
/// can read your disk or backups, can read the file. It exists for machines that have
/// no secret store at all, and is only used when the user asks for it.
///
/// Every read-modify-write holds an exclusive lock on a sidecar `secrets.json.lock`
/// file, so the CLI and the daemon can't overwrite each other's changes. (Locking
/// `secrets.json` itself wouldn't work: it is replaced on every write.)
#[derive(Debug)]
pub struct FileSecretStore {
    path: PathBuf,
}

/// `secrets` is required: a file with a mistyped field name must fail to load, not
/// read as an empty store that the next `set` overwrites.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretsFile {
    secrets: BTreeMap<String, String>,
}

impl FileSecretStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Take the cross-process lock. Released when the returned file is dropped.
    fn lock(&self) -> Result<std::fs::File> {
        let mut lock_path = self.path.clone().into_os_string();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        if let Some(dir) = lock_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| SyncError::io_path(dir, e))?;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| SyncError::io_path(&lock_path, e))?;
        file.lock().map_err(|e| SyncError::io_path(&lock_path, e))?;
        Ok(file)
    }

    fn load(&self) -> Result<SecretsFile> {
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SecretsFile::default()),
            Err(e) => return Err(SyncError::io_path(&self.path, e)),
        };
        // Only the position goes into the message: serde's own message can quote the
        // input (for example "invalid type: string \"...\"").
        serde_json::from_str(&raw).map_err(|e| {
            SyncError::Vault(format!(
                "secrets file {} is not valid (line {}, column {}); expected {{\"secrets\": {{\"VAR\": \"value\"}}}}",
                self.path.display(),
                e.line(),
                e.column()
            ))
        })
    }

    fn save(&self, file: &SecretsFile) -> Result<()> {
        let mut json = serde_json::to_string_pretty(file)
            .map_err(|e| SyncError::Vault(format!("failed to serialize secrets file: {e}")))?;
        json.push('\n');
        atomic_write(&self.path, json.as_bytes(), true, None)
    }
}

impl SecretVault for FileSecretStore {
    /// `file:<absolute path>`: two different secrets files are two different stores.
    fn store_id(&self) -> String {
        let path = std::fs::canonicalize(&self.path)
            .or_else(|_| std::path::absolute(&self.path))
            .unwrap_or_else(|_| self.path.clone());
        format!("{}:{}", SecretStoreKind::File, path.display())
    }

    fn get(&self, var: &str) -> Result<Option<String>> {
        // Reads need no lock: writes replace the file atomically.
        Ok(self.load()?.secrets.remove(var))
    }

    fn set(&self, var: &str, value: &str) -> Result<()> {
        let _lock = self.lock()?;
        let mut file = self.load()?;
        if file.secrets.get(var).map(String::as_str) == Some(value) {
            return Ok(());
        }
        file.secrets.insert(var.to_string(), value.to_string());
        self.save(&file)
    }

    fn delete(&self, var: &str) -> Result<bool> {
        let _lock = self.lock()?;
        let mut file = self.load()?;
        if file.secrets.remove(var).is_none() {
            return Ok(false);
        }
        self.save(&file)?;
        Ok(true)
    }
}

/// Thread-safe in-memory [`SecretVault`] for tests.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct MemoryVault {
    entries: RwLock<BTreeMap<String, String>>,
    id: String,
}

impl MemoryVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_entries<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let map: BTreeMap<String, String> = iter
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        Self {
            entries: RwLock::new(map),
            id: String::new(),
        }
    }

    /// Give this vault a store id, to simulate switching between stores.
    pub fn with_store_id(mut self, id: &str) -> Self {
        self.id = id.to_string();
        self
    }

    pub fn snapshot(&self) -> BTreeMap<String, String> {
        self.entries
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl SecretVault for MemoryVault {
    fn store_id(&self) -> String {
        if self.id.is_empty() {
            "memory".into()
        } else {
            self.id.clone()
        }
    }

    fn get(&self, var: &str) -> Result<Option<String>> {
        Ok(self
            .entries
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(var)
            .cloned())
    }

    fn set(&self, var: &str, value: &str) -> Result<()> {
        self.entries
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(var.to_string(), value.to_string());
        Ok(())
    }

    fn delete(&self, var: &str) -> Result<bool> {
        Ok(self
            .entries
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(var)
            .is_some())
    }
}

/// Read-through overlay used by `--dry-run`, `diff` and `status` so the underlying
/// store is never changed.
pub struct DryRunVault<'a> {
    inner: &'a dyn SecretVault,
    overlay: RwLock<BTreeMap<String, Option<String>>>,
}

impl<'a> DryRunVault<'a> {
    pub fn new(inner: &'a dyn SecretVault) -> Self {
        Self {
            inner,
            overlay: RwLock::new(BTreeMap::new()),
        }
    }
}

impl SecretVault for DryRunVault<'_> {
    fn store_id(&self) -> String {
        self.inner.store_id()
    }

    fn get(&self, var: &str) -> Result<Option<String>> {
        if let Some(entry) = self
            .overlay
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(var)
        {
            return Ok(entry.clone());
        }
        self.inner.get(var)
    }

    fn set(&self, var: &str, value: &str) -> Result<()> {
        self.overlay
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(var.to_string(), Some(value.to_string()));
        Ok(())
    }

    fn delete(&self, var: &str) -> Result<bool> {
        let existed = self.get(var)?.is_some();
        self.overlay
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(var.to_string(), None);
        Ok(existed)
    }
}

/// Caches reads for the length of one sync pass, so a secret used by several servers
/// and clients is fetched from the OS store once. Writes and deletes go straight
/// through and update the cache. Drop it at the end of the pass so the next pass sees
/// changes made outside mcp-sync.
pub struct CachingVault<'a> {
    inner: &'a dyn SecretVault,
    cache: RwLock<BTreeMap<String, Option<String>>>,
}

impl<'a> CachingVault<'a> {
    pub fn new(inner: &'a dyn SecretVault) -> Self {
        Self {
            inner,
            cache: RwLock::new(BTreeMap::new()),
        }
    }
}

impl SecretVault for CachingVault<'_> {
    fn store_id(&self) -> String {
        self.inner.store_id()
    }

    // Every operation holds the cache's write lock across the backing-store call, so a
    // slow `get` can't overwrite the result of a `set` that finished meanwhile. The
    // cache only lives for one sync pass, so the lost read concurrency doesn't matter.
    fn get(&self, var: &str) -> Result<Option<String>> {
        let mut cache = self.cache.write().unwrap_or_else(|p| p.into_inner());
        if let Some(hit) = cache.get(var) {
            return Ok(hit.clone());
        }
        let value = self.inner.get(var)?;
        cache.insert(var.to_string(), value.clone());
        Ok(value)
    }

    fn set(&self, var: &str, value: &str) -> Result<()> {
        let mut cache = self.cache.write().unwrap_or_else(|p| p.into_inner());
        self.inner.set(var, value)?;
        cache.insert(var.to_string(), Some(value.to_string()));
        Ok(())
    }

    fn delete(&self, var: &str) -> Result<bool> {
        let mut cache = self.cache.write().unwrap_or_else(|p| p.into_inner());
        let existed = self.inner.delete(var)?;
        cache.insert(var.to_string(), None);
        Ok(existed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct CountingVault {
        inner: MemoryVault,
        gets: std::sync::atomic::AtomicUsize,
    }

    impl SecretVault for CountingVault {
        fn store_id(&self) -> String {
            self.inner.store_id()
        }
        fn get(&self, var: &str) -> Result<Option<String>> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.get(var)
        }
        fn set(&self, var: &str, value: &str) -> Result<()> {
            self.inner.set(var, value)
        }
        fn delete(&self, var: &str) -> Result<bool> {
            self.inner.delete(var)
        }
    }

    #[test]
    fn caching_vault_reports_the_backing_store() {
        let backing = MemoryVault::new().with_store_id("file");
        assert_eq!(CachingVault::new(&backing).store_id(), "file");
        let cached = CachingVault::new(&backing);
        assert_eq!(DryRunVault::new(&cached).store_id(), "file");
    }

    #[test]
    fn caching_vault_reads_each_var_once_and_writes_through() {
        let backing = CountingVault::default();
        backing.inner.set("A", "fake-a").unwrap();
        let cache = CachingVault::new(&backing);

        for _ in 0..3 {
            assert_eq!(cache.get("A").unwrap().as_deref(), Some("fake-a"));
            assert_eq!(cache.get("MISSING").unwrap(), None);
        }
        assert_eq!(backing.gets.load(std::sync::atomic::Ordering::Relaxed), 2);

        cache.set("A", "fake-b").unwrap();
        assert_eq!(backing.inner.get("A").unwrap().as_deref(), Some("fake-b"));
        assert_eq!(cache.get("A").unwrap().as_deref(), Some("fake-b"));

        assert!(cache.delete("A").unwrap());
        assert_eq!(backing.inner.get("A").unwrap(), None);
        assert_eq!(cache.get("A").unwrap(), None);
        assert_eq!(backing.gets.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn file_store_round_trips_and_only_writes_on_change() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("secrets.json");
        let store = FileSecretStore::new(path.clone());

        assert_eq!(store.get("A_TOKEN").unwrap(), None);
        assert!(!store.delete("A_TOKEN").unwrap());
        assert!(
            !path.exists(),
            "reads and no-op deletes must not create the file"
        );

        store.set("A_TOKEN", "fake-value-1").unwrap();
        assert_eq!(
            store.get("A_TOKEN").unwrap().as_deref(),
            Some("fake-value-1")
        );

        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        store.set("A_TOKEN", "fake-value-1").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );

        assert!(store.delete("A_TOKEN").unwrap());
        assert_eq!(store.get("A_TOKEN").unwrap(), None);
    }

    #[test]
    fn file_store_error_on_corrupt_file_does_not_echo_contents() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("secrets.json");
        for body in [
            "{\"secrets\": {\"A\": \"fake-leaky-value\"",
            // Wrong type: serde's message would quote the string.
            "{\"secrets\": \"fake-leaky-value\"}",
            "{\"secrets\": {\"A\": [\"fake-leaky-value\"]}}",
        ] {
            std::fs::write(&path, body).unwrap();
            let err = FileSecretStore::new(path.clone())
                .get("A")
                .unwrap_err()
                .to_string();
            assert!(
                !err.contains("fake-leaky-value"),
                "error leaked file contents"
            );
            assert!(err.contains("line"), "{err}");
        }
    }

    #[test]
    fn file_store_without_secrets_field_fails_instead_of_reading_empty() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("secrets.json");
        let body = "{\"secret\": {\"A\": \"fake-value\"}}";
        std::fs::write(&path, body).unwrap();
        let store = FileSecretStore::new(path.clone());
        let err = store.get("A").unwrap_err().to_string();
        assert!(!err.contains("fake-value"), "error leaked file contents");
        assert!(store.set("B", "fake-other").is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            body,
            "file untouched"
        );
    }

    /// Two handles on one file (standing in for the CLI and the daemon) each add a key
    /// many times from separate threads; no write may be lost.
    #[test]
    fn file_store_concurrent_writers_do_not_lose_updates() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("secrets.json");
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = FileSecretStore::new(path);
                    for i in 0..15 {
                        store.set(&format!("V_{t}_{i}"), "fake").unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let all = FileSecretStore::new(path).load().unwrap().secrets;
        assert_eq!(all.len(), 60);
    }

    #[test]
    fn lazy_vault_only_opens_when_used() {
        let opened = std::sync::atomic::AtomicUsize::new(0);
        let lazy = LazyVault::new(|| {
            opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(SyncError::Settings("broken config.toml".into()))
        });
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(lazy.get("A").is_err());
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn file_store_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("secrets.json");
        FileSecretStore::new(path.clone()).set("A", "fake").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn secret_store_kind_parses() {
        assert_eq!("os".parse::<SecretStoreKind>(), Ok(SecretStoreKind::Os));
        assert_eq!("file".parse::<SecretStoreKind>(), Ok(SecretStoreKind::File));
        assert!("plain".parse::<SecretStoreKind>().is_err());
    }
}
