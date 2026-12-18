//! Atomic JSON BR/EDR link-key store keyed by local adapter BD_ADDR and peer BD_ADDR.
//!
//! Default locations:
//! - Windows: `%LOCALAPPDATA%\gamepods\keys.json`
//! - macOS: `~/Library/Application Support/gamepods/keys.json`
//! - Linux: `$XDG_DATA_HOME/gamepods/keys.json` (or `~/.local/share/gamepods/keys.json`)

use crate::error::{BtError, BtResult};
use crate::types::{BdAddr, LinkKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Persisted link-key metadata for one paired peer under a specific local adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkKeyRecord {
    /// 128-bit BR/EDR link key.
    pub key: LinkKey,
    /// Bluetooth HCI Link Key Type (e.g. `0x04` Unauthenticated Combination Key P-192,
    /// `0x07` Unauthenticated Combination Key P-256).
    pub key_type: u8,
    /// Optional friendly peer name captured during pairing or inquiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional headset model label (e.g. `"AirPods Pro 3"`, `"AirPods Max"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional Apple BLE product ID (e.g. `0x2027` for AirPods Pro 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u16>,
    /// Unix timestamp (seconds) when this record was last written.
    pub updated_at_unix: u64,
    /// Unix timestamp (seconds) when this headset was last connected/used.
    #[serde(default)]
    pub last_used_unix: u64,
}

impl LinkKeyRecord {
    /// Effective last-used timestamp (falls back to `updated_at_unix` for v1 records).
    pub const fn effective_last_used_unix(&self) -> u64 {
        if self.last_used_unix > 0 {
            self.last_used_unix
        } else {
            self.updated_at_unix
        }
    }
}

/// Public multi-headset summary entry returned by [`KeyStore::list_known_headsets`].
///
/// Contains no raw link-key bytes so it can be safely surfaced in UI / API diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHeadsetRecord {
    /// Local Bluetooth adapter BD_ADDR that holds this link key.
    pub adapter: BdAddr,
    /// Peer headset BD_ADDR.
    pub address: BdAddr,
    /// Optional friendly device name (e.g. `"Luke's AirPods Pro"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional model label (e.g. `"AirPods Pro 3"`, `"AirPods Max"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional Apple product ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u16>,
    /// Unix timestamp (seconds) when this headset was last used.
    pub last_used_unix: u64,
    /// Unix timestamp (seconds) when this link key was last written.
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyStoreFile {
    version: u32,
    /// Outer key: local adapter BD_ADDR (`AA:BB:CC:DD:EE:FF`).
    /// Inner key: peer BD_ADDR (`11:22:33:44:55:66`).
    adapters: BTreeMap<String, BTreeMap<String, LinkKeyRecord>>,
}

impl Default for KeyStoreFile {
    fn default() -> Self {
        Self {
            version: 1,
            adapters: BTreeMap::new(),
        }
    }
}

/// Thread-safe, crash-safe JSON link-key store.
#[derive(Debug, Clone)]
pub struct KeyStore {
    path: PathBuf,
    state: Arc<RwLock<KeyStoreFile>>,
    write_lock: Arc<Mutex<()>>,
}

impl KeyStore {
    /// Resolve the platform-conventional path for `keys.json`.
    ///
    /// - Windows: `%LOCALAPPDATA%/gamepods/keys.json`
    /// - macOS: `~/Library/Application Support/gamepods/keys.json`
    /// - Linux: `$XDG_DATA_HOME/gamepods/keys.json` or `~/.local/share/gamepods/keys.json`
    pub fn default_path() -> BtResult<PathBuf> {
        #[cfg(target_os = "windows")]
        {
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                if !local_app_data.trim().is_empty() {
                    return Ok(PathBuf::from(local_app_data)
                        .join("gamepods")
                        .join("keys.json"));
                }
            }
            if let Ok(profile) = std::env::var("USERPROFILE") {
                if !profile.trim().is_empty() {
                    return Ok(PathBuf::from(profile)
                        .join("AppData")
                        .join("Local")
                        .join("gamepods")
                        .join("keys.json"));
                }
            }
            Err(BtError::Keystore(
                "unable to resolve %LOCALAPPDATA% for keys.json".into(),
            ))
        }

        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME")
                .map_err(|_| BtError::Keystore("unable to resolve $HOME for keys.json".into()))?;
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("gamepods")
                .join("keys.json"))
        }

        #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
        {
            if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
                if !xdg.trim().is_empty() {
                    return Ok(PathBuf::from(xdg).join("gamepods").join("keys.json"));
                }
            }
            let home = std::env::var("HOME").map_err(|_| {
                BtError::Keystore("unable to resolve $XDG_DATA_HOME or $HOME for keys.json".into())
            })?;
            Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("gamepods")
                .join("keys.json"))
        }
    }

    /// Open (or initialize) the default platform key store.
    pub fn open_default() -> BtResult<Self> {
        let path = Self::default_path()?;
        Self::open(path)
    }

    /// Open a key store at an explicit path, loading existing keys if the file exists.
    pub fn open(path: impl Into<PathBuf>) -> BtResult<Self> {
        const MAX_KEYSTORE_BYTES: u64 = 1024 * 1024;
        let path = path.into();
        let data = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(BtError::Keystore(format!(
                        "refusing to open non-regular keystore path {}",
                        path.display()
                    )));
                }
                if meta.len() > MAX_KEYSTORE_BYTES {
                    return Err(BtError::Keystore(format!(
                        "keystore {} exceeds {} byte limit",
                        path.display(),
                        MAX_KEYSTORE_BYTES
                    )));
                }
                let raw = fs::read_to_string(&path)?;
                let trimmed = raw.trim_start_matches('\u{feff}');
                if trimmed.trim().is_empty() {
                    KeyStoreFile::default()
                } else {
                    serde_json::from_str::<KeyStoreFile>(trimmed).map_err(|e| {
                        BtError::Keystore(format!("failed to parse {}: {e}", path.display()))
                    })?
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => KeyStoreFile::default(),
            Err(err) => return Err(err.into()),
        };

        Ok(Self {
            path,
            state: Arc::new(RwLock::new(data)),
            write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Return the path of the backing JSON file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Look up a stored link key for `(local_adapter, peer)`.
    pub fn get(&self, local: BdAddr, peer: BdAddr) -> Option<LinkKeyRecord> {
        let guard = self.state.read().ok()?;
        let local_key = local.to_string();
        let peer_key = peer.to_string();
        guard
            .adapters
            .get(&local_key)
            .and_then(|peers| peers.get(&peer_key))
            .cloned()
    }

    /// Insert or update a link key for `(local_adapter, peer)` and atomically persist to disk.
    pub fn put(
        &self,
        local: BdAddr,
        peer: BdAddr,
        key: LinkKey,
        key_type: u8,
        name: Option<String>,
    ) -> BtResult<LinkKeyRecord> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| BtError::Keystore("keystore write lock poisoned".into()))?;

        let mut candidate = self
            .state
            .read()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?
            .clone();

        let peers = candidate.adapters.entry(local.to_string()).or_default();
        let peer_key = peer.to_string();
        let existing = peers.get(&peer_key);
        let existing_name = existing.and_then(|r| r.name.clone());
        let existing_model = existing.and_then(|r| r.model.clone());
        let existing_pid = existing.and_then(|r| r.product_id);
        let record = LinkKeyRecord {
            key,
            key_type,
            name: name.or(existing_name),
            model: existing_model,
            product_id: existing_pid,
            updated_at_unix: now,
            last_used_unix: now,
        };
        peers.insert(peer_key, record.clone());

        self.write_atomic(&candidate)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?;
        *guard = candidate;
        Ok(record)
    }

    /// Remove a stored link key for `(local_adapter, peer)` and atomically persist.
    pub fn remove(&self, local: BdAddr, peer: BdAddr) -> BtResult<bool> {
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| BtError::Keystore("keystore write lock poisoned".into()))?;

        let mut candidate = self
            .state
            .read()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?
            .clone();

        let local_key = local.to_string();
        let peer_key = peer.to_string();
        let removed = candidate
            .adapters
            .get_mut(&local_key)
            .and_then(|peers| peers.remove(&peer_key))
            .is_some();
        if !removed {
            return Ok(false);
        }
        if candidate
            .adapters
            .get(&local_key)
            .is_some_and(|peers| peers.is_empty())
        {
            candidate.adapters.remove(&local_key);
        }

        self.write_atomic(&candidate)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?;
        *guard = candidate;
        Ok(true)
    }

    /// Remove all stored link keys for `peer` across every local adapter and atomically persist.
    pub fn remove_peer(&self, peer: BdAddr) -> BtResult<usize> {
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| BtError::Keystore("keystore write lock poisoned".into()))?;

        let mut candidate = self
            .state
            .read()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?
            .clone();

        let peer_key = peer.to_string();
        let mut removed_count = 0usize;
        candidate.adapters.retain(|_, peers| {
            if peers.remove(&peer_key).is_some() {
                removed_count += 1;
            }
            !peers.is_empty()
        });
        if removed_count == 0 {
            return Ok(0);
        }

        self.write_atomic(&candidate)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?;
        *guard = candidate;
        Ok(removed_count)
    }

    /// List all paired peers stored under a specific local adapter.
    pub fn list_peers(&self, local: BdAddr) -> Vec<(BdAddr, LinkKeyRecord)> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        let Some(peers) = guard.adapters.get(&local.to_string()) else {
            return Vec::new();
        };
        peers
            .iter()
            .filter_map(|(addr, rec)| addr.parse::<BdAddr>().ok().map(|b| (b, rec.clone())))
            .collect()
    }

    /// Update friendly name, model label, and/or product ID metadata for a known paired headset.
    ///
    /// Returns `Ok(true)` if the record existed and was updated, `Ok(false)` if not found.
    pub fn update_headset_metadata(
        &self,
        local: BdAddr,
        peer: BdAddr,
        name: Option<String>,
        model: Option<String>,
        product_id: Option<u16>,
    ) -> BtResult<bool> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| BtError::Keystore("keystore write lock poisoned".into()))?;

        let mut candidate = self
            .state
            .read()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?
            .clone();

        let found = candidate
            .adapters
            .get_mut(&local.to_string())
            .and_then(|peers| peers.get_mut(&peer.to_string()));
        let Some(rec) = found else {
            return Ok(false);
        };
        if name.is_some() {
            rec.name = name;
        }
        if model.is_some() {
            rec.model = model;
        }
        if product_id.is_some() {
            rec.product_id = product_id;
        }
        rec.updated_at_unix = now;

        self.write_atomic(&candidate)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?;
        *guard = candidate;
        Ok(true)
    }

    /// Record that `(local, peer)` was just connected/used now and atomically persist.
    pub fn touch_last_used(&self, local: BdAddr, peer: BdAddr) -> BtResult<bool> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.touch_last_used_at(local, peer, now)
    }

    /// Record an explicit `last_used_unix` timestamp for `(local, peer)` and atomically persist.
    pub fn touch_last_used_at(
        &self,
        local: BdAddr,
        peer: BdAddr,
        last_used_unix: u64,
    ) -> BtResult<bool> {
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| BtError::Keystore("keystore write lock poisoned".into()))?;

        let mut candidate = self
            .state
            .read()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?
            .clone();

        let found = candidate
            .adapters
            .get_mut(&local.to_string())
            .and_then(|peers| peers.get_mut(&peer.to_string()));
        let Some(rec) = found else {
            return Ok(false);
        };
        rec.last_used_unix = last_used_unix;

        self.write_atomic(&candidate)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| BtError::Keystore("keystore lock poisoned".into()))?;
        *guard = candidate;
        Ok(true)
    }

    /// Enumerate known paired headsets sorted by `last_used_unix` descending (most recent first).
    ///
    /// - Pass `Some(local_adapter)` to list headsets paired with a specific USB adapter.
    /// - Pass `None` to list all known headsets across all adapters (deduplicated by peer MAC,
    ///   keeping the entry with the highest `last_used_unix`).
    pub fn list_known_headsets(&self, local: Option<BdAddr>) -> Vec<KnownHeadsetRecord> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };

        let mut entries: Vec<KnownHeadsetRecord> = match local {
            Some(adapter) => {
                let Some(peers) = guard.adapters.get(&adapter.to_string()) else {
                    return Vec::new();
                };
                peers
                    .iter()
                    .filter_map(|(peer_str, rec)| {
                        let address = peer_str.parse::<BdAddr>().ok()?;
                        Some(KnownHeadsetRecord {
                            adapter,
                            address,
                            name: rec.name.clone(),
                            model: rec.model.clone(),
                            product_id: rec.product_id,
                            last_used_unix: rec.effective_last_used_unix(),
                            updated_at_unix: rec.updated_at_unix,
                        })
                    })
                    .collect()
            }
            None => {
                let mut best_by_peer: BTreeMap<BdAddr, KnownHeadsetRecord> = BTreeMap::new();
                for (adapter_str, peers) in &guard.adapters {
                    let Ok(adapter) = adapter_str.parse::<BdAddr>() else {
                        continue;
                    };
                    for (peer_str, rec) in peers {
                        let Ok(address) = peer_str.parse::<BdAddr>() else {
                            continue;
                        };
                        let candidate = KnownHeadsetRecord {
                            adapter,
                            address,
                            name: rec.name.clone(),
                            model: rec.model.clone(),
                            product_id: rec.product_id,
                            last_used_unix: rec.effective_last_used_unix(),
                            updated_at_unix: rec.updated_at_unix,
                        };
                        match best_by_peer.get(&address) {
                            Some(existing)
                                if existing.last_used_unix > candidate.last_used_unix => {}
                            _ => {
                                best_by_peer.insert(address, candidate);
                            }
                        }
                    }
                }
                best_by_peer.into_values().collect()
            }
        };

        entries.sort_by(|a, b| {
            b.last_used_unix
                .cmp(&a.last_used_unix)
                .then_with(|| a.address.cmp(&b.address))
        });
        entries
    }

    /// Atomically persist JSON to disk via temp file -> `sync_all()` -> rename.
    fn write_atomic(&self, data: &KeyStoreFile) -> BtResult<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                #[cfg(unix)]
                let existed = parent.exists();
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                if !existed {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let payload = serde_json::to_vec_pretty(data)
            .map_err(|e| BtError::Keystore(format!("JSON serialization failed: {e}")))?;

        let pid = std::process::id();
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("keys.json");

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let (tmp_path, mut tmp) = {
            let mut created = None;
            let mut last_err = None;
            for _ in 0..16 {
                let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
                let candidate = self
                    .path
                    .with_file_name(format!(".{file_name}.tmp.{pid}.{nonce}"));
                match opts.open(&candidate) {
                    Ok(file) => {
                        created = Some((candidate, file));
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        last_err = Some(err);
                        continue;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            match created {
                Some(pair) => pair,
                None => {
                    return Err(last_err
                        .unwrap_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                "failed to create unique keystore temp file",
                            )
                        })
                        .into());
                }
            }
        };
        let write_result = write_keystore_tmp(&mut tmp, &payload);
        drop(tmp);

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        Ok(())
    }
}

fn write_keystore_tmp(tmp: &mut fs::File, payload: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(payload)?;
    tmp.write_all(b"\n")?;
    tmp.sync_all()?;
    Ok(())
}
