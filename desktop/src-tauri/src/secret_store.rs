//! Native OS Keychain Secret Store for EvoNet Security Desktop.
//!
//! Stores sensitive credentials (`remote_edge_admin_token`) strictly inside the platform's native
//! credential vault (Windows Credential Manager / macOS Keychain / Linux Secret Service) via
//! `keyring`, with an in-memory session-only fallback when running headless without a desktop
//! keyring daemon.
//!
//! SECURITY INVARIANTS:
//! - Secrets are NEVER persisted to `config.json` or any plaintext file on disk.
//! - Secrets are NEVER returned to the WebView over Tauri IPC (only boolean `configured` status).
//! - Secrets are NEVER printed in `Debug` output or logs.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::RwLock;

pub const KEYCHAIN_SERVICE: &str = "vn.evonet.security";
pub const REMOTE_EDGE_ADMIN_TOKEN_ACCOUNT: &str = "remote_edge_admin_token";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretSaveOutcome {
    pub stored_in_keychain: bool,
    pub stored_in_memory_fallback: bool,
}

/// Thread-safe OS Keychain + session-memory fallback secret store.
pub struct SecretStore {
    service_name: String,
    use_os_keychain: bool,
    memory: RwLock<HashMap<String, String>>,
    keychain_probed: RwLock<HashSet<String>>,
}

impl fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_count = self.memory.read().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("SecretStore")
            .field("service_name", &self.service_name)
            .field("use_os_keychain", &self.use_os_keychain)
            .field("cached_secret_count", &cached_count)
            .finish()
    }
}

impl Default for SecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretStore {
    /// Production secret store backed by native OS Keychain (`vn.evonet.security`) with
    /// automatic session-only in-memory fallback when headless.
    pub fn new() -> Self {
        Self {
            service_name: KEYCHAIN_SERVICE.to_string(),
            use_os_keychain: true,
            memory: RwLock::new(HashMap::new()),
            keychain_probed: RwLock::new(HashSet::new()),
        }
    }

    /// Ephemeral in-memory-only store for deterministic unit tests (never touches host OS Keychain).
    #[cfg(test)]
    pub fn new_memory_only() -> Self {
        Self {
            service_name: KEYCHAIN_SERVICE.to_string(),
            use_os_keychain: false,
            memory: RwLock::new(HashMap::new()),
            keychain_probed: RwLock::new(HashSet::new()),
        }
    }

    pub fn set_secret(&self, account: &str, raw_value: &str) -> Result<SecretSaveOutcome, String> {
        let clean = raw_value.trim();
        if clean.is_empty() {
            return Err("Secret value cannot be empty.".to_string());
        }
        if clean.chars().any(|c| c.is_control()) {
            return Err("Secret value must not contain control characters.".to_string());
        }

        if let Ok(mut mem) = self.memory.write() {
            mem.insert(account.to_string(), clean.to_string());
        }
        if let Ok(mut probed) = self.keychain_probed.write() {
            probed.insert(account.to_string());
        }

        let mut stored_in_keychain = false;
        if self.use_os_keychain {
            if let Ok(entry) = keyring::Entry::new(&self.service_name, account) {
                if entry.set_password(clean).is_ok() {
                    stored_in_keychain = true;
                }
            }
        }

        Ok(SecretSaveOutcome {
            stored_in_keychain,
            stored_in_memory_fallback: !stored_in_keychain,
        })
    }

    pub fn get_secret(&self, account: &str) -> Option<String> {
        if let Ok(mem) = self.memory.read() {
            if let Some(val) = mem.get(account) {
                return Some(val.clone());
            }
        }

        if !self.use_os_keychain {
            return None;
        }

        let already_probed = self
            .keychain_probed
            .read()
            .map(|set| set.contains(account))
            .unwrap_or(false);
        if already_probed {
            return None;
        }

        if let Ok(mut probed) = self.keychain_probed.write() {
            probed.insert(account.to_string());
        }

        if let Ok(entry) = keyring::Entry::new(&self.service_name, account) {
            if let Ok(val) = entry.get_password() {
                let clean = val.trim().to_string();
                if !clean.is_empty() {
                    if let Ok(mut mem) = self.memory.write() {
                        mem.insert(account.to_string(), clean.clone());
                    }
                    return Some(clean);
                }
            }
        }

        None
    }

    pub fn has_secret(&self, account: &str) -> bool {
        self.get_secret(account).is_some()
    }

    pub fn clear_secret(&self, account: &str) {
        if let Ok(mut mem) = self.memory.write() {
            mem.remove(account);
        }
        if let Ok(mut probed) = self.keychain_probed.write() {
            probed.insert(account.to_string());
        }
        if self.use_os_keychain {
            if let Ok(entry) = keyring::Entry::new(&self.service_name, account) {
                let _ = entry.delete_credential();
            }
        }
    }

    pub fn set_remote_edge_admin_token(&self, token: &str) -> Result<SecretSaveOutcome, String> {
        self.set_secret(REMOTE_EDGE_ADMIN_TOKEN_ACCOUNT, token)
    }

    pub fn get_remote_edge_admin_token(&self) -> Option<String> {
        self.get_secret(REMOTE_EDGE_ADMIN_TOKEN_ACCOUNT)
    }

    pub fn has_remote_edge_admin_token(&self) -> bool {
        self.has_secret(REMOTE_EDGE_ADMIN_TOKEN_ACCOUNT)
    }

    pub fn clear_remote_edge_admin_token(&self) {
        self.clear_secret(REMOTE_EDGE_ADMIN_TOKEN_ACCOUNT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_fallback_stores_reads_clears_and_never_leaks_in_debug() {
        let store = SecretStore::new_memory_only();
        assert!(!store.has_remote_edge_admin_token());
        assert!(store.get_remote_edge_admin_token().is_none());

        let token = "evonet-edge-admin-secret-99999";
        let outcome = store
            .set_remote_edge_admin_token(token)
            .expect("valid token should save");
        assert!(!outcome.stored_in_keychain);
        assert!(outcome.stored_in_memory_fallback);
        assert!(store.has_remote_edge_admin_token());
        assert_eq!(store.get_remote_edge_admin_token().as_deref(), Some(token));

        let dbg = format!("{:?}", store);
        assert!(!dbg.contains(token), "Debug output must never leak secret");
        assert!(dbg.contains("cached_secret_count: 1"));

        store.clear_remote_edge_admin_token();
        assert!(!store.has_remote_edge_admin_token());
        assert!(store.get_remote_edge_admin_token().is_none());
    }

    #[test]
    fn rejects_empty_and_control_char_secrets() {
        let store = SecretStore::new_memory_only();
        assert!(store.set_remote_edge_admin_token("   ").is_err());
        assert!(store.set_remote_edge_admin_token("abc\ndef").is_err());
        assert!(store.set_remote_edge_admin_token("abc\0def").is_err());
    }
}
