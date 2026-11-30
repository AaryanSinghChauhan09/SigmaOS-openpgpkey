//! SigmaOS OpenPGP key manager.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug)]
pub enum KeyError { InvalidKey(String), }
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::InvalidKey(e) => write!(f, "invalid key: {e}"), }
    }
}
impl std::error::Error for KeyError {}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PgpKey { pub id: String, pub name: String, pub email: String, pub fingerprint: String, pub key_type: String }

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct KeyringConfig { pub keys: BTreeMap<String, PgpKey> }

impl KeyringConfig {
    pub fn new() -> Self { Self { keys: BTreeMap::new() } }
    pub fn add_key(&mut self, key: PgpKey) -> Result<(), KeyError> {
        if key.fingerprint.is_empty() { return Err(KeyError::InvalidKey("fingerprint empty".into())); }
        self.keys.insert(key.id.clone(), key);
        Ok(())
    }
    pub fn list_keys(&self) -> Vec<&PgpKey> { self.keys.values().collect() }
    pub fn to_json(&self) -> Result<String, serde_json::Error> { serde_json::to_string_pretty(self) }
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> { serde_json::from_str(s) }
}

#[cfg(test)]
mod tests { use super::*; #[test] fn test_add_key() { let mut cfg = KeyringConfig::new(); cfg.add_key(PgpKey { id: "1".to_string(), name: "SigmaOS".to_string(), email: "sigmaos@example.com".to_string(), fingerprint: "ABCD1234".to_string(), key_type: "RSA".to_string() }).unwrap(); assert_eq!(cfg.list_keys().len(), 1); } }
