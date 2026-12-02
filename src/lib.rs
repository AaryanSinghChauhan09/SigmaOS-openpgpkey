//! SigmaOS OpenPGP key manager.
//!
//! Keyring storage plus RFC 4880 packet parsing: packet headers,
//! tag extraction, and armored/binary length decoding — enough to
//! inspect keys without performing cryptographic operations.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug)]
pub enum KeyError {
    InvalidKey(String),
    Packet(String),
}
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(e) => write!(f, "invalid key: {e}"),
            Self::Packet(e) => write!(f, "packet error: {e}"),
        }
    }
}
impl std::error::Error for KeyError {}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PgpKey {
    pub id: String,
    pub name: String,
    pub email: String,
    pub fingerprint: String,
    pub key_type: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct KeyringConfig {
    pub keys: BTreeMap<String, PgpKey>,
}

impl KeyringConfig {
    pub fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }
    pub fn add_key(&mut self, key: PgpKey) -> Result<(), KeyError> {
        if key.fingerprint.is_empty() {
            return Err(KeyError::InvalidKey("fingerprint empty".into()));
        }
        if !is_valid_fingerprint(&key.fingerprint) {
            return Err(KeyError::InvalidKey(format!(
                "malformed fingerprint: {}",
                key.fingerprint
            )));
        }
        self.keys.insert(key.id.clone(), key);
        Ok(())
    }
    pub fn list_keys(&self) -> Vec<&PgpKey> {
        self.keys.values().collect()
    }
    pub fn find_by_email(&self, email: &str) -> Vec<&PgpKey> {
        self.keys
            .values()
            .filter(|k| k.email.eq_ignore_ascii_case(email))
            .collect()
    }
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Fingerprints are 40 hex chars (v4) or 64 hex chars (v5).
pub fn is_valid_fingerprint(fp: &str) -> bool {
    let hex = fp.strip_prefix("0x").unwrap_or(fp);
    (hex.len() == 40 || hex.len() == 64) && hex.chars().all(|c| c.is_ascii_hexdigit())
}

// ── RFC 4880 packet parsing ──────────────────────────────────────────

/// OpenPGP packet tags (RFC 4880 §4.3) we know how to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketTag {
    Reserved,
    Signature,
    OnePassSignature,
    SecretKey,
    PublicKey,
    SecretSubkey,
    Compressed,
    SymmetricallyEncrypted,
    Marker,
    LiteralData,
    Trust,
    UserId,
    PublicSubkey,
    UserAttribute,
    Other(u8),
}

impl PacketTag {
    pub fn from_u8(tag: u8) -> Self {
        match tag {
            0 | 1 => Self::Reserved,
            2 => Self::Signature,
            3 => Self::OnePassSignature,
            4 => Self::SecretKey,
            5 => Self::PublicKey,
            6 => Self::SecretSubkey,
            7 => Self::Compressed,
            8 => Self::SymmetricallyEncrypted,
            9 => Self::Marker,
            10 => Self::LiteralData,
            11 => Self::Trust,
            13 => Self::UserId,
            14 => Self::PublicSubkey,
            17 => Self::UserAttribute,
            _ => Self::Other(tag),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Signature => "signature",
            Self::OnePassSignature => "one-pass-signature",
            Self::SecretKey => "secret-key",
            Self::PublicKey => "public-key",
            Self::SecretSubkey => "secret-subkey",
            Self::Compressed => "compressed-data",
            Self::SymmetricallyEncrypted => "symmetrically-encrypted",
            Self::Marker => "marker",
            Self::LiteralData => "literal-data",
            Self::Trust => "trust",
            Self::UserId => "user-id",
            Self::PublicSubkey => "public-subkey",
            Self::UserAttribute => "user-attribute",
            Self::Other(_) => "unknown",
        }
    }
}

/// A parsed packet header.
#[derive(Debug, Clone)]
pub struct PacketHeader {
    pub tag: PacketTag,
    /// Body length in bytes (excluding header).
    pub length: usize,
    /// Whether the new packet format was used.
    pub new_format: bool,
    /// Header size in bytes (for slicing the body).
    pub header_len: usize,
}

/// Parse the first packet header from binary OpenPGP data.
pub fn parse_packet(data: &[u8]) -> Result<PacketHeader, KeyError> {
    if data.is_empty() {
        return Err(KeyError::Packet("empty input".into()));
    }
    let first = data[0];
    if first & 0x80 == 0 {
        return Err(KeyError::Packet("missing packet tag bit".into()));
    }
    let new_format = first & 0x40 != 0;
    if new_format {
        let tag = first & 0x3f;
        let (len, len_bytes) = parse_new_length(&data[1..])?;
        Ok(PacketHeader {
            tag: PacketTag::from_u8(tag),
            length: len,
            new_format: true,
            header_len: 1 + len_bytes,
        })
    } else {
        let tag = (first >> 2) & 0x0f;
        let lt = first & 0x03;
        let (len, len_bytes) = parse_old_length(&data[1..], lt)?;
        Ok(PacketHeader {
            tag: PacketTag::from_u8(tag),
            length: len,
            new_format: false,
            header_len: 1 + len_bytes,
        })
    }
}

/// Iterate over all packet headers in a binary key.
pub fn parse_packets(data: &[u8]) -> Result<Vec<PacketHeader>, KeyError> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let hdr = parse_packet(&data[offset..])?;
        out.push(hdr.clone());
        offset += hdr.header_len + hdr.length;
        if offset > data.len() {
            return Err(KeyError::Packet("packet body overruns input".into()));
        }
    }
    Ok(out)
}

/// Extract the user ID packet bodies (tag 13 user attribute is 17;
/// user id is 13). Returns raw body bytes per user-id packet.
pub fn user_ids(data: &[u8]) -> Result<Vec<&[u8]>, KeyError> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let hdr = parse_packet(&data[offset..])?;
        let body_start = offset + hdr.header_len;
        let body_end = body_start + hdr.length;
        if body_end > data.len() {
            return Err(KeyError::Packet("packet overruns input".into()));
        }
        if matches!(hdr.tag, PacketTag::UserId) {
            out.push(&data[body_start..body_end]);
        }
        offset = body_end;
    }
    Ok(out)
}

fn parse_new_length(data: &[u8]) -> Result<(usize, usize), KeyError> {
    if data.is_empty() {
        return Err(KeyError::Packet("truncated length".into()));
    }
    let b = data[0];
    if b < 192 {
        return Ok((b as usize, 1));
    }
    if b < 224 {
        if data.len() < 2 {
            return Err(KeyError::Packet("truncated 2-octet length".into()));
        }
        let len = (((b as usize) - 192) << 8) + data[1] as usize + 192;
        return Ok((len, 2));
    }
    if b == 255 {
        if data.len() < 5 {
            return Err(KeyError::Packet("truncated 5-octet length".into()));
        }
        let mut len = 0usize;
        for i in 0..4 {
            len = (len << 8) | data[1 + i] as usize;
        }
        return Ok((len, 5));
    }
    Err(KeyError::Packet("unsupported new-format length".into()))
}

fn parse_old_length(data: &[u8], lt: u8) -> Result<(usize, usize), KeyError> {
    match lt {
        0 => Ok((data.first().copied().unwrap_or(0) as usize, 1)),
        1 => {
            if data.len() < 2 {
                return Err(KeyError::Packet("truncated 2-octet length".into()));
            }
            Ok(((((data[0] as usize) << 8) | data[1] as usize), 2))
        }
        2 => {
            if data.len() < 4 {
                return Err(KeyError::Packet("truncated 4-octet length".into()));
            }
            let mut len = 0usize;
            for &b in data.iter().take(4) {
                len = (len << 8) | b as usize;
            }
            Ok((len, 4))
        }
        _ => Err(KeyError::Packet("indeterminate length unsupported".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_validation() {
        assert!(is_valid_fingerprint(
            "0123456789ABCDEF0123456789ABCDEF01234567"
        ));
        assert!(is_valid_fingerprint(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_valid_fingerprint("tooshort"));
        assert!(!is_valid_fingerprint(
            "0123456789ABCDEF0123456789ABCDEF0123456G"
        ));
    }

    #[test]
    fn add_key_rejects_bad_fingerprint() {
        // Arrange
        let mut cfg = KeyringConfig::new();
        let key = PgpKey {
            id: "1".into(),
            name: "x".into(),
            email: "x@y.z".into(),
            fingerprint: "not-hex".into(),
            key_type: "RSA".into(),
        };
        // Act & Assert
        assert!(cfg.add_key(key).is_err());
    }

    #[test]
    fn find_by_email_case_insensitive() {
        // Arrange
        let mut cfg = KeyringConfig::new();
        cfg.add_key(PgpKey {
            id: "1".into(),
            name: "A".into(),
            email: "User@Example.com".into(),
            fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
            key_type: "RSA".into(),
        })
        .unwrap();
        // Act & Assert
        assert_eq!(cfg.find_by_email("user@example.com").len(), 1);
        assert!(cfg.find_by_email("other@example.com").is_empty());
    }

    #[test]
    fn parse_new_format_public_key_packet() {
        // Arrange: new-format tag 5 (public key), 1-byte length 4
        let data = [0xC5, 0x04, 1, 2, 3, 4];
        // Act
        let hdr = parse_packet(&data).unwrap();
        // Assert
        assert!(hdr.new_format);
        assert_eq!(hdr.tag, PacketTag::PublicKey);
        assert_eq!(hdr.length, 4);
        assert_eq!(hdr.header_len, 2);
    }

    #[test]
    fn parse_old_format_signature_packet() {
        // Arrange: old-format tag 2 (signature), 1-octet length
        // first byte: 10 TT LL → tag 2 → 0x88, lt=0 → len follows
        let data = [0x88, 0x03, 0xAA, 0xBB, 0xCC];
        // Act
        let hdr = parse_packet(&data).unwrap();
        // Assert
        assert!(!hdr.new_format);
        assert_eq!(hdr.tag, PacketTag::Signature);
        assert_eq!(hdr.length, 3);
    }

    #[test]
    fn parse_two_octet_new_length() {
        // Arrange: new format tag 1 (reserved→Other), length 300
        // first len octet: 192 + (300-192)/256 ... use 192..223 range:
        // len = ((b0-192)<<8) + b1 + 192. For 300: b0=192, b1=108
        let data = [0xC5, 192, 108, 0, 0];
        // Act
        let hdr = parse_packet(&data).unwrap();
        // Assert
        assert_eq!(hdr.length, 300);
        assert_eq!(hdr.header_len, 3);
    }

    #[test]
    fn parse_packets_walks_multiple() {
        // Arrange: two packets — tag5 len2, tag13 len3
        let data = [0xC5, 0x02, 1, 2, 0xCD, 0x03, 3, 4, 5];
        // Act
        let packets = parse_packets(&data).unwrap();
        // Assert
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].tag, PacketTag::PublicKey);
        assert_eq!(packets[1].tag, PacketTag::UserId);
    }

    #[test]
    fn user_ids_extracts_bodies() {
        // Arrange: public-key packet then user-id "Alice <a@b.c>"
        let uid = b"Alice <a@b.c>";
        let mut data = vec![0xC5, 0x02, 1, 2];
        data.push(0xCD);
        data.push(uid.len() as u8);
        data.extend_from_slice(uid);
        // Act
        let ids = user_ids(&data).unwrap();
        // Assert
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0], uid.as_slice());
    }

    #[test]
    fn truncated_packet_fails() {
        // Arrange
        let data = [0xC5, 0x10, 1]; // declares 16-byte body, only 1 present
                                    // Act & Assert
        assert!(parse_packets(&data).is_err());
    }

    #[test]
    fn empty_input_fails() {
        assert!(parse_packet(&[]).is_err());
    }
}
