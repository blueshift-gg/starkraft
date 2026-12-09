//! Proof bundle file: the public statement plus the canonical wire proof.
//!
//! ```text
//! "SRKB" | version u16 LE (=3) | digest [64] | context [32] | wire proof
//! ```
//! The bundle contains no private data.

pub const BUNDLE_MAGIC: [u8; 4] = *b"SRKB";
pub const BUNDLE_VERSION: u16 = 3;
const HEADER: usize = 4 + 2 + 64 + 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub digest: [u8; 64],
    pub context: [u8; 32],
    pub wire: Vec<u8>,
}

impl Bundle {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.wire.len());
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.context);
        out.extend_from_slice(&self.wire);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        if b.len() < HEADER || b[..4] != BUNDLE_MAGIC {
            return Err("not a proof bundle".into());
        }
        if u16::from_le_bytes([b[4], b[5]]) != BUNDLE_VERSION {
            return Err("unsupported bundle version".into());
        }
        Ok(Self {
            digest: b[6..70].try_into().unwrap(),
            context: b[70..102].try_into().unwrap(),
            wire: b[HEADER..].to_vec(),
        })
    }

    /// Configuration id from the wire header.
    pub fn config_id(&self) -> Result<u16, String> {
        if self.wire.len() < 8 || self.wire[..4] != *b"SRK1" {
            return Err("bad wire header".into());
        }
        Ok(u16::from_le_bytes([self.wire[4], self.wire[5]]))
    }
}
