//! SHA-256 used for every commitment and Fiat–Shamir challenge.
//!
//! `HostSha256` uses the `sha2` crate; `SbfSha256` calls Solana's `sol_sha256`
//! syscall. Both compute ordinary, padded SHA-256 of the concatenation of the
//! input slices, so they are byte-for-byte identical.

pub trait Hash256 {
    fn hash(data: &[u8]) -> [u8; 32] {
        Self::hashv(&[data])
    }

    fn hashv(data: &[&[u8]]) -> [u8; 32];
}

#[cfg(not(target_os = "solana"))]
pub struct HostSha256;

#[cfg(not(target_os = "solana"))]
impl Hash256 for HostSha256 {
    fn hashv(data: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for d in data {
            h.update(d);
        }
        h.finalize().into()
    }
}

/// The native Solana SHA-256 syscall.
#[cfg(target_os = "solana")]
pub struct SbfSha256;

#[cfg(target_os = "solana")]
use solana_define_syscall::definitions::sol_sha256;

#[cfg(target_os = "solana")]
impl Hash256 for SbfSha256 {
    #[inline]
    fn hashv(data: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        // A `&[&[u8]]` has the (ptr, len) layout the syscall expects.
        unsafe {
            sol_sha256(data.as_ptr() as *const u8, data.len() as u64, out.as_mut_ptr());
        }
        out
    }
}

/// The SHA-256 implementation for the current target.
#[cfg(not(target_os = "solana"))]
pub type Sha256Impl = HostSha256;
#[cfg(target_os = "solana")]
pub type Sha256Impl = SbfSha256;

/// Merkle leaf hash: SHA-256 of the concatenated row bytes (Plonky3's
/// `SerializingHasher<Sha256>`; no domain-separation prefix).
#[inline]
pub fn hash_leaf<H: Hash256>(parts: &[&[u8]]) -> [u8; 32] {
    H::hashv(parts)
}

/// Merkle node hash: `SHA-256(left || right)` (Plonky3's
/// `CompressionFunctionFromHasher<Sha256, 2, 32>`).
#[inline]
pub fn hash_node<H: Hash256>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    H::hashv(&[left, right])
}
