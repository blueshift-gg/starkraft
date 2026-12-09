//! Optional on-chain compute-unit profiling (`cu-profile` feature).
//!
//! Each measured region costs two `sol_remaining_compute_units` syscalls
//! (charged to the region); the measurement counts are stored so reports can
//! subtract that overhead.

pub const CATEGORIES: usize = 13;
pub const STEP_TOTAL: usize = 0;
pub const FIAT_SHAMIR: usize = 1;
pub const LEAF_HASH: usize = 2;
pub const NODE_HASH: usize = 3;
pub const AIR_EVAL: usize = 4;
pub const PCS: usize = 5;
pub const FRI: usize = 6;
pub const CANONICAL: usize = 7;
pub const CLIMB_SETUP: usize = 8;
pub const FRI_ROW: usize = 9;
pub const COPY: usize = 10;
pub const AIR_PERIODIC: usize = 11;
pub const AIR_FOLD: usize = 12;

pub const NAMES: [&str; CATEGORIES] =
    ["step total", "fiat-shamir", "merkle leaf hashing", "merkle node hashing", "AIR evaluation", "PCS opening checks", "FRI folding", "field decoding/canonical checks", "climb setup (lookahead)", "FRI row decode", "input copying", "  of which periodic+selectors", "  of which constraint folding"];

#[cfg(all(feature = "cu-profile", target_os = "solana"))]
#[inline(always)]
pub fn remaining() -> u64 {
    unsafe { solana_define_syscall::definitions::sol_remaining_compute_units() }
}

#[cfg(not(all(feature = "cu-profile", target_os = "solana")))]
#[inline(always)]
pub fn remaining() -> u64 {
    0
}

/// Runs `$body`, charging its compute units to category `$cat` of `$st`.
#[macro_export]
macro_rules! prof {
    ($st:expr, $cat:expr, $body:expr) => {{
        #[cfg(feature = "cu-profile")]
        let __t0 = $crate::profile::remaining();
        let __r = $body;
        #[cfg(feature = "cu-profile")]
        {
            let __t1 = $crate::profile::remaining();
            $st.profile[$cat] = $st.profile[$cat].wrapping_add(__t0.saturating_sub(__t1) as u32);
            $st.profile[$crate::profile::CATEGORIES + $cat] += 1;
        }
        __r
    }};
}
