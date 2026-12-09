//! Live progress counters for visualizations, exposed by the WebAssembly
//! bindings.
//!
//! With the `progress` feature, the streaming prover records what each rayon
//! thread does: a phase marker, per-thread work counters, and which thread
//! finished each LDE block. Everything is a relaxed atomic in one static
//! buffer that an observer (e.g. a page sharing the wasm memory) polls. The
//! counters observe work only: they never touch the proof, the transcript or
//! any secret-derived value. Without the feature every hook is a no-op.
//!
//! Layout ([`buffer`], `u32` words):
//!
//! - words `0..16`: header, see the `H_*` indices;
//! - words `16 + 16·s ..`: thread slot `s` (`0` = not a pool thread,
//!   `1 + i` = rayon thread `i`), one 64-byte line each, see [`Work`];
//! - bytes from [`BLOCKS_OFFSET`]: one byte per LDE block of the current
//!   commitment, `0` = pending, else `1 +` the finishing slot.

/// Thread slots (slot 0 plus up to 63 pool threads; more share the last).
pub const SLOTS: usize = 64;
/// Most LDE blocks tracked (the largest blowup).
pub const MAX_BLOCKS: usize = 1024;
/// `u32` words per line.
pub const LINE: usize = 16;
/// Byte offset of the block map in [`buffer`].
pub const BLOCKS_OFFSET: usize = 4 * LINE * (1 + SLOTS);
/// Total size of [`buffer`] in bytes.
pub const BYTES: usize = BLOCKS_OFFSET + MAX_BLOCKS;

/// Header word: the current [`Phase`].
pub const H_PHASE: usize = 0;
/// Header word: incremented at every proving attempt.
pub const H_RUN: usize = 1;
/// Header word: units of the current phase done (blocks, layers).
pub const H_DONE: usize = 2;
/// Header word: units of the current phase in total.
pub const H_TOTAL: usize = 3;
/// Header word: proof-of-work bits of the current grinding phase.
pub const H_POW_BITS: usize = 4;
/// Header word: the FRI layer being committed.
pub const H_LAYER: usize = 5;
/// Header word: the configuration id being proven.
pub const H_CONFIG: usize = 6;
/// Header word: LDE blocks per commitment (the blowup).
pub const H_BLOCKS: usize = 7;
/// Header word: trace rows.
pub const H_ROWS: usize = 8;
/// Header word: FRI layers.
pub const H_LAYERS: usize = 9;
/// Header word: queries.
pub const H_QUERIES: usize = 10;

/// Proving phases, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Phase {
    Idle = 0,
    Trace = 1,
    TraceCommit = 2,
    Constraints = 3,
    QuotientCommit = 4,
    OutOfDomain = 5,
    BatchGrind = 6,
    FriInput = 7,
    FriFold = 8,
    FriGrind = 9,
    QueryGrind = 10,
    Queries = 11,
    UpstreamCheck = 12,
    Done = 13,
}

/// Per-thread counters (word index within a slot's line).
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum Work {
    /// Merkle leaf hashes (rows of committed matrices and FRI layers).
    Leaf = 0,
    /// Merkle node compressions.
    Node = 1,
    /// Proof-of-work attempts (one SHA-256 each).
    Grind = 2,
    /// LDE rows evaluated (coset DFT output rows).
    Lde = 3,
    /// Constraint evaluations (quotient-domain rows).
    Constraint = 4,
    /// FRI fold outputs.
    Fold = 5,
    /// Merkle salt derivations.
    Salt = 6,
    /// LDE blocks finished.
    Block = 7,
}

#[cfg(feature = "progress")]
mod imp {
    use core::sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed};

    use super::*;

    #[repr(C, align(64))]
    pub struct Buffer {
        pub words: [AtomicU32; LINE * (1 + SLOTS)],
        pub blocks: [AtomicU8; MAX_BLOCKS],
    }

    pub static BUF: Buffer =
        Buffer { words: [const { AtomicU32::new(0) }; LINE * (1 + SLOTS)], blocks: [const { AtomicU8::new(0) }; MAX_BLOCKS] };

    #[inline]
    pub fn slot() -> usize {
        rayon::current_thread_index().map_or(0, |i| (i + 1).min(SLOTS - 1))
    }

    #[inline]
    pub fn add(w: Work, n: u32) {
        BUF.words[LINE * (1 + slot()) + w as usize].fetch_add(n, Relaxed);
    }

    pub fn set(h: usize, v: u32) {
        BUF.words[h].store(v, Relaxed);
    }

    pub fn phase(p: Phase, total: u32) {
        set(H_DONE, 0);
        set(H_TOTAL, total);
        set(H_PHASE, p as u32);
    }

    pub fn step() {
        BUF.words[H_DONE].fetch_add(1, Relaxed);
    }

    pub fn clear_blocks() {
        for b in &BUF.blocks {
            b.store(0, Relaxed);
        }
    }

    pub fn block_done(b: usize) {
        if b < MAX_BLOCKS {
            BUF.blocks[b].store(1 + slot() as u8, Relaxed);
        }
        add(Work::Block, 1);
        step();
    }

    pub fn start_run() {
        BUF.words[H_RUN].fetch_add(1, Relaxed);
    }
}

/// The counter buffer ([`BYTES`] bytes, 64-byte aligned), or null without
/// the `progress` feature.
pub fn buffer() -> *const u8 {
    #[cfg(feature = "progress")]
    return &imp::BUF as *const imp::Buffer as *const u8;
    #[cfg(not(feature = "progress"))]
    core::ptr::null()
}

/// Counts `n` units of work `w` on the calling thread.
#[inline(always)]
pub fn add(w: Work, n: u32) {
    #[cfg(feature = "progress")]
    imp::add(w, n);
    #[cfg(not(feature = "progress"))]
    let _ = (w, n);
}

/// Sets header word `h`.
pub fn set(h: usize, v: u32) {
    #[cfg(feature = "progress")]
    imp::set(h, v);
    #[cfg(not(feature = "progress"))]
    let _ = (h, v);
}

/// Enters phase `p`, which has `total` units of work.
pub fn phase(p: Phase, total: u32) {
    #[cfg(feature = "progress")]
    imp::phase(p, total);
    #[cfg(not(feature = "progress"))]
    let _ = (p, total);
}

/// One unit of the current phase is done.
pub fn step() {
    #[cfg(feature = "progress")]
    imp::step();
}

/// Starts a commitment: every block pending.
pub fn clear_blocks() {
    #[cfg(feature = "progress")]
    imp::clear_blocks();
}

/// LDE block `b` of the current commitment is done (on the calling thread).
pub fn block_done(b: usize) {
    #[cfg(feature = "progress")]
    imp::block_done(b);
    #[cfg(not(feature = "progress"))]
    let _ = b;
}

/// A new proving attempt starts.
pub fn start_run() {
    #[cfg(feature = "progress")]
    imp::start_run();
}

#[cfg(all(test, feature = "progress"))]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        assert_eq!(core::mem::size_of::<imp::Buffer>(), BYTES);
        assert_eq!(buffer() as usize % 64, 0);
    }
}
