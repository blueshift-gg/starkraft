//! The complete verifier continuation state.
//!
//! The struct is `repr(C)`, contains only integers and byte/field arrays, and
//! has no padding-dependent invariants, so it can be stored verbatim in a
//! Solana account and re-interpreted zero-copy (see [`VerifierState::from_bytes_mut`]).
//! Every field is either derived by the verifier itself or authenticated
//! against the transcript; nothing here is trusted from the caller.

use stark_field::{Ext, Fp};
use stark_protocol::transcript::ChallengerState;

use crate::config::{EXT_BYTES, SUPPORTED};

/// The maximum of `$e` over the supported configurations ([`SUPPORTED`]).
macro_rules! max_over_configs {
    (|$c:ident| $e:expr) => {{
        let (mut m, mut i) = (0usize, 0usize);
        while i < SUPPORTED.len() {
            let $c = &SUPPORTED[i];
            let v: usize = $e;
            if v > m {
                m = v;
            }
            i += 1;
        }
        m
    }};
}

// Fixed bounds, right-sized to the supported configurations: the state has
// one layout for all of them (`VerifierConfig::is_supported` re-checks each).
pub const MAX_WIDTH: usize = max_over_configs!(|c| c.w());
pub const MAX_RAND: usize = max_over_configs!(|c| c.r());
pub const MAX_CHUNKS: usize = max_over_configs!(|c| c.chunks());
pub const MAX_QUERIES: usize = max_over_configs!(|c| c.params.num_queries);
pub const MAX_LAYERS: usize = max_over_configs!(|c| c.num_layers());
/// Largest Merkle tree depth (the LDE height; leaves at level 0).
pub const MAX_TREE_DEPTH: usize = max_over_configs!(|c| c.shape.log_lde_height);
pub const MAX_FINAL_POLY: usize = max_over_configs!(|c| c.params.final_poly_len());
/// Largest FRI folding arity (`2^MAX_LOG_ARITY`).
pub const MAX_LOG_ARITY: usize = max_over_configs!(|c| c.max_log_arity());
/// Periodic columns of any supported layout.
pub const MAX_PERIODIC: usize = max_over_configs!(|c| c.shape.num_periodic);
pub const MAX_ARITY: usize = 1 << MAX_LOG_ARITY;
pub const SALT: usize = stark_protocol::config::SALT_ELEMS;

/// Powers of the PCS batching challenge.
pub const MAX_POWERS: usize = max_over_configs!(|c| c.num_powers());
/// Largest item other than the out-of-domain block: the item buffer. Also
/// covers a FRI row of any arity up to `MAX_ARITY`.
pub const MAX_ITEM: usize = max(max_over_configs!(|c| c.max_item_bytes()), (MAX_ARITY - 1) * EXT_BYTES + SALT * 4);

/// The out-of-domain block (claimed values and batch PoW witness) is stored
/// in two parts: its first `OOD_HEAD_BYTES` in the state's work area, the
/// rest in the item buffer, which is idle while the block streams in. The
/// head also holds the `zeta` scratch before the block arrives and the
/// batching powers after it (written over the values in place).
pub const OOD_HEAD_EXT: usize = max(
    max(max_over_configs!(|c| c.ood_item_bytes()).saturating_sub(MAX_ITEM).div_ceil(EXT_BYTES), MAX_POWERS),
    max_over_configs!(|c| c.zeta_scratch()),
);
pub const OOD_HEAD_BYTES: usize = OOD_HEAD_EXT * EXT_BYTES;
/// Capacity for the out-of-domain block (head plus item buffer).
pub const MAX_OOD_BYTES: usize = OOD_HEAD_BYTES + MAX_ITEM;

const fn max(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// Input trees (random polynomial, trace, quotient), then FRI layers.
pub const TREE_RAND: usize = 0;
pub const TREE_TRACE: usize = 1;
pub const TREE_QUOT: usize = 2;
pub const TREE_FRI0: usize = 3;
pub const MAX_TREES: usize = TREE_FRI0 + MAX_LAYERS;

/// Verification phases, in wire order.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Header = 0,
    TraceRoot = 1,
    Roots = 2,
    Ood = 3,
    FriRoot = 4,
    FinalPoly = 5,
    Queries = 6,
    Done = 7,
    Failed = 8,
    /// Out-of-domain block checked; batching powers and sums still pending.
    OodPost = 9,
}

impl Phase {
    pub fn from_u8(x: u8) -> Option<Self> {
        Some(match x {
            0 => Self::Header,
            1 => Self::TraceRoot,
            2 => Self::Roots,
            3 => Self::Ood,
            4 => Self::FriRoot,
            5 => Self::FinalPoly,
            6 => Self::Queries,
            7 => Self::Done,
            8 => Self::Failed,
            9 => Self::OodPost,
            _ => return None,
        })
    }
}

/// Sub-steps of a query.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QStep {
    /// Waiting for the leaf row of `tree` (input trees only).
    Leaf = 0,
    /// Climbing `tree`; may need wire siblings.
    Climb = 1,
    /// Waiting for the FRI row (sibling value + salt) of layer `tree - TREE_FRI0`.
    FriRow = 2,
}

/// A pending node of a streaming Merkle multiproof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct StackEntry {
    pub level: u32,
    pub index: u32,
    pub digest: [u8; 32],
}

/// Per-tree multiproof state. The stack itself (`QueryArea::stacks`) is
/// only used in the query phase and lives in the work area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct TreeState {
    pub root: [u8; 32],
    pub depth: u32,
    /// Stack pointer into the tree's `QueryArea::stacks` entry.
    pub sp: u32,
}

impl TreeState {
    pub const EMPTY: Self = Self { root: [0; 32], depth: 0, sp: 0 };
}

/// A tree's pending multiproof nodes.
pub type Stack = [StackEntry; MAX_TREE_DEPTH];

/// Everything the AIR check needs that depends only on `zeta`: computed when
/// `zeta` is sampled, so the out-of-domain step (which needs the claimed
/// values) does only the constraint folding.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ZetaTables {
    /// `zeta^n − 1` (vanishing polynomial of the trace domain).
    pub z_h: Ext,
    pub is_first: Ext,
    pub is_last: Ext,
    /// Periodic columns at `zeta`.
    pub periodic: [Ext; MAX_PERIODIC],
    /// Weight of quotient chunk `i` in the recomposition at `zeta`.
    pub quot_weights: [Ext; MAX_CHUNKS],
}

/// Work area before the queries: the head of the out-of-domain block (or,
/// while `zeta` is sampled, the scratch of the `zeta` tables) and the
/// `zeta` tables, which are needed until the constraint check at `zeta`.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct OodArea {
    /// First `OOD_HEAD_BYTES` of the out-of-domain block, exactly as
    /// received (Montgomery bytes), converted in place to canonical form;
    /// then the batching powers (`QueryArea::powers`), written over it.
    pub head: [u8; OOD_HEAD_BYTES],
    pub tables: ZetaTables,
}

/// Work area from the batching powers on (phases `OodPost` to `Done`).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct QueryArea {
    /// Powers of the PCS batching challenge; overlays `OodArea::head`.
    pub powers: [Ext; MAX_POWERS],
    pub final_poly: [Ext; MAX_FINAL_POLY],
    /// Sorted, de-duplicated query indices.
    pub indices: [u32; MAX_QUERIES],
    /// Last FRI row per layer (for queries sharing a leaf).
    pub fri_prev_row: [[Ext; MAX_ARITY]; MAX_LAYERS],
    /// Pending multiproof nodes per tree.
    pub stacks: [Stack; MAX_TREES],
}

/// Words of the work area: the larger of its two phase-dependent views.
pub const WORK_WORDS: usize = max(core::mem::size_of::<OodArea>(), core::mem::size_of::<QueryArea>()).div_ceil(4);

/// Storage shared by [`OodArea`] (phases up to `Ood`) and [`QueryArea`]
/// (phases `OodPost` to `Done`): their lifetimes meet only in
/// `process_ood_post`, which turns the claimed values into the powers in
/// place. Both views consist of integers only, so every bit pattern is a
/// valid value of either; which one is meaningful depends on the phase.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Work([u32; WORK_WORDS]);

const _: () = assert!(core::mem::align_of::<OodArea>() <= 4 && core::mem::align_of::<QueryArea>() <= 4);
const _: () = assert!(core::mem::size_of::<OodArea>() <= WORK_WORDS * 4 && core::mem::size_of::<QueryArea>() <= WORK_WORDS * 4);
// The powers overwrite the head's values in place (`process_ood_post`).
const _: () = assert!(core::mem::offset_of!(OodArea, head) == 0 && core::mem::offset_of!(QueryArea, powers) == 0);
const _: () = assert!(MAX_POWERS <= OOD_HEAD_EXT);

impl Work {
    pub fn ood(&self) -> &OodArea {
        // SAFETY: size and alignment checked above; `OodArea` consists of
        // integers only (no padding), so every bit pattern is valid.
        unsafe { &*(self.0.as_ptr() as *const OodArea) }
    }
    pub fn ood_mut(&mut self) -> &mut OodArea {
        // SAFETY: as in `ood`.
        unsafe { &mut *(self.0.as_mut_ptr() as *mut OodArea) }
    }
    pub fn query(&self) -> &QueryArea {
        // SAFETY: size and alignment checked above; `QueryArea` consists of
        // integers only (no padding), so every bit pattern is valid.
        unsafe { &*(self.0.as_ptr() as *const QueryArea) }
    }
    pub fn query_mut(&mut self) -> &mut QueryArea {
        // SAFETY: as in `query`.
        unsafe { &mut *(self.0.as_mut_ptr() as *mut QueryArea) }
    }
}

/// The full continuation state. Field order keeps every field naturally
/// aligned to 4 bytes; the struct contains no implicit padding.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct VerifierState {
    // ---- identity and statement ----
    pub magic: [u8; 8],
    pub config_id: u32,
    pub phase: u32,
    /// Total wire bytes consumed so far (canonical offset).
    pub offset: u32,
    pub digest: [u8; 64],
    pub context: [u8; 32],

    // ---- transcript ----
    pub challenger: ChallengerState,
    pub _pad0: [u8; 2],

    // ---- challenges ----
    pub alpha_air: Ext,
    pub zeta: Ext,
    pub alpha_pcs: Ext,
    pub betas: [Ext; MAX_LAYERS],
    /// `sum_z` of all points at `zeta`, and of the `zeta_next` point.
    pub sum_zeta: Ext,
    pub sum_next: Ext,
    /// `alpha^(trace_w)`, relating the two trace opening points.
    pub alpha_shift: Ext,

    // ---- queries ----
    pub num_unique: u32,
    pub query: u32,
    pub qstep: u32,
    pub tree: u32,
    /// Climb cursor.
    pub climb_level: u32,
    pub climb_index: u32,
    pub climb_digest: [u8; 32],
    /// Next distinct leaf of the current tree (`climb_has_next != 0`).
    pub climb_next: u32,
    pub climb_has_next: u32,
    /// Set when the climb stopped for a wire sibling (skip re-trying it).
    pub climb_waiting: u32,
    /// Inverse of the current FRI layer's subgroup start `s` (canonical).
    pub fri_s_inv: u32,
    /// Current folded FRI value and the reduced opening components.
    pub folded: Ext,
    pub x_rand: Ext,
    pub x_trace: Ext,
    pub x_quot: Ext,
    pub trees: [TreeState; MAX_TREES],

    // ---- buffers ----
    /// Bytes of the out-of-domain block received so far.
    pub ood_len: u32,
    /// Phase-dependent work area ([`OodArea`], then [`QueryArea`]).
    pub work: Work,
    /// Per-category compute units and measurement counts (profiling builds).
    #[cfg(feature = "cu-profile")]
    pub profile: [u32; 2 * crate::profile::CATEGORIES],
}

const _: () = assert!(core::mem::size_of::<VerifierState>() % 4 == 0);
// `streaming::ood_ext` views the out-of-domain bytes as `[Ext]` in place.
const _: () = assert!(core::mem::offset_of!(VerifierState, work) % core::mem::align_of::<Ext>() == 0);
const _: () = assert!(core::mem::offset_of!(ItemBuffer, data) % core::mem::align_of::<Ext>() == 0);

/// Partial-item buffer, kept outside [`VerifierState`] so items can be
/// processed while the state is mutably borrowed. While the out-of-domain
/// block streams in (no item is pending then), it holds the block's tail.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ItemBuffer {
    pub len: u32,
    pub data: [u8; MAX_ITEM],
}

impl ItemBuffer {
    pub const SIZE: usize = core::mem::size_of::<ItemBuffer>();

    pub fn from_bytes_mut(buf: &mut [u8]) -> Option<&mut Self> {
        if buf.len() != Self::SIZE || (buf.as_ptr() as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        // SAFETY: plain integers and bytes; size and alignment checked.
        Some(unsafe { &mut *(buf.as_mut_ptr() as *mut Self) })
    }
}

/// Native convenience: a state plus its item buffer.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Session {
    pub state: VerifierState,
    pub buf: ItemBuffer,
}

/// Magic tag identifying an initialized state.
/// Changes with the layout, so states written under another layout are rejected.
pub const STATE_MAGIC: [u8; 8] = *b"SRKSTAT2";

impl VerifierState {
    pub const SIZE: usize = core::mem::size_of::<VerifierState>();

    /// Reinterprets a byte buffer as a state. The buffer must have exactly
    /// [`Self::SIZE`] bytes and 4-byte alignment.
    pub fn from_bytes_mut(buf: &mut [u8]) -> Option<&mut Self> {
        if buf.len() != Self::SIZE || (buf.as_ptr() as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        // SAFETY: size and alignment checked; every field is an integer, byte
        // or field-element (`u32`) array, so every bit pattern is a valid
        // value. The phase is decoded through `Phase::from_u8`, and the
        // cursors are bounds-checked on every entry (`check_bounds`).
        Some(unsafe { &mut *(buf.as_mut_ptr() as *mut Self) })
    }

    pub fn phase(&self) -> Option<Phase> {
        Phase::from_u8(self.phase as u8).filter(|_| self.phase < 256)
    }
}

/// Whether every coefficient of `x` is canonical (`< p`): a zero-copy view
/// of a state does not guarantee it for the stored field elements.
pub fn ext_is_canonical(x: &Ext) -> bool {
    x.0.iter().all(|c| Fp::new_canonical(c.as_u32()).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every supported configuration fits the derived bounds, and each bound
    /// is attained by some configuration.
    #[test]
    fn every_config_fits() {
        for cfg in SUPPORTED.iter() {
            assert!(cfg.is_supported(), "config {}", cfg.params.config_id);
        }
        let any = |f: &dyn Fn(&crate::VerifierConfig) -> bool| SUPPORTED.iter().any(f);
        assert!(any(&|c| c.w() == MAX_WIDTH && c.params.num_queries == MAX_QUERIES));
        assert!(any(&|c| c.shape.log_lde_height == MAX_TREE_DEPTH && c.num_layers() == MAX_LAYERS));
        assert!(any(&|c| c.max_log_arity() == MAX_LOG_ARITY && c.shape.num_periodic == MAX_PERIODIC));
        assert!(any(&|c| c.ood_item_bytes() > OOD_HEAD_BYTES), "the item buffer holds a tail");
        assert_eq!((MAX_WIDTH, MAX_QUERIES, MAX_LAYERS, MAX_TREE_DEPTH, MAX_LOG_ARITY), (499, 19, 1, 20, 5));
    }
}
