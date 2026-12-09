//! The verifier configuration (one supported parameter set) and the derived
//! wire-format layout.

use stark_protocol::config::{SALT_ELEMS, ShapeConstants, StarkParams};
use stark_protocol::generated;

use crate::state::{
    MAX_CHUNKS, MAX_FINAL_POLY, MAX_ITEM, MAX_LAYERS, MAX_LOG_ARITY, MAX_OOD_BYTES, MAX_PERIODIC, MAX_POWERS, MAX_QUERIES, MAX_RAND,
    MAX_TREE_DEPTH, MAX_WIDTH, OOD_HEAD_EXT,
};

/// Everything the verifier needs to know about a configuration.
#[derive(Clone, Copy, Debug)]
pub struct VerifierConfig {
    pub params: StarkParams,
    pub shape: ShapeConstants,
    pub log_arities: &'static [u8],
    pub stark_seed: &'static [u8],
    pub pcs_seed: &'static [u8],
    pub fri_seed: &'static [u8],
    /// Monomial coefficients of the periodic columns over the trace subgroup.
    /// Column-major, `trace height` coefficients per column.
    pub periodic: &'static [u32],
}

macro_rules! cfg_from {
    ($m:ident) => {
        VerifierConfig {
            params: generated::$m::PARAMS,
            shape: generated::$m::SHAPE,
            log_arities: &generated::$m::LOG_ARITIES,
            stark_seed: &generated::$m::STARK_SEED,
            pcs_seed: &generated::$m::PCS_SEED,
            fri_seed: &generated::$m::FRI_SEED,
            periodic: generated::$m::PERIODIC,
        }
    };
}

/// Every supported configuration. The state's fixed bounds (`state::MAX_*`)
/// are the maxima over this list.
pub const SUPPORTED: [VerifierConfig; 2] = [cfg_from!(cfg_key_b256_q19_p100), cfg_from!(cfg_preimage_b1024_q15_p100)];

/// Ed25519 key proofs (config 33; see `StarkParams::KEY_B256_Q19_P100`).
pub static CFG_KEY: VerifierConfig = SUPPORTED[0];

/// SHA-512 preimage proofs (config 34; see `StarkParams::PREIMAGE_B1024_Q15_P100`).
pub static CFG_PREIMAGE: VerifierConfig = SUPPORTED[1];

/// Looks up a configuration by id. Unknown ids are rejected.
pub fn config_by_id(id: u16) -> Option<&'static VerifierConfig> {
    [&CFG_KEY, &CFG_PREIMAGE].into_iter().find(|c| c.params.config_id == id)
}

static KEY_CUTS: [usize; 3] = [CFG_KEY.ood_start_offset(), CFG_KEY.ood_end_offset(), CFG_KEY.query_split_offset()];
static PREIMAGE_CUTS: [usize; 1] = [CFG_PREIMAGE.ood_end_offset()];

/// Extension degree.
pub const D: usize = 4;
/// Bytes of one base-field element on the wire.
pub const FE: usize = 4;
/// Bytes of one extension element on the wire.
pub const EXT_BYTES: usize = D * FE;
/// Wire header: magic `SRK1`, config id (u16 LE), reserved (u16, zero).
pub const HEADER_LEN: usize = 8;
pub const MAGIC: [u8; 4] = *b"SRK1";

impl VerifierConfig {
    pub const fn r(&self) -> usize {
        self.params.num_random_codewords
    }
    pub const fn w(&self) -> usize {
        self.shape.width
    }
    pub const fn chunks(&self) -> usize {
        self.shape.num_quotient_chunks
    }
    /// Values per opening point of the random polynomial / a quotient chunk.
    pub const fn small_w(&self) -> usize {
        D + self.r()
    }
    /// Values per opening point of the trace (incl. random codewords).
    pub const fn trace_w(&self) -> usize {
        self.w() + self.r()
    }
    /// Number of claimed extension values in the out-of-domain block.
    pub const fn ood_ext_count(&self) -> usize {
        self.small_w() + 2 * self.trace_w() + self.chunks() * self.small_w()
    }
    pub const fn ood_bytes(&self) -> usize {
        self.ood_ext_count() * EXT_BYTES
    }
    /// Positions of the claimed values in the out-of-domain block, in
    /// Plonky3's opening order: randomization polynomial, trace at zeta,
    /// trace at zeta_next, quotient chunks. The batching challenge's exponent
    /// of each value is its position.
    pub const fn ood_trace_local(&self) -> usize {
        self.small_w()
    }
    pub const fn ood_trace_next(&self) -> usize {
        self.small_w() + self.trace_w()
    }
    pub const fn ood_quot(&self) -> usize {
        self.small_w() + 2 * self.trace_w()
    }
    /// Stored powers of the batching challenge `a`: `a^i` for
    /// `i < num_powers()`. Randomization and trace-at-zeta values use
    /// `a^i` directly; trace-at-zeta_next and quotient values use
    /// `a^tw · a^i` with `i` offset by `trace_w` (so the block of `tw` powers
    /// is not stored twice).
    pub const fn pow_quot(&self) -> usize {
        self.small_w() + self.trace_w()
    }
    pub const fn num_powers(&self) -> usize {
        self.pow_quot() + self.chunks() * self.small_w()
    }
    /// The out-of-domain item: claimed values and the batch PoW witness.
    pub const fn ood_item_bytes(&self) -> usize {
        self.ood_bytes() + Self::pow_len(self.params.batch_pow_bits)
    }
    /// Scratch (extension elements) of the `zeta`-only AIR tables
    /// (`air::zeta_tables`).
    pub const fn zeta_scratch(&self) -> usize {
        match self.params.layout {
            sha512_air::Layout::Narrow6 => 1 << self.shape.log_trace_height,
            sha512_air::Layout::KeyProof => crate::air::KEYED_SCRATCH,
        }
    }
    /// Largest item other than the out-of-domain block (which has its own
    /// storage): header, roots, leaf rows, FRI rows, the final polynomial.
    pub const fn max_item_bytes(&self) -> usize {
        let p = &self.params;
        let mut m = HEADER_LEN;
        let items = [
            64 + Self::pow_len(p.ood_pow_bits),
            32 + Self::pow_len(p.commit_pow_bits),
            p.final_poly_len() * EXT_BYTES + Self::pow_len(p.query_pow_bits),
            self.leaf_bytes_rand(),
            self.leaf_bytes_trace(),
            self.leaf_bytes_quot(),
        ];
        let mut i = 0;
        while i < items.len() {
            if items[i] > m {
                m = items[i];
            }
            i += 1;
        }
        let mut l = 0;
        while l < self.log_arities.len() {
            let row = ((1usize << self.log_arities[l]) - 1) * EXT_BYTES + SALT_ELEMS * FE;
            if row > m {
                m = row;
            }
            l += 1;
        }
        m
    }
    /// Largest FRI log-arity.
    pub const fn max_log_arity(&self) -> usize {
        let (mut m, mut l) = (0, 0);
        while l < self.log_arities.len() {
            if self.log_arities[l] as usize > m {
                m = self.log_arities[l] as usize;
            }
            l += 1;
        }
        m
    }
    /// Randomization row with salt.
    pub const fn leaf_bytes_rand(&self) -> usize {
        (self.small_w() + SALT_ELEMS) * FE
    }
    pub const fn leaf_bytes_trace(&self) -> usize {
        (self.trace_w() + SALT_ELEMS) * FE
    }
    /// One row per quotient chunk, each salted.
    pub const fn leaf_bytes_quot(&self) -> usize {
        self.chunks() * (self.small_w() + SALT_ELEMS) * FE
    }
    pub const fn num_layers(&self) -> usize {
        self.shape.num_fri_layers
    }
    /// Total log-reduction of FRI layers `0..r` (query index shift at layer `r`).
    pub fn fri_shift(&self, r: usize) -> usize {
        self.log_arities[..r].iter().map(|&a| a as usize).sum()
    }
    pub fn log_arity(&self, r: usize) -> usize {
        self.log_arities[r] as usize
    }
    pub const fn pow_len(bits: usize) -> usize {
        if bits > 0 { FE } else { 0 }
    }

    /// Wire offset of the out-of-domain block (the `zeta` tables are computed
    /// just before it).
    pub const fn ood_start_offset(&self) -> usize {
        self.ood_end_offset() - self.ood_bytes() - Self::pow_len(self.params.batch_pow_bits)
    }

    /// Wire offset just after the out-of-domain block. Ending a transaction
    /// here splits the out-of-domain processing over two transactions.
    pub const fn ood_end_offset(&self) -> usize {
        // Header, then the trace, quotient and randomization roots.
        HEADER_LEN
            + 3 * 32
            + Self::pow_len(self.params.ood_pow_bits)
            + self.ood_bytes()
            + Self::pow_len(self.params.batch_pow_bits)
    }

    /// An offset inside the query phase, about halfway through the query
    /// bytes: past the final polynomial, plus half of the queries' leaves,
    /// FRI rows and (estimated) Merkle siblings. A multiproof over `q`
    /// distinct positions of a depth-`d` tree sends about `q (d - log2 q)`
    /// siblings; the exact number varies between proofs, so the cut is not
    /// an item boundary. Verification may stop at any byte (the item buffer
    /// carries a partial item over); if a proof were shorter, the cut is
    /// simply not reached.
    pub const fn query_split_offset(&self) -> usize {
        let q = self.params.num_queries;
        let log_q = (usize::BITS - 1 - q.leading_zeros()) as usize;
        let depth = self.shape.log_lde_height;
        // Trace, quotient and randomization trees.
        let mut siblings = 3 * q * depth.saturating_sub(log_q);
        let mut fri_rows = 0;
        let mut l = 0;
        let mut d = depth;
        while l < self.log_arities.len() {
            fri_rows += ((1usize << self.log_arities[l]) - 1) * EXT_BYTES + crate::state::SALT * FE;
            d -= self.log_arities[l] as usize;
            siblings += q * d.saturating_sub(log_q);
            l += 1;
        }
        let per_query = self.leaf_bytes_rand() + self.leaf_bytes_trace() + self.leaf_bytes_quot() + fri_rows;
        self.ood_end_offset()
            + self.num_layers() * (32 + Self::pow_len(self.params.commit_pow_bits))
            + self.params.final_poly_len() * EXT_BYTES
            + Self::pow_len(self.params.query_pow_bits)
            + (q * per_query + siblings * 32) / 2
    }

    /// The sections of a `proof_len`-byte proof on the wire, as `(start,
    /// end, name)` (for display; §6 of SPEC.md): the header, the
    /// commitments, the out-of-domain block, the FRI commitments, the final
    /// polynomial and the query openings.
    pub const fn wire_sections(&self, proof_len: usize) -> [(usize, usize, &'static str); 6] {
        let roots = HEADER_LEN;
        let ood = self.ood_start_offset();
        let fri = self.ood_end_offset();
        let fin = fri + self.num_layers() * (32 + Self::pow_len(self.params.commit_pow_bits));
        let queries = fin + self.params.final_poly_len() * EXT_BYTES + Self::pow_len(self.params.query_pow_bits);
        [
            (0, roots, "header"),
            (roots, ood, "trace, quotient and randomizer commitments (Merkle roots)"),
            (ood, fri, "out-of-domain evaluations at the random point ζ"),
            (fri, fin, "FRI layer commitments"),
            (fin, queries, "FRI final polynomial"),
            (queries, proof_len, "query openings: leaves, FRI rows and Merkle paths"),
        ]
    }

    /// Offsets at which buffered verification stops so that every
    /// instruction stays well under the compute limit: for key proofs, the
    /// `zeta` tables, the constraint folding and each half of the queries
    /// get their own call; preimage proofs split after the out-of-domain
    /// block.
    pub fn buffered_cuts(&self) -> &'static [usize] {
        match self.params.layout {
            sha512_air::Layout::Narrow6 => &PREIMAGE_CUTS,
            sha512_air::Layout::KeyProof => &KEY_CUTS,
        }
    }

    /// Whether this configuration fits the verifier's fixed-size buffers and
    /// uses only supported features. The bounds are derived from
    /// [`SUPPORTED`], so this holds for every listed configuration
    /// (`state::tests::every_config_fits`); it is still checked on `init`.
    pub fn is_supported(&self) -> bool {
        let p = &self.params;
        self.w() <= MAX_WIDTH
            && self.chunks() <= MAX_CHUNKS
            && p.num_queries <= MAX_QUERIES
            && p.num_queries > 0
            && self.num_layers() <= MAX_LAYERS
            && self.shape.log_lde_height <= MAX_TREE_DEPTH
            && self.shape.num_periodic <= MAX_PERIODIC
            && p.cap_height == 0
            && p.final_poly_len() <= MAX_FINAL_POLY
            && p.log_blowup > 0
            && self.log_arities.len() == self.num_layers()
            && self.log_arities.iter().all(|&a| a >= 1 && a as usize <= MAX_LOG_ARITY)
            && self.fri_shift(self.num_layers()) + p.log_final_poly_len + p.log_blowup == self.shape.log_lde_height
            && self.r() >= D
            && self.r() <= MAX_RAND
            // The out-of-domain block: its head in the state, the rest in the
            // item buffer; the trace-at-zeta values lie in the head.
            && self.ood_item_bytes() <= MAX_OOD_BYTES
            && self.ood_trace_next() <= OOD_HEAD_EXT
            // Powers overwrite the head in place; the zeta scratch uses it.
            && self.num_powers() <= MAX_POWERS
            && self.num_powers() <= OOD_HEAD_EXT
            && self.zeta_scratch() <= OOD_HEAD_EXT
            && self.max_item_bytes() <= MAX_ITEM
    }
}

#[cfg(test)]
mod leaf_lengths {
    /// Merkle leaves are never 64 bytes, the length of a node's input
    /// (`SPEC.md` §7: no leaf/node domain-separation byte is needed).
    #[test]
    fn no_leaf_has_node_length() {
        for cfg in [&super::CFG_KEY, &super::CFG_PREIMAGE] {
            let fri = (0..cfg.num_layers()).map(|l| (1 << cfg.log_arity(l)) * super::EXT_BYTES + super::FE * crate::state::SALT);
            for len in [cfg.leaf_bytes_rand(), cfg.leaf_bytes_trace(), cfg.leaf_bytes_quot()].into_iter().chain(fri) {
                assert_ne!(len, 64, "config {}", cfg.params.config_id);
            }
        }
    }

    /// The parameters written out in `StarkParams` (used by the prover) are
    /// the generated ones the verifier runs with, for every configuration.
    #[test]
    fn hand_written_params_match_generated() {
        let all = stark_protocol::config::ALL_CONFIGS;
        assert_eq!(all.len(), 2);
        for cfg in [&super::CFG_KEY, &super::CFG_PREIMAGE] {
            let id = cfg.params.config_id;
            let (_, p) = all.iter().find(|(_, p)| p.config_id == id).unwrap();
            assert_eq!(**p, cfg.params, "config {id}");
            assert!(cfg.is_supported());
            assert_eq!(super::config_by_id(id).map(|c| c.params), Some(cfg.params));
        }
        assert_eq!(super::CFG_KEY.params.config_id, stark_protocol::config::KEY_CONFIG);
        assert_eq!(super::CFG_PREIMAGE.params.config_id, stark_protocol::config::PREIMAGE_CONFIG);
    }
}
