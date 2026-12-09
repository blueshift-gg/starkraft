//! Fixed security configurations.
//!
//! A configuration is part of the statement: it is bound into the session
//! (`config_id`) and every value here changes the transcript.

/// Number of base-field salt elements per Merkle leaf in the hiding MMCS.
pub const SALT_ELEMS: usize = 4;
/// Merkle arity.
pub const MERKLE_ARITY: usize = 2;
/// Digest size of the commitment hash (SHA-256).
pub const DIGEST_BYTES: usize = 32;

/// FRI / STARK parameters (mirrors Plonky3's `FriParameters` plus the
/// hiding-PCS and STARK-level knobs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkParams {
    pub config_id: u16,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
    pub ood_pow_bits: usize,
    /// Random codewords appended to every committed matrix by the hiding PCS.
    pub num_random_codewords: usize,
    /// Merkle cap height (0 = a single root).
    pub cap_height: usize,
    /// AIR trace layout.
    pub layout: sha512_air::Layout,
}

/// Proof-shape constants derived from Plonky3 for one configuration
/// (see `generated.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeConstants {
    pub width: usize,
    pub num_periodic: usize,
    pub log_trace_height: usize,
    /// `log_trace_height + 1` (the zero-knowledge trace domain is doubled).
    pub degree_bits: usize,
    pub log_num_quotient_chunks: usize,
    pub num_quotient_chunks: usize,
    pub num_fri_layers: usize,
    pub log_lde_height: usize,
}

impl StarkParams {
    /// Ed25519 key derivation (SHA-512 of the seed, then the clamped scalar
    /// times the base point; 2048 x 499 trace). Blowup 256, 19 queries, one
    /// arity-32 FRI layer, final polynomial of length 128, 28-bit batch,
    /// 18-bit commit-phase and 29-bit query grinding: 100 bits of *proven*
    /// (list-decoding regime, Johnson bound) round-by-round soundness, both
    /// by Plonky3's analysis (with `log2 |EF|` rounded down to 123) and with
    /// the curve bound of BCHKS25 Theorem 4.2; see SECURITY.md §2.
    pub const KEY_B256_Q19_P100: Self = Self {
        config_id: 33,
        log_blowup: 8,
        num_queries: 19,
        log_final_poly_len: 7,
        max_log_arity: 5,
        // Witnesses are field elements (< 2^31): a `b`-bit search fails with
        // probability exp(-p / 2^b) (~5.5e-4 at 28 bits, ~2.4% at 29) and the
        // prover retries with fresh randomness.
        batch_pow_bits: 28,
        commit_pow_bits: 18,
        query_pow_bits: 29,
        ood_pow_bits: 0,
        num_random_codewords: 4,
        cap_height: 0,
        layout: sha512_air::Layout::KeyProof,
    };

    /// SHA-512 preimage (six-row narrow layout, 512 x 192 trace): blowup
    /// 1024, 15 queries, one arity-8 FRI layer, 30-bit batch, 21-bit
    /// commit-phase and 29-bit query grinding: 100 bits proven (both
    /// analyses).
    pub const PREIMAGE_B1024_Q15_P100: Self = Self {
        config_id: 34,
        log_blowup: 10,
        num_queries: 15,
        max_log_arity: 3,
        batch_pow_bits: 30,
        commit_pow_bits: 21,
        layout: sha512_air::Layout::Narrow6,
        ..Self::KEY_B256_Q19_P100
    };

    pub const fn air(&self) -> sha512_air::Sha512Air {
        sha512_air::Sha512Air::new(self.layout)
    }

    pub const fn final_poly_len(&self) -> usize {
        1 << self.log_final_poly_len
    }
}

/// Every configuration the verifier supports, with the name of its generated
/// constants module.
pub const ALL_CONFIGS: &[(&str, &StarkParams)] = &[
    ("cfg_key_b256_q19_p100", &StarkParams::KEY_B256_Q19_P100),
    ("cfg_preimage_b1024_q15_p100", &StarkParams::PREIMAGE_B1024_Q15_P100),
];

/// The key-proof configuration.
pub const KEY_CONFIG: u16 = 33;
/// The preimage-proof configuration.
pub const PREIMAGE_CONFIG: u16 = 34;
