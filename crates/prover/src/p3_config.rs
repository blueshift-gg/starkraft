//! The concrete Plonky3 configuration: BabyBear, quartic extension, hiding
//! FRI, SHA-256 Merkle commitments with salted leaves, and a SHA-256
//! Fiat–Shamir challenger.

use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_sha256::Sha256;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;
use stark_protocol::StarkParams;
use stark_protocol::config::{DIGEST_BYTES, MERKLE_ARITY, SALT_ELEMS};

pub type Val = BabyBear;
pub type Challenge = BinomialExtensionField<Val, 4>;
pub type ByteHash = Sha256;
pub type FieldHash = SerializingHasher<ByteHash>;
pub type Compress = CompressionFunctionFromHasher<ByteHash, MERKLE_ARITY, DIGEST_BYTES>;
pub type ValMmcs =
    MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, StdRng, MERKLE_ARITY, DIGEST_BYTES, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
pub type Proof = p3_uni_stark::Proof<Config>;

/// A fresh, cryptographically seeded RNG. Production proving never uses a
/// fixed seed: masks, random codewords and Merkle salts all come from here.
fn os_rng() -> StdRng {
    StdRng::from_rng(&mut rand::rng())
}

/// Builds the configuration. `rng_seed` is only for reproducible tests and
/// benchmarks; `None` draws all prover randomness from the OS.
pub fn make_config(params: &StarkParams, rng_seed: Option<u64>) -> Config {
    let (mmcs_rng, pcs_rng) = match rng_seed {
        Some(s) => (StdRng::seed_from_u64(s), StdRng::seed_from_u64(s ^ 0x5eed)),
        None => (os_rng(), os_rng()),
    };
    let byte_hash = ByteHash {};
    let field_hash = FieldHash::new(byte_hash);
    let compress = Compress::new(byte_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress, params.cap_height, mmcs_rng);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: params.log_blowup,
        log_final_poly_len: params.log_final_poly_len,
        max_log_arity: params.max_log_arity,
        num_queries: params.num_queries,
        batch_proof_of_work_bits: params.batch_pow_bits,
        commit_proof_of_work_bits: params.commit_pow_bits,
        query_proof_of_work_bits: params.query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params, params.num_random_codewords, pcs_rng);
    let challenger = Challenger::from_hasher(vec![], byte_hash);
    Config::new(pcs, challenger).with_ood_proof_of_work_bits(params.ood_pow_bits)
}
