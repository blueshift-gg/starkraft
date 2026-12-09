//! The inverse of [`crate::encode`]: rebuilds a Plonky3 proof object from
//! the streaming wire format, so the unmodified upstream verifier can check
//! any wire proof.
//!
//! The wire is replayed through the native verifier (which fixes the item
//! boundaries and the query order); every item is recorded and reassembled
//! into Plonky3's layout: opened values split into polynomial and
//! random-codeword values, one opening per sampled query (duplicates
//! included), and Merkle siblings in Plonky3's pruned multiproof order. A
//! wire proof the native verifier rejects does not decode.

use std::collections::HashMap;

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::{MerkleCap, PrunedMerklePaths};
use p3_uni_stark::{Commitments, OpenedValues};
use stark_field::{Ext, Fp};
use stark_protocol::hash::HostSha256;
use stark_protocol::transcript::Challenger;
use stark_verifier::config::{D, EXT_BYTES, FE};
use stark_verifier::state::{TREE_FRI0, TREE_QUOT, TREE_RAND, TREE_TRACE};
use stark_verifier::{Request, Session, VerifierConfig, next_request};

use crate::encode::{pruned_positions, unique_sorted};
use crate::p3_config::{Challenge, Proof, Val};

const SALT: usize = stark_protocol::config::SALT_ELEMS;

/// The wire holds field elements in (canonical) Montgomery form.
fn fp(b: &[u8]) -> Result<Fp, String> {
    Fp::from_monty(u32::from_le_bytes(b[..4].try_into().unwrap())).ok_or_else(|| "non-canonical field element".into())
}

fn val(b: &[u8]) -> Result<Val, String> {
    Ok(Val::new(fp(b)?.as_u32()))
}

fn vals(b: &[u8]) -> Result<Vec<Val>, String> {
    b.chunks_exact(FE).map(val).collect()
}

fn ext(b: &[u8]) -> Result<Challenge, String> {
    let c = vals(&b[..EXT_BYTES])?;
    Ok(Challenge::from_basis_coefficients_fn(|i| c[i]))
}

fn exts(b: &[u8]) -> Result<Vec<Challenge>, String> {
    b.chunks_exact(EXT_BYTES).map(ext).collect()
}

fn from_ext(e: &Ext) -> Challenge {
    Challenge::from_basis_coefficients_fn(|i| Val::new(e.0[i].as_u32()))
}

fn cap(root: &[u8]) -> MerkleCap<Val, [u8; 32]> {
    MerkleCap::new(vec![root[..32].try_into().unwrap()])
}

/// One opened leaf: each matrix's row and salt.
type Leaf = Vec<(Vec<Val>, Vec<Val>)>;

/// Rebuilds the Plonky3 proof of `wire` for `(statement, context)`. Fails if
/// the native verifier rejects the wire proof.
pub fn decode_proof(cfg: &VerifierConfig, wire: &[u8], statement: &[u8; 64], context: &[u8; 32]) -> Result<Proof, String> {
    let p = &cfg.params;
    let mut sess: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    sess.init(p.config_id, statement, context).map_err(|e| format!("{e:?}"))?;

    let zero = Val::ZERO;
    let (mut trace_root, mut quot_root, mut rand_root) = (Vec::new(), Vec::new(), Vec::new());
    let mut ood_pow = zero;
    let mut ood = Vec::new();
    let mut batch_pow = zero;
    let mut fri_roots = Vec::new();
    let mut commit_pows = Vec::new();
    let mut final_poly = Vec::new();
    let mut query_pow = zero;
    let mut sampled: Vec<u32> = Vec::new();
    let mut leaves: [HashMap<u32, Leaf>; 3] = Default::default();
    let mut siblings: Vec<HashMap<(u32, u32), [u8; 32]>> = vec![HashMap::new(); TREE_FRI0 + cfg.num_layers()];
    // FRI rows by (layer, row index): the full row and its salt.
    let mut fri_rows: Vec<HashMap<u32, (Vec<Challenge>, Vec<Val>)>> = vec![HashMap::new(); cfg.num_layers()];

    let mut pos = 0usize;
    loop {
        let (req, need) = next_request::<HostSha256>(&mut sess.state, &sess.buf).map_err(|e| format!("{e:?}"))?;
        if req == Request::Done {
            break;
        }
        let item = wire.get(pos..pos + need).ok_or("truncated proof")?;
        pos += need;
        let pre_final = sess.state.challenger;
        sess.step::<HostSha256>(item).map_err(|e| format!("{req:?}: {e:?}"))?;
        match req {
            Request::Header | Request::Done => {}
            Request::TraceRoot => trace_root = item.to_vec(),
            Request::Roots => {
                quot_root = item[..32].to_vec();
                rand_root = item[32..64].to_vec();
                if p.ood_pow_bits > 0 {
                    ood_pow = val(&item[64..])?;
                }
            }
            Request::Ood => {
                ood = exts(&item[..cfg.ood_bytes()])?;
                if p.batch_pow_bits > 0 {
                    batch_pow = val(&item[cfg.ood_bytes()..])?;
                }
            }
            Request::FriRoot { .. } => {
                fri_roots.push(item[..32].to_vec());
                commit_pows.push(if p.commit_pow_bits > 0 { val(&item[32..])? } else { zero });
            }
            Request::FinalPoly => {
                let n = p.final_poly_len() * EXT_BYTES;
                final_poly = exts(&item[..n])?;
                if p.query_pow_bits > 0 {
                    query_pow = val(&item[n..])?;
                }
                // Replay the index sampling for Plonky3's query order.
                let mut chs = pre_final;
                let mut ch = Challenger::<HostSha256>::new(&mut chs);
                if cfg.num_layers() == 0 {
                    ch.observe(cfg.fri_seed).map_err(|e| format!("{e:?}"))?;
                }
                ch.observe_external_and_flush(&[&item[..n]]);
                if p.query_pow_bits > 0 {
                    ch.check_witness(p.query_pow_bits, fp(&item[n..])?).map_err(|e| format!("{e:?}"))?;
                }
                sampled = (0..p.num_queries).map(|_| ch.sample_bits(cfg.shape.log_lde_height)).collect();
            }
            Request::Leaf { tree, index, .. } => {
                let (n, w) = match tree {
                    TREE_RAND => (1, cfg.small_w()),
                    TREE_TRACE => (1, cfg.trace_w()),
                    TREE_QUOT => (cfg.chunks(), cfg.small_w()),
                    _ => return Err("leaf of an unknown tree".into()),
                };
                let stride = (w + SALT) * FE;
                let leaf = (0..n)
                    .map(|m| {
                        let row = &item[m * stride..(m + 1) * stride];
                        Ok((vals(&row[..w * FE])?, vals(&row[w * FE..])?))
                    })
                    .collect::<Result<Leaf, String>>()?;
                leaves[tree].insert(index, leaf);
            }
            Request::Sibling { tree, level, index } => {
                siblings[tree].insert((level, index), item.try_into().unwrap());
            }
            Request::FriRow { layer, index, .. } => {
                let la = cfg.log_arity(layer);
                let row_idx = (index >> cfg.fri_shift(layer)) >> la;
                let row: Vec<Challenge> = sess.state.work.query().fri_prev_row[layer][..1 << la].iter().map(from_ext).collect();
                let salt = vals(&item[((1 << la) - 1) * EXT_BYTES..])?;
                fri_rows[layer].insert(row_idx, (row, salt));
            }
        }
    }
    if pos != wire.len() {
        return Err("trailing data".into());
    }

    // Opened values: each opening is the polynomial values then the
    // random-codeword values (Plonky3's opening order).
    let (sw, w, r) = (cfg.small_w(), cfg.w(), cfg.r());
    let split = |at: usize, n: usize| (ood[at..at + n].to_vec(), ood[at + n..at + n + r].to_vec());
    let (random, rand_r) = split(0, D);
    let (trace_local, local_r) = split(cfg.ood_trace_local(), w);
    let (trace_next, next_r) = split(cfg.ood_trace_next(), w);
    let (chunks, chunks_r): (Vec<_>, Vec<_>) = (0..cfg.chunks()).map(|c| split(cfg.ood_quot() + c * sw, D)).unzip();
    let opened_values = OpenedValues {
        trace_local,
        trace_next: Some(trace_next),
        preprocessed: None,
        quotient_chunks: chunks,
        random: Some(random),
    };
    let rand_vals = vec![vec![vec![rand_r]], vec![vec![local_r, next_r]], chunks_r.into_iter().map(|c| vec![c]).collect()];

    let depth = cfg.shape.log_lde_height as u32;
    let paths = |tree: usize, l: &[u32], depth: u32| -> Result<PrunedMerklePaths<u8, 32>, String> {
        let sibling_hashes = pruned_positions(l, depth)
            .into_iter()
            .map(|k| siblings[tree].get(&k).copied().ok_or_else(|| format!("tree {tree}: no sibling at {k:?}")))
            .collect::<Result<_, _>>()?;
        Ok(PrunedMerklePaths { sibling_hashes })
    };
    let unique = unique_sorted(sampled.iter().copied());
    let input_openings = [TREE_RAND, TREE_TRACE, TREE_QUOT]
        .into_iter()
        .map(|tree| -> Result<BatchMultiOpening<Val, crate::p3_config::ValMmcs>, String> {
            let opened = sampled.iter().map(|i| leaves[tree].get(i).ok_or("missing leaf")).collect::<Result<Vec<_>, _>>()?;
            Ok(BatchMultiOpening {
                opened_values: opened.iter().map(|l| l.iter().map(|(row, _)| row.clone()).collect()).collect(),
                opening_proof: (opened.iter().map(|l| l.iter().map(|(_, s)| s.clone()).collect()).collect(), paths(tree, &unique, depth)?),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let commit_phase_openings = (0..cfg.num_layers())
        .map(|layer| -> Result<CommitPhaseMultiStep<Challenge, crate::p3_config::ChallengeMmcs>, String> {
            let (shift, la) = (cfg.fri_shift(layer), cfg.log_arity(layer));
            let mut sibling_values = Vec::new();
            let mut salts = Vec::new();
            for &i in &sampled {
                let idx = i >> shift;
                let (row, salt) = fri_rows[layer].get(&(idx >> la)).ok_or("missing FRI row")?;
                let at = (idx & ((1 << la) - 1)) as usize;
                sibling_values.push(row.iter().enumerate().filter(|(k, _)| *k != at).map(|(_, v)| *v).collect());
                salts.push(vec![salt.clone()]);
            }
            let l = unique_sorted(sampled.iter().map(|&i| i >> cfg.fri_shift(layer + 1)));
            let proof = paths(TREE_FRI0 + layer, &l, depth - cfg.fri_shift(layer + 1) as u32)?;
            Ok(CommitPhaseMultiStep { sibling_values, opening_proof: (salts, proof) })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let fri = FriProof {
        batch_pow_witness: batch_pow,
        commit_phase_commits: fri_roots.iter().map(|r| cap(r)).collect(),
        commit_pow_witnesses: commit_pows,
        input_openings,
        commit_phase_openings,
        final_poly,
        query_pow_witness: query_pow,
    };
    Ok(Proof {
        commitments: Commitments { trace: cap(&trace_root), quotient_chunks: cap(&quot_root), random: Some(cap(&rand_root)) },
        opened_values,
        opening_proof: (rand_vals, fri),
        degree_bits: cfg.shape.degree_bits,
        ood_pow_witness: ood_pow,
    })
}

/// Checks a wire proof with the unmodified upstream Plonky3 verifier (after
/// the native verifier, which decoding runs).
pub fn verify_upstream(cfg: &VerifierConfig, wire: &[u8], statement: &[u8; 64], context: &[u8; 32]) -> Result<(), String> {
    let proof = decode_proof(cfg, wire, statement, context)?;
    crate::verify_reference(&cfg.params, &cfg.params.air(), statement, context, &proof)
}
