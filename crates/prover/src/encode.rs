//! Re-encodes a Plonky3 proof into the canonical streaming wire format.
//!
//! The encoder runs the native streaming verifier and answers each of its
//! requests from the Plonky3 proof object, so the produced stream is by
//! construction exactly what the verifier consumes (and the encoder verifies
//! the proof as a side effect). Merkle siblings are taken from Plonky3's
//! pruned multiproofs, whose level-major order is a pure function of the
//! queried leaf set, and re-emitted in the verifier's query-major order.

use std::collections::HashMap;

use p3_field::{BasedVectorSpace, PrimeField32};
use stark_field::Fp;
use stark_protocol::hash::HostSha256;
use stark_protocol::transcript::Challenger;
use stark_verifier::config::{EXT_BYTES, MAGIC};
use stark_verifier::state::{Phase, TREE_QUOT, TREE_RAND, TREE_TRACE};
use stark_verifier::{Request, Session, VerifierConfig, VerifyError, next_request};

use crate::p3_config::{Challenge, Proof, Val};

fn push_fp(out: &mut Vec<u8>, x: Val) {
    out.extend_from_slice(&x.to_unique_u32().to_le_bytes());
}

fn push_ext(out: &mut Vec<u8>, x: &Challenge) {
    for c in x.as_basis_coefficients_slice() {
        push_fp(out, *c);
    }
}

fn root_bytes(cap: &p3_merkle_tree::MerkleCap<Val, [u8; 32]>) -> [u8; 32] {
    let roots = cap.roots();
    assert_eq!(roots.len(), 1, "cap height 0 expected");
    roots[0]
}

/// Positions `(level, index)` of the siblings in Plonky3's pruned order:
/// level by level, parents ascending, missing children ascending.
pub(crate) fn pruned_positions(leaves: &[u32], depth: u32) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut frontier = leaves.to_vec();
    for h in 0..depth {
        let mut parents: Vec<u32> = Vec::new();
        for &u in &frontier {
            if parents.last() != Some(&(u >> 1)) {
                parents.push(u >> 1);
            }
        }
        for &p in &parents {
            for c in [2 * p, 2 * p + 1] {
                if frontier.binary_search(&c).is_err() {
                    out.push((h, c));
                }
            }
        }
        frontier = parents;
    }
    out
}

fn sibling_map(leaves: &[u32], depth: u32, hashes: &[[u8; 32]]) -> Result<HashMap<(u32, u32), [u8; 32]>, String> {
    let pos = pruned_positions(leaves, depth);
    if pos.len() != hashes.len() {
        return Err(format!("pruned proof has {} siblings, expected {}", hashes.len(), pos.len()));
    }
    Ok(pos.into_iter().zip(hashes.iter().copied()).collect())
}

pub(crate) fn unique_sorted(v: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut v: Vec<u32> = v.collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Where the native verifier rejected a proof (diagnostics for tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub error: VerifyError,
    /// The phase the verifier was in when the check failed.
    pub phase: Phase,
    /// The query step's tree (`TREE_RAND`, `TREE_TRACE`, `TREE_QUOT`, or
    /// `TREE_FRI0 + layer`, where `TREE_FRI0 + num_layers` is the final
    /// polynomial check); meaningful in [`Phase::Queries`] only.
    pub tree: usize,
}

/// Why [`encode_proof_diagnosed`] failed: the message [`encode_proof`]
/// returns, and the native rejection if the verifier rejected the proof
/// (`None` for a malformed proof object).
#[derive(Clone, Debug)]
pub struct EncodeError {
    pub message: String,
    pub rejection: Option<Rejection>,
}

/// Encodes `proof` for `(digest, context)`. Fails if the proof does not
/// verify under the native verifier.
pub fn encode_proof(cfg: &VerifierConfig, proof: &Proof, digest: &[u8; 64], context: &[u8; 32]) -> Result<Vec<u8>, String> {
    encode_proof_diagnosed(cfg, proof, digest, context).map_err(|e| e.message)
}

/// [`encode_proof`], reporting where the native verifier rejected the proof.
pub fn encode_proof_diagnosed(cfg: &VerifierConfig, proof: &Proof, digest: &[u8; 64], context: &[u8; 32]) -> Result<Vec<u8>, EncodeError> {
    let malformed = |message: String| EncodeError { message, rejection: None };
    let rejected = |message: String, error: VerifyError, phase: Option<Phase>, tree: u32| EncodeError {
        message,
        rejection: phase.map(|phase| Rejection { error, phase, tree: tree as usize }),
    };
    let p = &cfg.params;
    let ov = &proof.opened_values;
    let (rand_vals, fri) = &proof.opening_proof;
    let mut sess: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    sess.init(p.config_id, digest, context).map_err(|e| malformed(format!("{e:?}")))?;

    let mut out = Vec::new();
    // Query bookkeeping, filled when the final polynomial is emitted.
    let mut sampled: Vec<u32> = Vec::new();
    let mut maps: Vec<HashMap<(u32, u32), [u8; 32]>> = Vec::new();
    let q_of = |sampled: &[u32], idx: u32| -> usize { sampled.iter().position(|&s| s == idx).expect("index sampled") };

    loop {
        // `next_request` performs pending query work (climbs, folds, the
        // final-polynomial check) and leaves the phase as it was on failure.
        let (req, need) = next_request::<HostSha256>(&mut sess.state, &sess.buf)
            .map_err(|e| rejected(format!("{e:?}"), e, sess.state.phase(), sess.state.tree))?;
        let mut item = Vec::with_capacity(need);
        match req {
            Request::Done => break,
            Request::Header => {
                item.extend_from_slice(&MAGIC);
                item.extend_from_slice(&p.config_id.to_le_bytes());
                item.extend_from_slice(&[0, 0]);
            }
            Request::TraceRoot => item.extend_from_slice(&root_bytes(&proof.commitments.trace)),
            Request::Roots => {
                item.extend_from_slice(&root_bytes(&proof.commitments.quotient_chunks));
                item.extend_from_slice(&root_bytes(proof.commitments.random.as_ref().ok_or_else(|| malformed("missing random commitment".into()))?));
                if p.ood_pow_bits > 0 {
                    push_fp(&mut item, proof.ood_pow_witness);
                }
            }
            Request::Ood => {
                // Plonky3's opening order: randomization polynomial (round 0),
                // trace at zeta and zeta_next (round 1), quotient chunks
                // (round 2); each opening's random-codeword values follow it.
                let random = ov.random.as_ref().ok_or_else(|| malformed("missing random openings".into()))?;
                let trace_next = ov.trace_next.as_ref().ok_or_else(|| malformed("missing trace_next".into()))?;
                let openings: [(&[Challenge], &[Challenge]); 3] = [
                    (random, &rand_vals[0][0][0]),
                    (&ov.trace_local, &rand_vals[1][0][0]),
                    (trace_next, &rand_vals[1][0][1]),
                ];
                let chunks = ov.quotient_chunks.iter().enumerate().map(|(c, v)| (&v[..], &rand_vals[2][c][0][..]));
                for (vals, rand) in openings.into_iter().chain(chunks) {
                    for v in vals.iter().chain(rand) {
                        push_ext(&mut item, v);
                    }
                }
                if p.batch_pow_bits > 0 {
                    push_fp(&mut item, fri.batch_pow_witness);
                }
            }
            Request::FriRoot { layer } => {
                item.extend_from_slice(&root_bytes(&fri.commit_phase_commits[layer]));
                if p.commit_pow_bits > 0 {
                    push_fp(&mut item, fri.commit_pow_witnesses[layer]);
                }
            }
            Request::FinalPoly => {
                for v in &fri.final_poly {
                    push_ext(&mut item, v);
                }
                if p.query_pow_bits > 0 {
                    push_fp(&mut item, fri.query_pow_witness);
                }
                // Replay the index sampling to map unique indices to Plonky3 query numbers.
                let mut chs = sess.state.challenger;
                let mut ch = Challenger::<HostSha256>::new(&mut chs);
                if cfg.num_layers() == 0 {
                    ch.observe(cfg.fri_seed).unwrap();
                }
                ch.observe_external_and_flush(&[&item[..fri.final_poly.len() * EXT_BYTES]]);
                if p.query_pow_bits > 0 {
                    let w = Fp::from_monty(fri.query_pow_witness.to_unique_u32()).unwrap();
                    ch.check_witness(p.query_pow_bits, w).unwrap();
                }
                sampled = (0..p.num_queries).map(|_| ch.sample_bits(cfg.shape.log_lde_height)).collect();
                let depth = cfg.shape.log_lde_height as u32;
                let leaves = unique_sorted(sampled.iter().copied());
                // Tree ids TREE_RAND, TREE_TRACE, TREE_QUOT are rounds 0, 1, 2.
                for b in [TREE_RAND, TREE_TRACE, TREE_QUOT] {
                    maps.push(sibling_map(&leaves, depth, &fri.input_openings[b].opening_proof.1.sibling_hashes).map_err(malformed)?);
                }
                for r in 0..cfg.num_layers() {
                    let shift = cfg.fri_shift(r + 1);
                    let l = unique_sorted(sampled.iter().map(|&i| i >> shift));
                    let hashes = &fri.commit_phase_openings[r].opening_proof.1.sibling_hashes;
                    maps.push(sibling_map(&l, depth - shift as u32, hashes).map_err(malformed)?);
                }
            }
            Request::Leaf { tree, index, .. } => {
                let b = tree;
                let q = q_of(&sampled, index);
                let opening = &fri.input_openings[b];
                for (m, row) in opening.opened_values[q].iter().enumerate() {
                    for v in row {
                        push_fp(&mut item, *v);
                    }
                    for v in &opening.opening_proof.0[q][m] {
                        push_fp(&mut item, *v);
                    }
                }
            }
            Request::Sibling { tree, level, index } => {
                let h = maps[tree]
                    .get(&(level, index))
                    .ok_or_else(|| malformed(format!("no sibling for tree {tree} at ({level},{index})")))?;
                item.extend_from_slice(h);
            }
            Request::FriRow { layer, index, .. } => {
                let q = q_of(&sampled, index);
                let step_ = &fri.commit_phase_openings[layer];
                for v in &step_.sibling_values[q] {
                    push_ext(&mut item, v);
                }
                for v in &step_.opening_proof.0[q][0] {
                    push_fp(&mut item, *v);
                }
            }
        }
        if item.len() != need {
            return Err(malformed(format!("{req:?}: produced {} bytes, verifier expects {need}", item.len())));
        }
        // A failed step marks the state failed but keeps its tree cursor.
        let phase = sess.state.phase();
        sess.step::<HostSha256>(&item).map_err(|e| rejected(format!("{req:?}: {e:?}"), e, phase, sess.state.tree))?;
        out.extend_from_slice(&item);
    }
    Ok(out)
}
