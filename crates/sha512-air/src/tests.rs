extern crate std;

use alloc::vec::Vec;

use rand::{RngExt, SeedableRng, rngs::SmallRng};
use sha2::{Digest, Sha512};

use crate::air::Sha512Air;
use crate::check::{check_constraints, constraint_count};
use crate::narrow6::{FINAL_ROW, cols};
use crate::trace::{generate_trace, statement_for};
use crate::words::sha512_32;

fn reference(preimage: &[u8; 32]) -> [u8; 64] {
    Sha512::digest(preimage).into()
}

fn edge_preimages() -> Vec<[u8; 32]> {
    let mut v = alloc::vec![[0u8; 32], [0xffu8; 32], core::array::from_fn(|i| i as u8)];
    // Endianness edge cases: a single set byte in each position.
    for i in 0..32 {
        let mut p = [0u8; 32];
        p[i] = 0x80;
        v.push(p);
        let mut q = [0u8; 32];
        q[i] = 0x01;
        v.push(q);
    }
    v
}

#[test]
fn sha512_matches_reference() {
    let mut rng = SmallRng::seed_from_u64(7);
    let mut inputs = edge_preimages();
    for _ in 0..200 {
        inputs.push(rng.random());
    }
    for p in &inputs {
        assert_eq!(sha512_32(p), reference(p));
        // Single-bit and single-byte mutations change the digest consistently.
        let mut m = *p;
        m[rng.random_range(0..32)] ^= 1 << rng.random_range(0..8);
        assert_eq!(sha512_32(&m), reference(&m));
        assert_ne!(sha512_32(&m), sha512_32(p));
        let mut m = *p;
        let i = rng.random_range(0..32);
        m[i] = m[i].wrapping_add(rng.random_range(1..=255));
        assert_eq!(sha512_32(&m), reference(&m));
    }
}

fn air() -> Sha512Air {
    Sha512Air::default()
}

#[test]
fn valid_traces_satisfy_all_constraints() {
    let air = air();
    let mut rng = SmallRng::seed_from_u64(41);
    let mut inputs = edge_preimages();
    for _ in 0..6 {
        inputs.push(rng.random());
    }
    for p in &inputs {
        let t = generate_trace(&air, p);
        assert_eq!(t.height(), 512);
        let (digest, pv) = statement_for(&air, p, &[6u8; 32]);
        assert_eq!(digest, reference(p));
        let f = check_constraints(&air, &t, &pv);
        assert!(f.is_empty(), "{:?}", &f[..f.len().min(5)]);
    }
    std::println!("narrow6 width {} constraints {}", air.width(), constraint_count(&air));
}

#[test]
fn mutations_are_rejected() {
    let air = air();
    let p: [u8; 32] = core::array::from_fn(|i| (i * 23 + 7) as u8);
    let (_, pv) = statement_for(&air, &p, &[0u8; 32]);
    let base = generate_trace(&air, &p);
    let r = |t: usize, k: usize| 6 * t + k;
    let cases: &[(&str, usize, usize)] = &[
        ("IV a limb", 0, cols::st(0, 1)),
        ("IV h limb", 0, cols::st(7, 2)),
        ("a lo bit", r(17, 0), cols::S0 + 20),
        ("a hi bit", r(17, 1), cols::S0 + 31),
        ("b lo bit", r(17, 0), cols::S1 + 3),
        ("c hi bit", r(17, 1), cols::S2 + 9),
        ("e lo bit", r(30, 2), cols::S0 + 0),
        ("f hi bit", r(30, 3), cols::S1 + 17),
        ("g lo bit", r(44, 2), cols::S2 + 31),
        ("W[t-1] lo bit", r(30, 4), cols::S0 + 5),
        ("W[t-14] hi bit", r(30, 5), cols::S1 + 28),
        ("zero slot k4", r(30, 4), cols::S2 + 1),
        ("zero slot k5", r(30, 5), cols::S2 + 30),
        ("Q", r(20, 1), cols::Q + 1),
        ("Q copy", r(20, 5), cols::Q + 0),
        ("T", r(20, 3), cols::T + 2),
        ("T copy", r(20, 5), cols::T + 1),
        ("state within round", r(50, 3), cols::st(3, 0)),
        ("state d", r(50, 0), cols::st(3, 1)),
        ("ring within round", r(40, 2), cols::ring(0, 1)),
        ("ring after shift", r(40, 5), cols::ring(9, 0)),
        ("message word W0", 0, cols::ring(0, 0)),
        ("padding word W4", r(4, 0), cols::ring(0, 2)),
        ("padding word W15", r(15, 0), cols::ring(0, 0)),
        ("schedule word", r(40, 0), cols::ring(0, 1)),
        ("round carry a", r(12, 5), cols::CA + 4),
        ("round carry e", r(12, 5), cols::CE + 0),
        ("schedule carry", r(30, 4), cols::WC + 1),
        ("feed-forward carry", FINAL_ROW, cols::ff(0, 1)),
        ("feed-forward carry in Q", FINAL_ROW, cols::ff(6, 1)),
        ("final state", FINAL_ROW, cols::st(0, 0)),
    ];
    for &(name, row, col) in cases {
        let mut t = base.clone();
        let v = &mut t.row_mut(row)[col];
        *v = if *v == 0 { 1 } else { *v - 1 };
        assert!(!check_constraints(&air, &t, &pv).is_empty(), "mutation not caught: {name}");
    }
    let mut bad = pv.clone();
    bad[4] ^= 1;
    assert!(!check_constraints(&air, &base, &bad).is_empty(), "wrong digest accepted");
}

#[test]
fn maximum_carry_propagation() {
    // All-ones words maximize limb sums in the round additions.
    let air = air();
    let p = [0xffu8; 32];
    let t = generate_trace(&air, &p);
    let (_, pv) = statement_for(&air, &p, &[0xab; 32]);
    assert!(check_constraints(&air, &t, &pv).is_empty());
}

mod keyed_layout {
    use super::*;
    use crate::air::Layout;
    use crate::{ec, keyed};
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};

    fn key_air() -> Sha512Air {
        Sha512Air::new(Layout::KeyProof)
    }

    fn compressed_pubkey(seed: &[u8; 32]) -> [u8; 32] {
        let h = reference(seed);
        let mut s = [0u8; 32];
        s.copy_from_slice(&h[..32]);
        s[0] &= 248;
        s[31] &= 127;
        s[31] |= 64;
        (ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(s)).compress().to_bytes()
    }

    fn encode(statement: &[u8; 64]) -> [u8; 32] {
        let mut y: [u8; 32] = statement[32..].try_into().unwrap();
        y[31] |= (statement[0] & 1) << 7;
        y
    }

    #[test]
    fn statement_is_the_ed25519_public_key() {
        let mut rng = SmallRng::seed_from_u64(5);
        let mut seeds = edge_preimages();
        for _ in 0..20 {
            seeds.push(rng.random());
        }
        for seed in &seeds {
            let st = keyed::trace::statement(seed);
            assert_eq!(encode(&st), compressed_pubkey(seed));
            let (x, y) = (st[..32].try_into().unwrap(), st[32..].try_into().unwrap());
            assert!(ec::affine::is_affine_of(&compressed_pubkey(seed), &x, &y));
        }
    }

    #[test]
    fn valid_traces_satisfy_all_constraints() {
        let air = key_air();
        let mut rng = SmallRng::seed_from_u64(11);
        for seed in [[0u8; 32], [0xff; 32], rng.random()] {
            let trace = generate_trace(&air, &seed);
            assert_eq!(trace.width, air.width());
            assert_eq!(trace.height(), air.trace_height());
            let (_, public) = statement_for(&air, &seed, &[3u8; 32]);
            let bad = check_constraints(&air, &trace, &public);
            assert!(bad.is_empty(), "{} violations, first {:?}", bad.len(), &bad[..bad.len().min(8)]);
        }
    }

    #[test]
    fn wrong_statement_rejected() {
        let air = key_air();
        let seed = [9u8; 32];
        let trace = generate_trace(&air, &seed);
        let (st, public) = statement_for(&air, &seed, &[0u8; 32]);
        // Another key's coordinates.
        let other = keyed::trace::statement(&[10u8; 32]);
        let (_, wrong) = statement_for(&air, &[10u8; 32], &[0u8; 32]);
        assert_ne!(st, other);
        assert!(!check_constraints(&air, &trace, &wrong).is_empty());
        for i in [0usize, 31, 32, 63] {
            let mut p = public.clone();
            p[i] ^= 1;
            assert!(!check_constraints(&air, &trace, &p).is_empty(), "byte {i}");
        }
    }

    #[test]
    fn random_mutations_rejected() {
        let air = key_air();
        let seed = [42u8; 32];
        let trace = generate_trace(&air, &seed);
        let (_, public) = statement_for(&air, &seed, &[0u8; 32]);
        let mut rng = SmallRng::seed_from_u64(99);
        let (mut rejected, total) = (0, 200);
        for _ in 0..total {
            let mut m = trace.clone();
            let r = rng.random_range(0..ec::START + ec::PERIOD * ec::ITERS);
            let c = rng.random_range(0..air.width());
            let v = &mut m.row_mut(r)[c];
            *v = (*v + 1) % crate::P;
            if !check_constraints(&air, &m, &public).is_empty() {
                rejected += 1;
            }
        }
        // Unused cells (spare digit columns, unused SHA-row columns) may
        // change freely; everything else is pinned.
        assert!(rejected * 10 >= total * 7, "only {rejected}/{total} rejected");
    }

    /// Tampering with a whole iteration's scalar bits (and their one-hot
    /// encodings, consistently) is caught by the lane registers.
    #[test]
    fn tampered_iteration_bits_rejected() {
        let air = key_air();
        let seed = [77u8; 32];
        let trace = generate_trace(&air, &seed);
        let (_, public) = statement_for(&air, &seed, &[0u8; 32]);
        let mut m = trace.clone();
        let it = 5;
        for r in ec::START + ec::PERIOD * it..ec::START + ec::PERIOD * (it + 1) {
            let row = m.row_mut(r);
            let bit = ec::cols::BITS + 2;
            row[bit] ^= 1;
            let idx: usize = (0..6).map(|t| (row[ec::cols::BITS + t] as usize) << t).sum();
            let oh = |v: usize| -> [u32; 4] { core::array::from_fn(|x| (x == v) as u32) };
            let (o0, o1, o2) = (oh(idx & 3), oh((idx >> 2) & 3), oh(idx >> 4));
            for v in 0..4 {
                row[ec::cols::OH0 + v] = o0[v];
                row[ec::cols::OH1 + v] = o1[v];
                row[ec::cols::OH2 + v] = o2[v];
            }
            for v in 0..16 {
                row[ec::cols::OH01 + v] = o0[v % 4] * o1[v / 4];
            }
        }
        assert!(!check_constraints(&air, &m, &public).is_empty());
    }

    #[test]
    fn print_constraint_count() {
        std::println!("key-proof constraints: {}", constraint_count(&key_air()));
    }
}

mod op_counts {
    use core::cell::Cell;
    use core::ops::{Add, Mul, Sub};

    use crate::builder::ConstraintBuilder;

    extern crate std;
    std::thread_local! {
        static C: Cell<[u64; 4]> = const { Cell::new([0; 4]) };
    }
    fn bump(i: usize) {
        C.with(|c| {
            let mut v = c.get();
            v[i] += 1;
            c.set(v)
        });
    }
    #[derive(Clone)]
    struct E;
    impl Add for E {
        type Output = E;
        fn add(self, _: E) -> E {
            bump(0);
            E
        }
    }
    impl Sub for E {
        type Output = E;
        fn sub(self, _: E) -> E {
            bump(0);
            E
        }
    }
    impl Mul for E {
        type Output = E;
        fn mul(self, _: E) -> E {
            bump(1);
            E
        }
    }
    struct Cnt;
    impl ConstraintBuilder for Cnt {
        type Expr = E;
        fn local(&self, _: usize) -> E { E }
        fn next(&self, _: usize) -> E { E }
        fn periodic(&self, _: usize) -> E { E }
        fn public(&self, _: usize) -> E { E }
        fn constant(&self, _: u32) -> E { E }
        fn is_first_row(&self) -> E { E }
        fn is_last_row(&self) -> E { E }
        fn is_transition(&self) -> E { E }
        fn assert_zero(&mut self, _: E) { bump(3) }
        fn scale(&self, _: E, _: u32) -> E { bump(2); E }
        fn add_const(&self, _: E, _: u32) -> E { bump(0); E }
    }
    fn measure(f: impl FnOnce(&mut Cnt)) -> [u64; 4] {
        C.with(|c| c.set([0; 4]));
        f(&mut Cnt);
        C.with(|c| c.get())
    }

    #[test]
    fn print_op_counts() {
        let names = ["add/sub", "mul", "scale", "constraints"];
        let all = measure(|b| crate::keyed::eval(b));
        let sha = measure(|b| crate::narrow6::eval_keyed(b, crate::narrow6::Keyed { tr: E, gate: E, dg: 0 }));
        let ec = measure(|b| crate::ec::eval(b, 0, 0, 32));
        for (n, (a, (s, e))) in names.iter().zip(all.iter().zip(sha.iter().zip(ec.iter()))) {
            std::println!("{n:<12} total {a:>7}  sha {s:>7}  ec {e:>7}");
        }
    }
}

mod next_usage {
    extern crate std;
    use core::cell::RefCell;
    use std::collections::BTreeSet;

    use crate::builder::ConstraintBuilder;
    use crate::check::M;

    struct Rec(RefCell<BTreeSet<usize>>);
    impl ConstraintBuilder for Rec {
        type Expr = M;
        fn local(&self, _: usize) -> M { M(1) }
        fn next(&self, c: usize) -> M { self.0.borrow_mut().insert(c); M(1) }
        fn periodic(&self, _: usize) -> M { M(1) }
        fn public(&self, _: usize) -> M { M(1) }
        fn constant(&self, v: u32) -> M { M(v % crate::P) }
        fn is_first_row(&self) -> M { M(1) }
        fn is_last_row(&self) -> M { M(1) }
        fn is_transition(&self) -> M { M(1) }
        fn assert_zero(&mut self, _: M) {}
    }

    #[test]
    fn print_next_columns() {
        for air in [crate::Sha512Air::new(crate::Layout::Narrow6), crate::Sha512Air::new(crate::Layout::KeyProof)] {
            let mut r = Rec(RefCell::new(BTreeSet::new()));
            air.eval(&mut r);
            std::println!("{:?}: {} of {} columns read on the next row", air.layout, r.0.borrow().len(), air.width());
        }
    }
}
