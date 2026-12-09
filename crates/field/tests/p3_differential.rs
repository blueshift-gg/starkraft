//! Differential tests against Plonky3's BabyBear and quartic extension.

use p3_baby_bear::BabyBear;
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use rand::{RngExt, SeedableRng, rngs::SmallRng};
use stark_field::{Ext, Fp, dot_ext_base};

type P3Ext = BinomialExtensionField<BabyBear, 4>;

fn to_p3(x: Fp) -> BabyBear {
    BabyBear::from_u32(x.as_u32())
}

fn ext_to_p3(x: Ext) -> P3Ext {
    P3Ext::from_basis_coefficients_fn(|i| to_p3(x.0[i]))
}

fn rand_fp(rng: &mut SmallRng) -> Fp {
    Fp::from_u32(rng.random::<u32>())
}

fn rand_ext(rng: &mut SmallRng) -> Ext {
    Ext([rand_fp(rng), rand_fp(rng), rand_fp(rng), rand_fp(rng)])
}

#[test]
fn base_ops_match() {
    let mut rng = SmallRng::seed_from_u64(1);
    for _ in 0..10_000 {
        let a = rand_fp(&mut rng);
        let b = rand_fp(&mut rng);
        assert_eq!(to_p3(a + b), to_p3(a) + to_p3(b));
        assert_eq!(to_p3(a - b), to_p3(a) - to_p3(b));
        assert_eq!(to_p3(a * b), to_p3(a) * to_p3(b));
        assert_eq!(to_p3(a.inverse()), to_p3(a).try_inverse().unwrap_or(BabyBear::ZERO));
        // Montgomery form matches Plonky3's internal (hashed) representation.
        assert_eq!(a.to_monty(), to_p3(a).to_unique_u32());
    }
}

#[test]
fn generators_match() {
    for bits in 0..=27 {
        assert_eq!(to_p3(Fp::two_adic_generator(bits)), BabyBear::two_adic_generator(bits));
    }
    assert_eq!(to_p3(stark_field::GENERATOR), BabyBear::GENERATOR);
}

#[test]
fn ext_ops_match() {
    let mut rng = SmallRng::seed_from_u64(2);
    for _ in 0..10_000 {
        let a = rand_ext(&mut rng);
        let b = rand_ext(&mut rng);
        let c = rand_fp(&mut rng);
        assert_eq!(ext_to_p3(a + b), ext_to_p3(a) + ext_to_p3(b));
        assert_eq!(ext_to_p3(a - b), ext_to_p3(a) - ext_to_p3(b));
        assert_eq!(ext_to_p3(a * b), ext_to_p3(a) * ext_to_p3(b));
        assert_eq!(ext_to_p3(a.square()), ext_to_p3(a).square());
        assert_eq!(ext_to_p3(a * c), ext_to_p3(a) * to_p3(c));
        assert_eq!(ext_to_p3(a.inverse()), ext_to_p3(a).inverse());
        assert_eq!(ext_to_p3(a.halve()), ext_to_p3(a).halve());
    }
}

#[test]
fn ext_square_extremes() {
    let m = Fp::new_canonical(stark_field::P - 1).unwrap();
    for x in [Ext([m; 4]), Ext([Fp::ZERO, m, Fp::ZERO, m]), Ext([m, Fp::ZERO, m, Fp::ZERO])] {
        assert_eq!(ext_to_p3(x.square()), ext_to_p3(x).square());
        assert_eq!(ext_to_p3(x * x), ext_to_p3(x).square());
    }
}

#[test]
fn dot_product_matches() {
    let mut rng = SmallRng::seed_from_u64(3);
    for n in [0usize, 1, 2, 3, 4, 7, 100, 641] {
        let cs: Vec<Ext> = (0..n).map(|_| rand_ext(&mut rng)).collect();
        let xs: Vec<Fp> = (0..n).map(|_| rand_fp(&mut rng)).collect();
        let expect = cs.iter().zip(&xs).fold(P3Ext::ZERO, |acc, (c, x)| acc + ext_to_p3(*c) * to_p3(*x));
        assert_eq!(ext_to_p3(dot_ext_base(&cs, &xs)), expect);
    }
}

#[test]
fn base_helpers_match() {
    let mut rng = SmallRng::seed_from_u64(4);
    assert_eq!(to_p3(Fp::NEG_ONE), -BabyBear::ONE);
    assert_eq!(to_p3(Fp::TWO), BabyBear::TWO);
    assert!(Fp::ZERO.is_zero() && !Fp::ONE.is_zero() && !Fp::NEG_ONE.is_zero());
    assert_eq!(format!("{:?} {}", Fp::from_u32(12345), Fp::NEG_ONE), format!("12345 {}", stark_field::P - 1));
    for _ in 0..1_000 {
        let (a, b) = (rand_fp(&mut rng), rand_fp(&mut rng));
        assert_eq!(to_p3(-a), -to_p3(a));
        assert_eq!(to_p3(a.halve()), to_p3(a).halve());
        assert_eq!(to_p3(a.double()), to_p3(a).double());
        let e = rng.random::<u64>() >> rng.random_range(0..64);
        assert_eq!(to_p3(a.pow(e)), to_p3(a).exp_u64(e));
        let (mut x, mut y, mut z) = (a, a, a);
        x += b;
        y -= b;
        z *= b;
        assert_eq!((x, y, z), (a + b, a - b, a * b));
        assert_eq!(Fp::from_monty(a.to_monty()), Some(a));
    }
}

#[test]
fn reverse_bits_len_matches_naive() {
    use stark_field::reverse_bits_len;
    let naive = |x: usize, bits: usize| (0..bits).fold(0usize, |r, i| r | (((x >> i) & 1) << (bits - 1 - i)));
    let mut rng = SmallRng::seed_from_u64(5);
    for bits in 0..=27 {
        for _ in 0..50 {
            let x = rng.random::<u32>() as usize & ((1usize << bits) - 1);
            assert_eq!(reverse_bits_len(x, bits), naive(x, bits), "{x} {bits}");
        }
    }
    assert_eq!(reverse_bits_len(1, 3), 4);
    assert_eq!(reverse_bits_len(6, 3), 3);
    assert_eq!(reverse_bits_len(5, 0), 0);
}

#[test]
fn ext_helpers_match() {
    let mut rng = SmallRng::seed_from_u64(6);
    let x = P3Ext::from_basis_coefficients_fn(|i| if i == 1 { BabyBear::ONE } else { BabyBear::ZERO });
    assert!(Ext::ZERO.is_zero() && !Ext::ONE.is_zero());
    for k in 0..4 {
        let mut e = Ext::ZERO;
        e.0[k] = Fp::ONE;
        assert!(!e.is_zero());
    }
    assert_eq!(format!("{:?}", Ext([Fp::ONE, Fp::TWO, Fp::ZERO, Fp::NEG_ONE])), format!("[1, 2, 0, {}]", stark_field::P - 1));
    for _ in 0..1_000 {
        let (a, b, c) = (rand_ext(&mut rng), rand_ext(&mut rng), rand_fp(&mut rng));
        let pa = ext_to_p3(a);
        assert_eq!(ext_to_p3(-a), -pa);
        assert_eq!(ext_to_p3(a.double()), pa.double());
        assert_eq!(ext_to_p3(a.add_base(c)), pa + to_p3(c));
        assert_eq!(ext_to_p3(a + c), pa + to_p3(c));
        assert_eq!(ext_to_p3(a - c), pa - to_p3(c));
        assert_eq!(ext_to_p3(Ext::from_base(c)), P3Ext::from(to_p3(c)));
        assert_eq!(Ext::from(c), Ext::from_base(c));
        for k in 0..4 {
            assert_eq!(ext_to_p3(a.mul_x_pow(k)), pa * x.exp_u64(k as u64), "X^{k}");
        }
        let e = rng.random::<u64>() >> rng.random_range(0..64);
        assert_eq!(ext_to_p3(a.pow(e)), pa.exp_u64(e));
        let k = rng.random_range(0..30);
        assert_eq!(ext_to_p3(a.exp_power_of_2(k)), pa.exp_power_of_2(k));
        let (mut s, mut d, mut m) = (a, a, a);
        s += b;
        d -= b;
        m *= b;
        assert_eq!((s, d, m), (a + b, a - b, a * b));
        // Wire encoding: Plonky3's Montgomery words, little-endian.
        let mut bytes = [0u8; 16];
        a.to_monty_bytes(&mut bytes);
        for i in 0..4 {
            assert_eq!(u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()), <P3Ext as BasedVectorSpace<BabyBear>>::as_basis_coefficients_slice(&pa)[i].to_unique_u32());
        }
        assert_eq!(Ext::from_monty_bytes(&bytes), Some(a));
    }
    // Any non-canonical word makes the decoding fail.
    let mut bytes = [0u8; 16];
    Ext::ONE.to_monty_bytes(&mut bytes);
    for i in 0..4 {
        let mut b = bytes;
        b[4 * i..4 * i + 4].copy_from_slice(&stark_field::P.to_le_bytes());
        assert_eq!(Ext::from_monty_bytes(&b), None);
    }
    assert_eq!(Ext::ZERO.inverse(), Ext::ZERO);
}

/// `ExtW` lanes stay reduced (`< p`) through every operation, so
/// `to_ext_reduced` (which does not reduce) is exact.
#[test]
fn wide_ops_stay_reduced() {
    use stark_field::ExtW;
    let mut rng = SmallRng::seed_from_u64(7);
    let m = Fp::NEG_ONE;
    let mut xs: Vec<Ext> = (0..200).map(|_| rand_ext(&mut rng)).collect();
    xs.extend([Ext([m; 4]), Ext::ZERO, Ext([m, Fp::ZERO, m, Fp::ONE])]);
    let reduced = |w: ExtW| {
        assert!(w.0.iter().all(|&l| l < stark_field::P as u64), "{w:?}");
        assert_eq!(w.to_ext_reduced(), w.to_ext());
        w.to_ext_reduced()
    };
    for (i, &a) in xs.iter().enumerate() {
        let b = xs[(i * 7 + 3) % xs.len()];
        let (wa, wb) = (ExtW::from_ext(&a), ExtW::from_ext(&b));
        let c = if i % 2 == 0 { m } else { rand_fp(&mut rng) };
        assert_eq!(reduced(wa * wb), a * b);
        assert_eq!(reduced(wa + wb), a + b);
        assert_eq!(reduced(wa - wb), a - b);
        assert_eq!(reduced(wa.square()), a.square());
        assert_eq!(reduced(wa.mul_base(c.as_u32() as u64)), a.mul_base(c));
        assert_eq!(reduced(wa.add_base(c.as_u32() as u64)), a.add_base(c));
        assert_eq!(reduced(ExtW::from_base(c.as_u32() as u64)), Ext::from_base(c));
    }
    assert_eq!(ExtW::ONE.to_ext_reduced(), Ext::ONE);
}

#[test]
fn canonical_word_checks() {
    use stark_field::{P, all_canonical, dot_ext_words_checked};
    assert!(all_canonical(&[]));
    assert!(all_canonical(&[0, 1, P - 1]));
    for bad in [P, P + 1, u32::MAX] {
        for i in 0..3 {
            let mut w = [0, 1, P - 1];
            w[i] = bad;
            assert!(!all_canonical(&w));
        }
    }
    // A non-canonical word in the tail (after the groups of four) as well.
    let coeffs = [Ext::ONE; 7];
    for n in 1..=7 {
        for i in 0..n {
            let mut w = [P - 1; 7];
            w[i] = P;
            assert_eq!(dot_ext_words_checked(&coeffs[..n], &w[..n]), None, "n {n} at {i}");
        }
        let w = [P - 1; 7];
        assert_eq!(dot_ext_words_checked(&coeffs[..n], &w[..n]), Some(Ext::from_base(Fp::NEG_ONE * Fp::from_u32(n as u32))));
    }
}
