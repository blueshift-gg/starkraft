//! Out-of-domain AIR check: fold every constraint at `zeta` exactly like
//! Plonky3's `VerifierConstraintFolder` and compare with the recomposed
//! quotient.

use sha512_air::{ConstraintBuilder, Layout, Sha512Air};
use stark_field::{Ext, ExtW, Fp, GENERATOR};

use crate::config::{D, VerifierConfig};
use crate::error::VerifyError;
use crate::state::ZetaTables;

/// Values stored in two consecutive parts (the out-of-domain block is split
/// between the state and the item buffer; see `state::OOD_HEAD_BYTES`).
#[derive(Clone, Copy)]
pub struct Split<'a> {
    pub head: &'a [Ext],
    pub tail: &'a [Ext],
}

impl Split<'_> {
    #[inline(always)]
    pub fn get(&self, i: usize) -> &Ext {
        match self.head.get(i) {
            Some(x) => x,
            None => &self.tail[i - self.head.len()],
        }
    }
    /// Values `start..start + len`.
    pub fn sub(&self, start: usize, len: usize) -> Self {
        let h = self.head.len();
        let end = start + len;
        Split { head: &self.head[start.min(h)..end.min(h)], tail: &self.tail[start.max(h) - h..end.max(h) - h] }
    }
    pub fn len(&self) -> usize {
        self.head.len() + self.tail.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

struct Folder<'a> {
    local: &'a [Ext],
    next: Split<'a>,
    periodic: &'a [Ext],
    public: &'a [Fp],
    is_first: ExtW,
    is_last: ExtW,
    is_transition: ExtW,
    alpha: ExtW,
    /// `alpha^-1`, computed on first use.
    alpha_inv: Option<ExtW>,
    acc: ExtW,
    /// Constraints folded so far.
    count: usize,
}

fn pow_w(mut x: ExtW, mut e: usize) -> ExtW {
    let mut r = ExtW::ONE;
    while e > 0 {
        if e & 1 == 1 {
            r = r * x;
        }
        x = x.square();
        e >>= 1;
    }
    r
}


impl ConstraintBuilder for Folder<'_> {
    type Expr = ExtW;

    #[inline(always)]
    fn local(&self, col: usize) -> ExtW {
        ExtW::from_ext(&self.local[col])
    }
    #[inline(always)]
    fn next(&self, col: usize) -> ExtW {
        ExtW::from_ext(self.next.get(col))
    }
    #[inline(always)]
    fn periodic(&self, idx: usize) -> ExtW {
        ExtW::from_ext(&self.periodic[idx])
    }
    #[inline(always)]
    fn public(&self, idx: usize) -> ExtW {
        ExtW::from_base(self.public[idx].as_u32() as u64)
    }
    #[inline(always)]
    fn constant(&self, value: u32) -> ExtW {
        ExtW::from_base(value as u64 % stark_field::P as u64)
    }
    fn is_first_row(&self) -> ExtW {
        self.is_first
    }
    fn is_last_row(&self) -> ExtW {
        self.is_last
    }
    fn is_transition(&self) -> ExtW {
        self.is_transition
    }
    #[inline(always)]
    fn assert_zero(&mut self, e: ExtW) {
        self.acc = self.acc * self.alpha + e;
        self.count += 1;
    }
    #[inline(always)]
    fn scale(&self, e: ExtW, c: u32) -> ExtW {
        e.mul_base(c as u64 % stark_field::P as u64)
    }
    #[inline(always)]
    fn add_const(&self, e: ExtW, c: u32) -> ExtW {
        e.add_base(c as u64 % stark_field::P as u64)
    }
    #[inline(always)]
    fn square(&self, e: ExtW) -> ExtW {
        e.square()
    }

    /// The 32 constraints `conv_k(a, b) + r_k` fold to
    /// `acc α^32 + Σ_k α^(31−k) r_k + α^31 [(X Y − H) + fold α^32 H]` with
    /// `x_i = a_i β^i`, `y_j = b_j β^j` (`β = α^-1`), `X = Σ x`, `Y = Σ y`
    /// and `H = Σ_{i+j≥32} x_i y_j = Σ_i x_i Σ_{j≥32−i} y_j`.
    fn assert_folded_conv(&mut self, a: &[ExtW; 32], b: &[ExtW; 32], mut r: impl FnMut(&Self, usize) -> ExtW, fold: u32) {
        let beta = match self.alpha_inv {
            Some(x) => x,
            None => {
                let x = ExtW::from_ext(&self.alpha.to_ext().inverse());
                self.alpha_inv = Some(x);
                x
            }
        };
        let a32 = pow_w(self.alpha, 32);
        // j from 31 down to 1: y_j = b_j β^j, S = Σ_{j'≥j} y_j', paired with
        // x_{32−j} = a_{32−j} β^{32−j}.
        let (mut sum_x, mut sum_y, mut s, mut h) = (a[0], b[0], ExtW::ZERO, ExtW::ZERO);
        let mut pw_y = pow_w(beta, 31);
        let mut pw_x = beta;
        for j in (1..32).rev() {
            let y = b[j] * pw_y;
            sum_y = sum_y + y;
            s = s + y;
            let x = a[32 - j] * pw_x;
            sum_x = sum_x + x;
            h = h + x * s;
            pw_y = pw_y * self.alpha;
            pw_x = pw_x * beta;
        }
        let a31 = a32 * beta;
        let conv = a31 * (sum_x * sum_y - h + h * a32.mul_base(fold as u64));
        let mut racc = ExtW::ZERO;
        for k in 0..32 {
            let e = r(self, k);
            racc = racc * self.alpha + e;
        }
        self.acc = self.acc * a32 + racc + conv;
        self.count += 32;
    }

    fn bilinear_local(&self, u: &[usize], v: &[usize], k: impl Fn(usize, usize) -> u32) -> ExtW {
        // Every product is < 2^31 · 2^8 and there are at most 16 per sum,
        // so the lanes stay below 2^43 before the single reduction; the
        // asserts enforce both bounds.
        assert!(u.len() <= 16, "bilinear_local: too many terms");
        let mut uw = [[0u64; 4]; 16];
        for (dst, &c) in uw.iter_mut().zip(u) {
            let e = &self.local[c].0;
            *dst = [e[0].as_u32() as u64, e[1].as_u32() as u64, e[2].as_u32() as u64, e[3].as_u32() as u64];
        }
        let p = stark_field::P as u64;
        let mut acc = ExtW::ZERO;
        for (bi, &vc) in v.iter().enumerate() {
            let mut lanes = [0u64; 4];
            for (ai, x) in uw[..u.len()].iter().enumerate() {
                let c = k(ai, bi) as u64;
                assert!(c < 1 << 8, "bilinear_local: coefficient out of range");
                lanes[0] = lanes[0].wrapping_add(x[0].wrapping_mul(c));
                lanes[1] = lanes[1].wrapping_add(x[1].wrapping_mul(c));
                lanes[2] = lanes[2].wrapping_add(x[2].wrapping_mul(c));
                lanes[3] = lanes[3].wrapping_add(x[3].wrapping_mul(c));
            }
            let inner = ExtW([lanes[0] % p, lanes[1] % p, lanes[2] % p, lanes[3] % p]);
            acc = acc + ExtW::from_ext(&self.local[vc]) * inner;
        }
        acc
    }

    fn assert_gated(&mut self, sel: ExtW, f: impl FnOnce(&mut sha512_air::builder::Gated<'_, Self>)) {
        let (acc0, n0) = (self.acc, self.count);
        self.acc = ExtW::ZERO;
        let mut g = sha512_air::builder::Gated { inner: self, sel: None };
        f(&mut g);
        let k = self.count - n0;
        self.acc = acc0 * pow_w(self.alpha, k) + sel * self.acc;
    }

}

/// Inverts every element of `xs` in place (Montgomery's trick), using
/// `scratch` (same length) for prefix products. Errors on a zero element.
pub fn batch_inverse(xs: &mut [Ext], scratch: &mut [Ext]) -> Result<(), VerifyError> {
    let n = xs.len();
    let mut acc = Ext::ONE;
    for i in 0..n {
        if xs[i].is_zero() {
            return Err(VerifyError::ZeroDenominator);
        }
        scratch[i] = acc;
        acc *= xs[i];
    }
    let mut inv = acc.inverse();
    for i in (0..n).rev() {
        let xi = xs[i];
        xs[i] = inv * scratch[i];
        inv *= xi;
    }
    Ok(())
}

/// The `zeta`-only part of the AIR check: vanishing polynomial, selectors,
/// periodic columns and quotient-recomposition weights. Runs when `zeta` is
/// sampled (one step before the out-of-domain values arrive).
pub fn zeta_tables(cfg: &VerifierConfig, air: &Sha512Air, zeta: Ext, scratch: &mut [Ext], out: &mut ZetaTables) -> Result<(), VerifyError> {
    let log_n = cfg.shape.log_trace_height;
    let n = 1usize << log_n;
    let zeta_n = zeta.exp_power_of_2(log_n);
    let z_h = zeta_n - Ext::ONE;
    if z_h.is_zero() {
        return Err(VerifyError::OodPointInDomain);
    }
    // Selectors need 1/(zeta - 1) and 1/(zeta - w^-1): one inversion.
    let omega_inv = stark_field::INV_TWO_ADIC_GENERATORS[log_n];
    let d_first = zeta - Fp::ONE;
    let d_last = zeta - omega_inv;
    let inv = (d_first * d_last).inverse();
    out.z_h = z_h;
    out.is_first = z_h * d_last * inv;
    out.is_last = z_h * d_first * inv;

    let num_periodic = air.num_periodic_columns();
    if num_periodic > crate::state::MAX_PERIODIC {
        return Err(VerifyError::UnsupportedConfig);
    }
    let periodic = &mut out.periodic[..num_periodic];
    match air.layout {
        Layout::Narrow6 => {
            // p(zeta) = sum_j c_j zeta^j with generated monomial coefficients
            // (see `stark_prover::codegen::periodic_coefficients`).
            if scratch.len() < n || cfg.periodic.len() != num_periodic * n {
                return Err(VerifyError::UnsupportedConfig);
            }
            let pw = &mut scratch[..n];
            let mut x = Ext::ONE;
            for slot in pw.iter_mut() {
                *slot = x;
                x *= zeta;
            }
            for (o, coeffs) in periodic.iter_mut().zip(cfg.periodic.chunks_exact(n)) {
                *o = stark_field::dot_ext_words_checked(pw, coeffs).ok_or(VerifyError::UnsupportedConfig)?;
            }
        }
        Layout::KeyProof => keyed_periodic(log_n, zeta, z_h, scratch, periodic)?,
    }
    quotient_weights(cfg, zeta_n, &mut out.quot_weights)
}

/// Checks the AIR at `zeta`: folds every constraint with `alpha` over the
/// claimed trace values and compares with the recomposed quotient times
/// the vanishing polynomial. `tables` come from [`zeta_tables`].
#[allow(clippy::too_many_arguments)]
pub fn check_air_at_zeta(
    cfg: &VerifierConfig,
    air: &Sha512Air,
    local: &[Ext],
    next: Split<'_>,
    quotient_chunks: &[Ext],
    public: &[Fp],
    zeta: Ext,
    alpha: Ext,
    tables: &ZetaTables,
) -> Result<(), VerifyError> {
    // The folding fast paths divide by alpha (probability 2^-124 of zero).
    if alpha.is_zero() {
        return Err(VerifyError::ZeroDenominator);
    }
    if tables.z_h.is_zero() {
        return Err(VerifyError::OodPointInDomain);
    }
    let omega_inv = stark_field::INV_TWO_ADIC_GENERATORS[cfg.shape.log_trace_height];
    let mut folder = Folder {
        local,
        next,
        periodic: &tables.periodic[..air.num_periodic_columns()],
        public,
        is_first: ExtW::from_ext(&tables.is_first),
        is_last: ExtW::from_ext(&tables.is_last),
        is_transition: ExtW::from_ext(&(zeta - omega_inv)),
        alpha: ExtW::from_ext(&alpha),
        alpha_inv: None,
        acc: ExtW::ZERO,
        count: 0,
    };
    air.eval(&mut folder);
    let folded = folder.acc.to_ext();

    let mut quotient = Ext::ZERO;
    for (i, w) in tables.quot_weights[..cfg.chunks()].iter().enumerate() {
        let mut qi = Ext::ZERO;
        for k in 0..D {
            qi += quotient_chunks[i * D + k].mul_x_pow(k);
        }
        quotient += *w * qi;
    }
    if folded != quotient * tables.z_h {
        return Err(VerifyError::OodEvaluationMismatch);
    }
    Ok(())
}

/// Weights `zp_i(zeta)` of the quotient chunks over the chunk domains
/// `s_i H_chunk` with `s_i = g * w_Q^i`: `Q(zeta) = sum_i zp_i(zeta) Q_i(zeta)`.
fn quotient_weights(cfg: &VerifierConfig, zeta_n: Ext, out: &mut [Ext; crate::state::MAX_CHUNKS]) -> Result<(), VerifyError> {
    let num = cfg.chunks();
    if num == 0 || num > crate::state::MAX_CHUNKS {
        return Err(VerifyError::UnsupportedConfig);
    }
    let log_chunks = num.trailing_zeros() as usize;
    // Chunk domain size equals the trace height; Z_j(x) = (x / s_j)^n - 1.
    // (s_j)^n = g^n * w_Q^(j n) = g^n * w_{log_chunks}^j.
    let log_n = cfg.shape.log_trace_height;
    let g_n = GENERATOR.exp_power_of_2(log_n);
    let w_c = Fp::two_adic_generator(log_chunks);
    let mut s_pow_inv = [Fp::ZERO; crate::state::MAX_CHUNKS];
    let mut wj = Fp::ONE;
    for s in s_pow_inv.iter_mut().take(num) {
        *s = (g_n * wj).inverse();
        wj *= w_c;
    }
    // Z_j(zeta) for every chunk domain.
    let mut z_at_zeta = [Ext::ZERO; crate::state::MAX_CHUNKS];
    for j in 0..num {
        z_at_zeta[j] = zeta_n.mul_base(s_pow_inv[j]) - Ext::ONE;
    }
    // inv(Z_j(s_i)) = inv(w_c^(i-j) - 1) depends only on (i - j) mod num.
    let mut inv_diff = [Fp::ZERO; crate::state::MAX_CHUNKS];
    let mut wk = w_c;
    for k in 1..num {
        inv_diff[k] = (wk - Fp::ONE).inverse();
        wk *= w_c;
    }
    for i in 0..num {
        let mut zp = Ext::ONE;
        for j in 0..num {
            if j != i {
                let k = (i + num - j) % num;
                zp = (zp * z_at_zeta[j]).mul_base(inv_diff[k]);
            }
        }
        out[i] = zp;
    }
    Ok(())
}

/// Scratch (in extension elements) needed by [`keyed_periodic`]: the
/// denominators and the prefix products of half of them (two batch
/// inversions).
pub const KEYED_SCRATCH: usize = KEYED_POINTS + KEYED_POINTS.div_ceil(2);
const KEYED_MARKERS: usize = 6;
const KEYED_POINTS: usize = sha512_air::keyed::SHA_ROWS + KEYED_MARKERS + sha512_air::ec::PERIOD;

/// Periodic columns of the key layout at `zeta`.
///
/// Every column is either supported on the SHA rows `[0, 512)` (evaluated as
/// `sum_i v_i L_i(zeta)` over the nonzero values), a period-32 pattern
/// masked to rows `[512, n - 1)` (the period-32 interpolant minus its
/// values on the excluded rows), or a sum of single-row Lagrange polynomials.
/// `L_i(zeta) = (zeta^n - 1) / n * g_i` with `g_i = 1 / (zeta w^-i - 1)`.
fn keyed_periodic(log_n: usize, zeta: Ext, z_h: Ext, scratch: &mut [Ext], out: &mut [Ext]) -> Result<(), VerifyError> {
    use sha512_air::{ec, keyed, narrow6};
    use keyed::periodic as kp;
    let n = 1usize << log_n;
    let m = keyed::SHA_ROWS;
    let per = ec::PERIOD;
    let log_per = per.trailing_zeros() as usize;
    let markers = [ec::START, ec::ROW_SWAP, ec::ROW_END, ec::ROW_CHECK_X, ec::ROW_CHECK_Y, n - 1];
    if scratch.len() < KEYED_SCRATCH || n != keyed::HEIGHT || out.len() != kp::COUNT {
        return Err(VerifyError::UnsupportedConfig);
    }
    let (g, tmp) = scratch.split_at_mut(KEYED_POINTS);
    // g_i = 1 / (zeta w^-i - 1) for the SHA rows, the markers, and the
    // period-32 subgroup at z = zeta^(n/32).
    let omega_inv = stark_field::INV_TWO_ADIC_GENERATORS[log_n];
    let mut x = zeta;
    for d in g[..m].iter_mut() {
        *d = x - Fp::ONE;
        x = x.mul_base(omega_inv);
    }
    for (k, &r) in markers.iter().enumerate() {
        g[m + k] = zeta.mul_base(omega_inv.pow(r as u64)) - Fp::ONE;
    }
    let z32 = zeta.exp_power_of_2(log_n - log_per);
    let w32_inv = stark_field::INV_TWO_ADIC_GENERATORS[log_per];
    let mut x = z32;
    for d in g[m + KEYED_MARKERS..].iter_mut() {
        *d = x - Fp::ONE;
        x = x.mul_base(w32_inv);
    }
    // Two batch inversions (one more field inversion) halve the scratch.
    let half = KEYED_POINTS.div_ceil(2);
    let (g_lo, g_hi) = g.split_at_mut(half);
    batch_inverse(g_lo, &mut tmp[..half])?;
    batch_inverse(g_hi, &mut tmp[..KEYED_POINTS - half])?;
    let c = z_h.mul_base(Fp::from_u32(n as u32).inverse());
    let c32 = z_h.mul_base(Fp::from_u32(per as u32).inverse());
    let (g_sha, rest) = g.split_at(m);
    let (g_mark, g32) = rest.split_at(KEYED_MARKERS);

    for o in out.iter_mut() {
        *o = Ext::ZERO;
    }
    // SHA rows (accumulated on g, scaled by c at the end).
    let mut row = 0;
    let mut t = 0;
    while row < m {
        for k in 0..narrow6::ROWS_PER_ROUND {
            if row >= m {
                break;
            }
            let l = g_sha[row];
            let vals = narrow6::periodic_row(t, k, row);
            for (col, &v) in vals.iter().enumerate() {
                match v {
                    0 => {}
                    1 => out[kp::SHA + col] += l,
                    _ => out[kp::SHA + col] += l.mul_base(Fp::from_u32(v)),
                }
            }
            out[kp::SHA_ALL] += l;
            if row >= ec::HANDOFF {
                out[kp::HCOPY] += l;
            }
            row += 1;
        }
        t += 1;
    }
    out[kp::SHA_TR] = out[kp::SHA_ALL] - g_sha[m - 1];
    out[kp::HANDOFF] = g_sha[ec::HANDOFF];
    for o in out[..kp::EC].iter_mut() {
        *o = *o * c;
    }
    // Period-32 columns masked to [512, n - 1): the interpolant minus its
    // values on the SHA rows and on row n - 1 (phase 31).
    let mut s_j = [Ext::ZERO; ec::PERIOD];
    for (i, l) in g_sha.iter().enumerate() {
        s_j[i % per] += *l;
    }
    s_j[per - 1] += g_mark[KEYED_MARKERS - 1];
    let mut basis = [Ext::ZERO; ec::PERIOD];
    for j in 0..per {
        basis[j] = g32[j] * c32 - s_j[j] * c;
    }
    for col in 0..ec::periodic::COUNT {
        let mut acc = Ext::ZERO;
        match ec::marker_rows(col) {
            Some(rows) => {
                for r in rows {
                    let k = markers.iter().position(|x| x == r).ok_or(VerifyError::UnsupportedConfig)?;
                    acc += g_mark[k];
                }
                acc = acc * c;
            }
            None => {
                for (j, b) in basis.iter().enumerate() {
                    match ec::pattern(col, j) {
                        0 => {}
                        1 => acc += *b,
                        v => acc += b.mul_base(Fp::from_u32(v)),
                    }
                }
            }
        }
        out[kp::EC + col] = acc;
    }
    Ok(())
}

#[cfg(test)]
#[path = "recombination_tests.rs"]
mod recombination_tests;
