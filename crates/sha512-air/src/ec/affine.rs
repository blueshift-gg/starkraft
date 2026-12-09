//! Minimal arithmetic mod `q = 2^255 − 19` for validating a public key's
//! affine coordinates (on-chain, once per session).

type Fe = [u64; 4];

const Q: Fe = [0xffff_ffff_ffff_ffed, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff];
/// `d = −121665 / 121666 mod q`.
const D: Fe = [0x75eb_4dca_1359_78a3, 0x0070_0a4d_4141_d8ab, 0x8cc7_4079_7779_e898, 0x5203_6cee_2b6f_fe73];

fn from_bytes(b: &[u8; 32]) -> Fe {
    core::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

fn lt_q(x: &Fe) -> bool {
    for i in (0..4).rev() {
        if x[i] != Q[i] {
            return x[i] < Q[i];
        }
    }
    false
}

/// `x mod q` for `x < 2^256`.
fn reduce(mut x: Fe) -> Fe {
    while !lt_q(&x) {
        let mut borrow = 0u128;
        for i in 0..4 {
            let d = (x[i] as u128).wrapping_sub(Q[i] as u128 + borrow);
            x[i] = d as u64;
            borrow = (d >> 127) & 1;
        }
    }
    x
}

/// Adds `38 * hi` (`hi < 2^64`-ish) into a 4-limb value; returns the new value
/// with any overflow folded again.
fn fold(lo: [u64; 4], hi: u128) -> Fe {
    let mut out = lo;
    let mut carry = hi * 38;
    for limb in out.iter_mut() {
        let s = *limb as u128 + (carry & 0xffff_ffff_ffff_ffff);
        *limb = s as u64;
        carry = (carry >> 64) + (s >> 64);
    }
    if carry != 0 { fold(out, carry) } else { out }
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0u128; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let p = a[i] as u128 * b[j] as u128 + t[i + j] + carry;
            t[i + j] = p & 0xffff_ffff_ffff_ffff;
            carry = p >> 64;
        }
        t[i + 4] += carry;
    }
    // t = lo + 2^256 hi, 2^256 ≡ 38.
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = t[i] + 38 * t[i + 4] + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    fold(out, carry)
}

fn add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = a[i] as u128 + b[i] as u128 + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    fold(out, carry)
}

/// Whether `(x, y)` (canonical little-endian, both `< q`) is a point of
/// edwards25519.
pub fn is_on_curve(x: &[u8; 32], y: &[u8; 32]) -> bool {
    let (xf, yf) = (from_bytes(x), from_bytes(y));
    if !lt_q(&xf) || !lt_q(&yf) {
        return false;
    }
    // −x² + y² = 1 + d x² y²  ⇔  y² = 1 + x² + d x² y².
    let x2 = mul(&xf, &xf);
    let y2 = mul(&yf, &yf);
    let rhs = add(&add(&[1, 0, 0, 0], &x2), &mul(&D, &mul(&x2, &y2)));
    reduce(y2) == reduce(rhs)
}

/// The compressed encoding of an affine point (`y` with `x`'s parity as the
/// top bit).
pub fn compress(x: &[u8; 32], y: &[u8; 32]) -> [u8; 32] {
    let mut enc = *y;
    enc[31] |= (x[0] & 1) << 7;
    enc
}

/// Whether `(x, y)` (canonical little-endian) is a point of edwards25519 and
/// `y` matches the compressed key `pk` with `x`'s parity as the sign bit.
pub fn is_affine_of(pk: &[u8; 32], x: &[u8; 32], y: &[u8; 32]) -> bool {
    let mut enc = *y;
    if enc[31] & 0x80 != 0 {
        return false;
    }
    enc[31] |= (x[0] & 1) << 7;
    if enc != *pk {
        return false;
    }
    let (xf, yf) = (from_bytes(x), from_bytes(y));
    if !lt_q(&xf) || !lt_q(&yf) {
        return false;
    }
    // −x² + y² = 1 + d x² y²  ⇔  y² = 1 + x² + d x² y².
    let x2 = mul(&xf, &xf);
    let y2 = mul(&yf, &yf);
    let rhs = add(&add(&[1, 0, 0, 0], &x2), &mul(&D, &mul(&x2, &y2)));
    reduce(y2) == reduce(rhs)
}
