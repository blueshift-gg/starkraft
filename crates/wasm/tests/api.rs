//! The JavaScript API's operations on the host: bundles match the CLI's,
//! the verifier fixtures verify, key statements round-trip. (The WASM build
//! itself is tested from Node: `sdk/wasm/test`.)

use stark_solver::bundle::Bundle;
use starkraft_wasm::api;

const FIXTURES: [&[u8]; 2] = [
    include_bytes!("../../verifier/tests/fixtures/key.bin"),
    include_bytes!("../../verifier/tests/fixtures/preimage.bin"),
];

fn parse(b: &[u8]) -> (u16, &[u8], &[u8], &[u8]) {
    (u16::from_le_bytes([b[0], b[1]]), &b[4..68], &b[68..100], &b[100..])
}

#[test]
fn fixtures_verify_and_bundles_match_the_cli() {
    for f in FIXTURES {
        let (id, st, ctx, wire) = parse(f);
        api::verify(id, st, ctx, wire).unwrap();
        api::verify_upstream(id, st, ctx, wire).unwrap();
        let mut bad = wire.to_vec();
        bad[wire.len() / 2] ^= 1;
        assert!(api::verify(id, st, ctx, &bad).is_err());
        assert!(api::verify_upstream(id, st, ctx, &bad).is_err());

        let cli = Bundle { digest: st.try_into().unwrap(), context: ctx.try_into().unwrap(), wire: wire.to_vec() };
        let ours = api::encode_bundle(&cli.digest, &cli.context, wire);
        assert_eq!(ours, cli.to_bytes());
        let d = api::decode_bundle(&ours).unwrap();
        assert_eq!(d.config_id, id);
        assert_eq!(cli.config_id().unwrap(), id);
        assert_eq!((&d.statement[..], &d.context[..], &d.wire[..]), (st, ctx, wire));
        assert_eq!(d.bundle(), ours);
    }
}

#[test]
fn key_statements_round_trip() {
    let (id, st, ..) = parse(FIXTURES[0]);
    assert_eq!(id, api::KEY_CONFIG);
    let pk = api::statement_public_key(st).unwrap();
    assert_eq!(&api::key_statement(&pk).unwrap()[..], st);
    assert_eq!(api::public_key_from_seed(&[0x3d; 32]).unwrap(), pk);
    for i in 0u8..64 {
        let pk = api::public_key_from_seed(&[i.wrapping_mul(37); 32]).unwrap();
        let st = api::key_statement(&pk).unwrap();
        assert_eq!(api::statement_public_key(&st).unwrap(), pk);
        // The other sign: the negated point, or no point at all (x = 0).
        let mut neg = pk;
        neg[31] ^= 0x80;
        if let Ok(s) = api::key_statement(&neg) {
            assert_eq!(s[32..], st[32..]);
            assert_ne!(s[..32], st[..32]);
        }
    }
    // y >= q, and y = 2 (x² = 3/(4d + 1) is not a square).
    let mut big = [0xff; 32];
    big[31] = 0x7f;
    assert!(api::key_statement(&big).is_err());
    let mut two = [0u8; 32];
    two[0] = 2;
    assert!(api::key_statement(&two).is_err());
    // y = 1 is the identity (x = 0); "−0" is non-canonical.
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(api::key_statement(&one).unwrap()[..32], [0u8; 32]);
    one[31] = 0x80;
    assert!(api::key_statement(&one).is_err());
}

#[test]
fn bad_lengths_are_rejected_without_echoing_secrets() {
    let e = api::prove_preimage(&[0xab; 31], &[0; 32]).err().unwrap();
    assert_eq!(e, "preimage: expected 32 bytes, got 31");
    assert!(api::prove_key(&[0; 32], &[0; 31]).is_err());
    assert!(api::public_key_from_seed(&[0; 33]).is_err());
    assert!(api::decode_bundle(b"SRKB").is_err());
}
