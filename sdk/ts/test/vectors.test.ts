/**
 * Cross-language vectors: every value in `vectors.json` was produced by the
 * Rust implementation (`cargo run -p starkraft-registry --example ts_vectors`)
 * and must be reproduced here byte for byte.
 */

import { readFileSync } from 'node:fs';

import { ed25519 } from '@noble/curves/ed25519.js';
import { AccountRole, type Address, address, SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM, SolanaError } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import {
  bytesToHex,
  decodeMigrationEntry,
  decodeSession,
  describeRegistryError,
  describeVerifierError,
  ENTRY_LEN,
  entryMatchesPqKey,
  findMigrationEntryAddress,
  getCloseInstruction,
  getConsumeInstruction,
  getCustomErrorCode,
  getPqAlg,
  getRegisterInstruction,
  hexToBytes,
  isValidKeyStatement,
  keyStatementToAddress,
  keyStatementToPublicKey,
  lookupMigration,
  MAX_CHUNKS,
  MAX_PROOF_BUFFER,
  MIN_CHUNK_LEN,
  migrationContext,
  PQ_ALGORITHMS,
  pqKeyHash,
  publicKeyToKeyStatement,
  receiptHash,
  RegistryError,
  SESSION_HEADER_LEN,
  SESSION_LEN,
  SessionStatus,
  STATE_CONFIG_ID_OFFSET,
  STATE_CONTEXT_OFFSET,
  STATE_PROOF_OFFSET_OFFSET,
  STATE_STATEMENT_OFFSET,
  StarkraftError,
  verifyKeySession,
  verifyMigrationEntry,
  verifySession,
  VERIFY_ERROR_NAMES,
} from '../src/index.js';

interface Vectors {
  constants: Record<string, number>;
  keys: { seed: string; statement: string; publicKey: string; address: string }[];
  receipts: { configId: number; statement: string; context: string; receipt: string }[];
  pqKeys: {
    alg: number;
    name: string;
    publicKeyLen: number;
    rawPublicKey: string;
    pqKeyHash: string;
    registry: string;
    oldPubkey: string;
    migrationContext: string;
  }[];
  sessions: {
    name: string;
    programId: string;
    authority: string;
    configId: number;
    status: number;
    expirationSlot: string;
    bufLen: number;
    chunkLen: number;
    statement: string;
    context: string;
    receipt: string;
    dataLen: number;
    data: string;
  }[];
  entries: {
    registry: string;
    oldPubkey: string;
    statement: string;
    entryAddress: string;
    bump: number;
    alg: number;
    rawPublicKey: string;
    pqKeyHash: string;
    migrationContext: string;
    receipt: string;
    slot: string;
    configId: number;
    data: string;
  }[];
  instructions: {
    consume: { context: string; data: string };
    close: { data: string };
    register: { alg: number; pqKeyHash: string; data: string };
  };
  verifyErrors: { code: number; name: string }[];
  registryErrors: { code: number; name: string }[];
}

const V: Vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const hex = bytesToHex;
const h = hexToBytes;

function expectCode(f: () => unknown, code: StarkraftError['code']): void {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(StarkraftError);
    expect((e as StarkraftError).code).toBe(code);
    return;
  }
  throw new Error(`expected StarkraftError ${code}`);
}

describe('layout constants', () => {
  it('match the Rust layout', () => {
    const c = V.constants;
    expect(SESSION_HEADER_LEN).toBe(c.headerLen);
    expect(SESSION_HEADER_LEN).toBe(c.stateOffset);
    expect(SESSION_LEN).toBe(c.sessionLen);
    expect(MAX_PROOF_BUFFER).toBe(c.maxProofBuffer);
    expect(MAX_CHUNKS).toBe(c.maxChunks);
    expect(MIN_CHUNK_LEN).toBe(c.minChunkLen);
    expect(STATE_CONFIG_ID_OFFSET).toBe(c.stateConfigIdOffset);
    expect(STATE_PROOF_OFFSET_OFFSET).toBe(c.stateOffsetOffset);
    expect(STATE_STATEMENT_OFFSET).toBe(c.stateDigestOffset);
    expect(STATE_CONTEXT_OFFSET).toBe(c.stateContextOffset);
    expect(ENTRY_LEN).toBe(c.entryLen);
    expect(SessionStatus.Verified).toBe(c.statusVerified);
    expect(SessionStatus.Consumed).toBe(c.statusConsumed);
  });
});

describe('key statements', () => {
  it.each(V.keys)('statement <-> address for seed $seed', (k) => {
    expect(hex(ed25519.getPublicKey(h(k.seed)))).toBe(k.publicKey);
    expect(isValidKeyStatement(k.statement)).toBe(true);
    expect(hex(keyStatementToPublicKey(k.statement))).toBe(k.publicKey);
    expect(keyStatementToAddress(k.statement)).toBe(k.address);
    expect(hex(publicKeyToKeyStatement(address(k.address)))).toBe(k.statement);
    expect(hex(publicKeyToKeyStatement(h(k.publicKey)))).toBe(k.statement);
  });

  it('rejects off-curve and non-canonical statements', () => {
    const st = h(V.keys[0]!.statement);
    const bad = st.slice();
    bad[0]! ^= 1;
    expect(isValidKeyStatement(bad)).toBe(false);
    expectCode(() => keyStatementToPublicKey(bad), 'INVALID_KEY');
    // x + q is the same field element but not canonical.
    const q = (1n << 255n) - 19n;
    let x = 0n;
    for (let i = 31; i >= 0; i--) x = (x << 8n) | BigInt(st[i]!);
    if (x + q < 1n << 256n) {
      const nc = st.slice();
      let v = x + q;
      for (let i = 0; i < 32; i++) {
        nc[i] = Number(v & 0xffn);
        v >>= 8n;
      }
      expect(isValidKeyStatement(nc)).toBe(false);
    }
  });

  it('rejects public keys that are not canonical point encodings', () => {
    // y = q (non-canonical encoding of y = 0).
    const nc = new Uint8Array(32).fill(0xff);
    nc[0] = 0xed;
    nc[31] = 0x7f;
    expectCode(() => publicKeyToKeyStatement(nc), 'INVALID_KEY');
    // y = 2 is not on the curve.
    const off = new Uint8Array(32);
    off[0] = 2;
    expectCode(() => publicKeyToKeyStatement(off), 'INVALID_KEY');
  });
});

describe('receipts', () => {
  it.each(V.receipts)('config $configId', (r) => {
    expect(hex(receiptHash(r.configId, r.statement, r.context))).toBe(r.receipt);
    expect(hex(receiptHash(r.configId, h(r.statement), h(r.context)))).toBe(r.receipt);
  });

  it('checks lengths', () => {
    expectCode(() => receiptHash(31, new Uint8Array(63), new Uint8Array(32)), 'INVALID_INPUT');
    expectCode(() => receiptHash(31, new Uint8Array(64), new Uint8Array(31)), 'INVALID_INPUT');
    expectCode(() => receiptHash(0x10000, new Uint8Array(64), new Uint8Array(32)), 'INVALID_INPUT');
  });
});

describe('PQC key hashes and migration contexts', () => {
  it('algorithm table matches', () => {
    expect(PQ_ALGORITHMS.map((a) => [a.id, a.name, a.publicKeyLength])).toEqual(V.pqKeys.map((p) => [p.alg, p.name, p.publicKeyLen]));
  });

  it.each(V.pqKeys)('$name', (p) => {
    const raw = h(p.rawPublicKey);
    expect(hex(pqKeyHash(p.alg, raw))).toBe(p.pqKeyHash);
    expect(hex(pqKeyHash(p.name, raw))).toBe(p.pqKeyHash);
    const ctx = migrationContext({ registry: address(p.registry), oldPubkey: address(p.oldPubkey), alg: p.alg, pqKeyHash: p.pqKeyHash });
    expect(hex(ctx)).toBe(p.migrationContext);
    expectCode(() => pqKeyHash(p.alg, raw.subarray(1)), 'INVALID_INPUT');
  });

  it('rejects unknown algorithms', () => {
    expectCode(() => getPqAlg(8), 'INVALID_INPUT');
    expectCode(() => pqKeyHash('falcon-2048', new Uint8Array(1)), 'INVALID_INPUT');
  });
});

describe('session accounts', () => {
  const S = V.sessions;
  const acct = (s: Vectors['sessions'][number], data = h(s.data)) => ({ programAddress: address(s.programId), data });
  const opts = (s: Vectors['sessions'][number]) => ({
    programId: address(s.programId),
    expectedStatement: s.statement,
    expectedContext: s.context,
    configId: s.configId,
  });

  it.each(S)('decodes $name', (s) => {
    const data = h(s.data);
    expect(data.length).toBe(s.dataLen);
    const d = decodeSession(data);
    expect(new TextDecoder().decode(d.header.magic)).toBe('SRKSESS1');
    expect(d.header.authority).toBe(s.authority);
    expect(d.header.expirationSlot).toBe(BigInt(s.expirationSlot));
    expect(d.header.status).toBe(s.status);
    expect(d.header.configId).toBe(s.configId);
    expect(hex(d.header.receipt)).toBe(s.receipt);
    expect(d.header.bufLen).toBe(s.bufLen);
    expect(d.header.chunkLen).toBe(s.chunkLen);
    expect(hex(d.header.chain)).toBe('00'.repeat(32));
    expect(hex(d.statement)).toBe(s.statement);
    expect(hex(d.context)).toBe(s.context);
    expect(d.proofOffset).toBe(0);
    expect(d.buffered).toBe(s.dataLen > SESSION_LEN);
    expect(hex(receiptHash(s.configId, s.statement, s.context))).toBe(s.receipt);
  });

  const verified = S.find((s) => s.name === 'key-verified')!;
  const consumed = S.find((s) => s.name === 'key-consumed')!;
  const preimage = S.find((s) => s.name === 'preimage-buffered-verified')!;

  it('verifies verified sessions', () => {
    expect(hex(verifySession(acct(verified), opts(verified)).statement)).toBe(verified.statement);
    expect(verifySession(acct(preimage), opts(preimage)).buffered).toBe(true);
    const pk = keyStatementToAddress(verified.statement);
    verifyKeySession(acct(verified), { programId: address(verified.programId), publicKey: pk, expectedContext: verified.context });
  });

  it('consumed sessions only with allowConsumed', () => {
    expectCode(() => verifySession(acct(consumed), opts(consumed)), 'CONSUMED');
    expect(verifySession(acct(consumed), { ...opts(consumed), allowConsumed: true }).header.status).toBe(SessionStatus.Consumed);
  });

  it('rejects wrong owner, statement, context, config', () => {
    expectCode(() => verifySession({ ...acct(verified), programAddress: address(verified.authority) }, opts(verified)), 'WRONG_OWNER');
    const st = h(verified.statement);
    st[5]! ^= 1;
    expectCode(() => verifySession(acct(verified), { ...opts(verified), expectedStatement: st }), 'RECEIPT_MISMATCH');
    expectCode(() => verifySession(acct(verified), { ...opts(verified), expectedContext: new Uint8Array(32) }), 'RECEIPT_MISMATCH');
    expectCode(() => verifySession(acct(verified), { ...opts(verified), configId: 34 }), 'CONFIG_MISMATCH');
    expectCode(() => verifySession(acct(preimage), opts(verified)), 'CONFIG_MISMATCH');
    const other = keyStatementToAddress(V.keys[1]!.statement);
    expectCode(
      () => verifyKeySession(acct(verified), { programId: address(verified.programId), publicKey: other, expectedContext: verified.context }),
      'RECEIPT_MISMATCH',
    );
  });

  it('rejects unverified, uninitialized, truncated and expired sessions', () => {
    const verifying = h(verified.data);
    verifying[48] = SessionStatus.Verifying;
    expectCode(() => verifySession(acct(verified, verifying), opts(verified)), 'NOT_VERIFIED');
    const unknown = h(verified.data);
    unknown[48] = 7;
    expectCode(() => verifySession(acct(verified, unknown), opts(verified)), 'NOT_VERIFIED');
    const noMagic = h(verified.data);
    noMagic[0] = 0;
    expectCode(() => verifySession(acct(verified, noMagic), opts(verified)), 'BAD_MAGIC');
    expectCode(() => verifySession(acct(verified, h(verified.data).subarray(1)), opts(verified)), 'INVALID_LENGTH');
    expectCode(() => verifySession(acct(verified, new Uint8Array(SESSION_LEN + MAX_PROOF_BUFFER + 32 * MAX_CHUNKS + 1)), opts(verified)), 'INVALID_LENGTH');
    const slot = BigInt(verified.expirationSlot);
    verifySession(acct(verified), { ...opts(verified), currentSlot: slot });
    expectCode(() => verifySession(acct(verified), { ...opts(verified), currentSlot: slot + 1n }), 'EXPIRED');
  });
});

describe('registry entries', () => {
  it.each(V.entries)('entry of $oldPubkey', async (e) => {
    const d = decodeMigrationEntry(h(e.data));
    expect(d.oldPubkey).toBe(e.oldPubkey);
    expect(hex(d.pqKeyHash)).toBe(e.pqKeyHash);
    expect(hex(d.receipt)).toBe(e.receipt);
    expect(d.slot).toBe(BigInt(e.slot));
    expect(d.configId).toBe(e.configId);
    expect(d.bump).toBe(e.bump);
    expect(d.alg).toBe(e.alg);

    const [pda, bump] = await findMigrationEntryAddress(address(e.registry), address(e.oldPubkey));
    expect(pda).toBe(e.entryAddress);
    expect(bump).toBe(e.bump);

    expect(hex(publicKeyToKeyStatement(address(e.oldPubkey)))).toBe(e.statement);
    const ctx = migrationContext({ registry: address(e.registry), oldPubkey: address(e.oldPubkey), alg: e.alg, pqKeyHash: e.pqKeyHash });
    expect(hex(ctx)).toBe(e.migrationContext);

    const expected = { registry: address(e.registry), oldPubkey: address(e.oldPubkey), alg: e.alg, pqPublicKey: h(e.rawPublicKey) };
    verifyMigrationEntry(d, expected);
    expect(entryMatchesPqKey(d, expected)).toBe(true);
    const otherKey = h(e.rawPublicKey);
    otherKey[0]! ^= 1;
    expect(entryMatchesPqKey(d, { ...expected, pqPublicKey: otherKey })).toBe(false);
    expect(entryMatchesPqKey(d, { ...expected, registry: address(V.entries[0]!.entryAddress) })).toBe(false);
    expect(entryMatchesPqKey(d, { ...expected, oldPubkey: address(V.keys[5]!.address) })).toBe(false);
  });

  it('rejects malformed entries', () => {
    const data = h(V.entries[0]!.data);
    expectCode(() => decodeMigrationEntry(data.subarray(0, 119)), 'INVALID_LENGTH');
    const bad = data.slice();
    bad[7] = 0;
    expectCode(() => decodeMigrationEntry(bad), 'BAD_MAGIC');
  });

  it('lookupMigration reads the PDA through the RPC', async () => {
    const e = V.entries[0]!;
    const accounts = new Map<string, { owner: string; data: Uint8Array }>([[e.entryAddress, { owner: e.registry, data: h(e.data) }]]);
    const rpc = {
      getAccountInfo: (addr: Address) => ({
        send: async () => {
          const a = accounts.get(addr);
          return {
            context: { slot: 1n },
            value: a
              ? {
                  data: [Buffer.from(a.data).toString('base64'), 'base64'],
                  executable: false,
                  lamports: 1n,
                  owner: a.owner,
                  rentEpoch: 0n,
                  space: BigInt(a.data.length),
                }
              : null,
          };
        },
      }),
    } as never;
    const found = await lookupMigration(rpc, { registry: address(e.registry), oldPubkey: address(e.oldPubkey) });
    expect(found.address).toBe(e.entryAddress);
    expect(found.entry?.oldPubkey).toBe(e.oldPubkey);
    const missing = await lookupMigration(rpc, { registry: address(e.registry), oldPubkey: address(V.keys[6]!.address) });
    expect(missing.entry).toBeNull();
    // Owned by another program: not registered.
    accounts.set(e.entryAddress, { owner: e.oldPubkey, data: h(e.data) });
    expect((await lookupMigration(rpc, { registry: address(e.registry), oldPubkey: address(e.oldPubkey) })).entry).toBeNull();
  });
});

describe('instructions', () => {
  const program = address(V.sessions[0]!.programId);
  const session = address(V.keys[0]!.address);
  const authority = address(V.sessions[0]!.authority);

  it('Consume', () => {
    const ix = getConsumeInstruction({ programAddress: program, session, authority, expectedContext: V.instructions.consume.context });
    expect(hex(ix.data!)).toBe(V.instructions.consume.data);
    expect(ix.programAddress).toBe(program);
    expect(ix.accounts).toEqual([
      { address: session, role: AccountRole.WRITABLE },
      { address: authority, role: AccountRole.READONLY_SIGNER },
    ]);
    const signer = { address: authority, signTransactions: async () => [] } as never;
    const withSigner = getConsumeInstruction({ programAddress: program, session, authority: signer, expectedContext: V.instructions.consume.context });
    expect(withSigner.accounts![1]).toMatchObject({ address: authority, role: AccountRole.READONLY_SIGNER, signer });
  });

  it('Close', () => {
    const ix = getCloseInstruction({ programAddress: program, session, authority });
    expect(hex(ix.data!)).toBe(V.instructions.close.data);
    expect(ix.accounts).toEqual([
      { address: session, role: AccountRole.WRITABLE },
      { address: authority, role: AccountRole.WRITABLE },
    ]);
  });

  it('Register', () => {
    const r = V.instructions.register;
    const entry = address(V.entries[0]!.entryAddress);
    const ix = getRegisterInstruction({ registryAddress: address(V.entries[0]!.registry), entry, session, payer: authority, alg: r.alg, pqKeyHash: r.pqKeyHash });
    expect(hex(ix.data!)).toBe(r.data);
    expect(ix.accounts!.map((a) => [a.address, a.role])).toEqual([
      [entry, AccountRole.WRITABLE],
      [session, AccountRole.READONLY],
      [authority, AccountRole.WRITABLE_SIGNER],
      ['11111111111111111111111111111111', AccountRole.READONLY],
    ]);
  });
});

describe('error codes', () => {
  it('VerifyError names and codes', () => {
    expect(V.verifyErrors.map((e) => e.name)).toEqual([...VERIFY_ERROR_NAMES]);
    for (const e of V.verifyErrors) {
      const d = describeVerifierError(e.code);
      expect(d.name).toBe('PROOF_REJECTED');
      expect(d.verifyError).toBe(e.name);
    }
  });

  it('registry errors', () => {
    for (const e of V.registryErrors) {
      expect(RegistryError[e.name as keyof typeof RegistryError]).toBe(e.code);
      expect(describeRegistryError(e.code).name).toBe(e.name);
    }
    expect(describeRegistryError(99).name).toBe('UNKNOWN');
  });

  it('verifier errors', () => {
    expect(describeVerifierError(5).name).toBe('WRONG_STATUS');
    expect(describeVerifierError(10).name).toBe('CHAIN_MISMATCH');
    expect(describeVerifierError(11).name).toBe('ALREADY_WRITTEN');
    expect(describeVerifierError(0).name).toBe('UNKNOWN');
  });

  it('extracts Custom(n) from kit errors', () => {
    const inner = new SolanaError(SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM, { code: 6, index: 1 });
    const outer = new Error('simulation failed', { cause: inner });
    expect(getCustomErrorCode(outer)).toEqual({ code: 6, index: 1 });
    expect(getCustomErrorCode(new Error('x'))).toBeUndefined();
  });
});
