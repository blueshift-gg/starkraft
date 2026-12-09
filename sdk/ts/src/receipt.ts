import { sha256 } from '@noble/hashes/sha2.js';

import { type BytesLike, concatBytes, toBytes, u16le } from './bytes.js';
import { RECEIPT_DOMAIN } from './constants.js';

/**
 * `SHA-256("starkraft/receipt/v2" ‖ config_id (u16 LE) ‖ statement (64) ‖ context (32))`,
 * the receipt a verified session stores
 * (`starkraft_verifier_interface::state::receipt_hash`).
 *
 * The header stores `config_id` as a u32 but the hash takes it as a u16.
 */
export function receiptHash(configId: number, statement: BytesLike, context: BytesLike): Uint8Array {
  return sha256(
    concatBytes(RECEIPT_DOMAIN, u16le(configId), toBytes(statement, 64, 'statement'), toBytes(context, 32, 'context')),
  );
}
