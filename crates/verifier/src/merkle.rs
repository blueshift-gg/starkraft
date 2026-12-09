//! Streaming Merkle multiproofs.
//!
//! Queries are processed in increasing leaf order. A leaf's path is climbed
//! until either
//! * the current node is a left child whose right sibling will be computed by
//!   the next distinct queried leaf: the node is pushed and the climb stops; or
//! * the root is reached: it must equal the committed root and no pending
//!   nodes may remain.
//!
//! A right child pops its left sibling if the previous leaf left it on the
//! stack. Every other sibling comes from the wire, so the wire carries exactly
//! the siblings not computable from queried leaves (an optimal multiproof), in
//! the order the climbs consume them. The stack never exceeds the tree depth.

use stark_protocol::hash::{Hash256, hash_node};

use crate::error::VerifyError;
use crate::state::{MAX_TREE_DEPTH, Stack, StackEntry, TreeState};

/// A climb in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub level: u32,
    pub index: u32,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Climb {
    /// The climb finished (pushed, or verified the root).
    Done,
    /// The sibling of `(cursor.level, cursor.index ^ 1)` is needed from the wire.
    NeedSibling,
}

/// Advances `cur` as far as possible (`stack` is the tree's pending nodes,
/// `tree.sp` of them). If `sibling` is given it is used for the
/// first wire sibling requested. Returns without modifying anything when a
/// wire sibling is needed but not supplied.
pub fn climb<H: Hash256>(
    tree: &mut TreeState,
    stack: &mut Stack,
    cur: &mut Cursor,
    next_leaf: Option<u32>,
    mut sibling: Option<&[u8; 32]>,
) -> Result<Climb, VerifyError> {
    loop {
        if cur.level == tree.depth {
            if cur.digest != tree.root {
                return Err(VerifyError::MerkleRootMismatch);
            }
            if tree.sp != 0 {
                return Err(VerifyError::MerkleStackNotEmpty);
            }
            if sibling.is_some() {
                return Err(VerifyError::BadState);
            }
            return Ok(Climb::Done);
        }
        if cur.index & 1 == 1 {
            let sp = tree.sp as usize;
            if sp > 0 && stack[sp - 1].level == cur.level && stack[sp - 1].index == cur.index - 1 {
                let left = stack[sp - 1].digest;
                tree.sp -= 1;
                cur.digest = hash_node::<H>(&left, &cur.digest);
            } else if let Some(s) = sibling.take() {
                cur.digest = hash_node::<H>(s, &cur.digest);
            } else {
                return Ok(Climb::NeedSibling);
            }
        } else {
            if let Some(nl) = next_leaf {
                if nl >> cur.level == cur.index + 1 {
                    if sibling.is_some() {
                        return Err(VerifyError::BadState);
                    }
                    let sp = tree.sp as usize;
                    if sp >= MAX_TREE_DEPTH {
                        return Err(VerifyError::BadState);
                    }
                    stack[sp] = StackEntry { level: cur.level, index: cur.index, digest: cur.digest };
                    tree.sp += 1;
                    return Ok(Climb::Done);
                }
            }
            if let Some(s) = sibling.take() {
                cur.digest = hash_node::<H>(&cur.digest, s);
            } else {
                return Ok(Climb::NeedSibling);
            }
        }
        cur.index >>= 1;
        cur.level += 1;
    }
}
