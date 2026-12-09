//! Test instrumentation (`transcript-trace` feature): a process-wide hook
//! that sees every challenge the transcript samples and every Merkle leaf
//! digest the verifier computes, in order.
//!
//! The binding tests (`crates/prover/tests/binding.rs`) use it to check that
//! each proof byte is absorbed before the next challenge or authenticated by
//! a commitment. Without the feature none of this is compiled; with it and no
//! hook installed, an emit is one atomic load.

use core::sync::atomic::{AtomicPtr, Ordering};

/// One traced event.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    /// A base-field element or `sample_bits` value, drawn from the transcript
    /// whose last digest is `state` (every earlier observation is chained
    /// into it).
    Challenge { state: &'a [u8; 32], value: u32 },
    /// A Merkle leaf digest (input-tree leaf or FRI row) about to be climbed.
    Leaf { digest: &'a [u8; 32] },
}

pub type Hook = fn(&Event<'_>);

static HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Installs (or, with `None`, removes) the hook. It is called on whichever
/// thread emits, so recorders should keep per-thread buffers.
pub fn set_hook(hook: Option<Hook>) {
    HOOK.store(hook.map_or(core::ptr::null_mut(), |f| f as *mut ()), Ordering::Release);
}

#[inline]
pub fn emit(e: Event<'_>) {
    let p = HOOK.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: only `set_hook` stores non-null values, and they are `Hook`s.
        let f = unsafe { core::mem::transmute::<*mut (), Hook>(p) };
        f(&e);
    }
}
