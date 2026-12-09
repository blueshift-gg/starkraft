//! Shared helpers for the fuzz targets.

use stark_protocol::hash::HostSha256;
use stark_verifier::{Session, StepResult, VerifyError};

// The verifier program is a `cdylib`; compile its processor into this crate
// directly (it refers to `crate::instruction` and `crate::state`).
pub use starkraft_verifier_interface::{instruction, state};
#[allow(dead_code)]
#[path = "../../program/src/processor.rs"]
pub mod processor;

/// A valid proof: `(config, statement, context, wire)`.
pub struct BaseProof {
    pub config: u16,
    pub statement: [u8; 64],
    pub context: [u8; 32],
    pub wire: &'static [u8],
    /// `(offset, length)` of every wire item, in order (header, roots,
    /// out-of-domain block, ..., each leaf row, sibling and FRI row).
    pub items: Vec<(usize, usize)>,
}

impl BaseProof {
    /// A wire position chosen by item: byte `off` (mod the item length) of
    /// item `item` (mod the item count). Uniform over items rather than over
    /// bytes, so short items deep in the proof (siblings, salts, PoW
    /// witnesses) are hit as often as the large ones.
    pub fn item_pos(&self, item: u16, off: u16) -> usize {
        let (start, len) = self.items[item as usize % self.items.len()];
        start + off as usize % len
    }
}

const RAW: [&[u8]; 4] = [
    include_bytes!("../proofs/p34a.bin"),
    include_bytes!("../proofs/p34b.bin"),
    include_bytes!("../proofs/p33a.bin"),
    include_bytes!("../proofs/p33b.bin"),
];

/// Splits a valid wire into the items the verifier requests.
fn items_of(config: u16, statement: &[u8; 64], context: &[u8; 32], wire: &[u8]) -> Vec<(usize, usize)> {
    let mut s = new_session();
    s.init(config, statement, context).unwrap();
    let mut items = Vec::new();
    let mut pos = 0;
    loop {
        let (_, need) = stark_verifier::next_request::<HostSha256>(&mut s.state, &s.buf).unwrap();
        if need == 0 {
            break;
        }
        s.step::<HostSha256>(&wire[pos..pos + need]).unwrap();
        items.push((pos, need));
        pos += need;
    }
    assert_eq!(pos, wire.len());
    items
}

pub fn base_proofs() -> &'static [BaseProof] {
    static P: std::sync::OnceLock<Vec<BaseProof>> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        RAW.iter()
            .map(|b| {
                let (config, statement, context, wire) =
                    (u16::from_le_bytes([b[0], b[1]]), b[4..68].try_into().unwrap(), b[68..100].try_into().unwrap(), &b[100..]);
                let items = items_of(config, &statement, &context, wire);
                BaseProof { config, statement, context, wire, items }
            })
            .collect()
    })
}

/// A zeroed session on the heap.
pub fn new_session() -> Box<Session> {
    Session::default_boxed()
}

/// Outcome of feeding a whole wire to a fresh session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    InitRejected(VerifyError),
    Accepted,
    /// All input consumed without error, but the proof is incomplete.
    Incomplete,
    Rejected(VerifyError),
}

/// Feeds `wire` to a fresh session in the chunks delimited by `cuts`
/// (sorted, deduplicated offsets strictly inside the wire). `aligned_copy`
/// copies each chunk into a buffer at the given misalignment first, so both
/// the zero-copy and the item-buffer paths are exercised.
pub fn run(config: u16, statement: &[u8; 64], context: &[u8; 32], wire: &[u8], cuts: &[usize], misalign: usize) -> Verdict {
    let mut s = new_session();
    if let Err(e) = s.init(config, statement, context) {
        return Verdict::InitRejected(e);
    }
    let mut scratch: Vec<u8> = Vec::new();
    let mut last = StepResult::NeedMoreData;
    let mut start = 0;
    for &end in cuts.iter().chain(std::iter::once(&wire.len())) {
        let chunk = &wire[start..end];
        start = end;
        let input: &[u8] = if misalign == 0 {
            chunk
        } else {
            scratch.clear();
            scratch.resize(misalign, 0);
            scratch.extend_from_slice(chunk);
            &scratch[misalign..]
        };
        match s.step::<HostSha256>(input) {
            Ok((n, r)) => {
                assert_eq!(n, input.len(), "step must consume all input on success");
                last = r;
            }
            Err(e) => {
                // A failed session stays failed.
                assert_eq!(s.step::<HostSha256>(&[0u8; 4]), Err(VerifyError::AlreadyFailed));
                assert!(!s.is_complete());
                return Verdict::Rejected(e);
            }
        }
    }
    match last {
        StepResult::Complete => {
            assert!(s.is_complete());
            Verdict::Accepted
        }
        StepResult::NeedMoreData => {
            assert!(!s.is_complete());
            Verdict::Incomplete
        }
    }
}

/// Fake runtime accounts for calling the programs' processors natively.
pub mod accounts {
    use pinocchio::{AccountView, Address};
    use solana_account_view::{NOT_BORROWED, RuntimeAccount};

    /// The runtime's realloc headroom after each account's data.
    const REALLOC_PAD: usize = 10 * 1024;
    const HDR: usize = core::mem::size_of::<RuntimeAccount>();

    /// One serialized account: `RuntimeAccount` header followed by its data,
    /// in an 8-aligned allocation (as the loader lays them out).
    pub struct FakeAccount {
        mem: Vec<u64>,
    }

    impl FakeAccount {
        pub fn new(address: [u8; 32], owner: [u8; 32], lamports: u64, signer: bool, writable: bool, data: &[u8]) -> Self {
            let words = (HDR + data.len() + REALLOC_PAD).div_ceil(8);
            let mut mem = vec![0u64; words];
            let base = mem.as_mut_ptr() as *mut u8;
            let raw = RuntimeAccount {
                borrow_state: NOT_BORROWED,
                is_signer: signer as u8,
                is_writable: writable as u8,
                executable: 0,
                padding: [0; 4],
                address: Address::new_from_array(address),
                owner: Address::new_from_array(owner),
                lamports,
                data_len: data.len() as u64,
            };
            // SAFETY: `mem` holds at least `HDR + data.len()` bytes and is
            // 8-aligned (the alignment of `RuntimeAccount`).
            unsafe {
                core::ptr::write(base as *mut RuntimeAccount, raw);
                core::ptr::copy_nonoverlapping(data.as_ptr(), base.add(HDR), data.len());
            }
            Self { mem }
        }

        pub fn view(&mut self) -> AccountView {
            // SAFETY: points to a `RuntimeAccount` followed by `data_len` bytes,
            // valid for as long as `self` (callers drop the views first).
            unsafe { AccountView::new_unchecked(self.mem.as_mut_ptr() as *mut RuntimeAccount) }
        }

        pub fn data(&self) -> &[u8] {
            // SAFETY: as in `new`; `data_len` is never changed by the processors.
            unsafe {
                let base = self.mem.as_ptr() as *const u8;
                let len = (*(base as *const RuntimeAccount)).data_len as usize;
                core::slice::from_raw_parts(base.add(HDR), len)
            }
        }
    }
}

/// The processors on fake accounts, end to end where no sysvar is needed
/// (`consume`, `close` of a consumed session). Also run under Miri
/// (`scripts/miri.sh`): pinocchio's raw account views and the session casts.
#[cfg(test)]
mod tests {
    use super::accounts::FakeAccount;
    use super::state::{SESSION_LEN, SESSION_MAGIC, STATUS_CONSUMED, STATUS_VERIFIED, header};
    use pinocchio::Address;

    const PROGRAM: [u8; 32] = [9; 32];
    const AUTH: [u8; 32] = [3; 32];

    fn session(status: u32) -> Vec<u8> {
        let mut d = vec![0u8; SESSION_LEN];
        d[..8].copy_from_slice(&SESSION_MAGIC);
        d[8..40].copy_from_slice(&AUTH);
        d[48..52].copy_from_slice(&status.to_le_bytes());
        d[52..56].copy_from_slice(&33u32.to_le_bytes());
        d
    }

    #[test]
    fn consume_then_close() {
        let program = Address::new_from_array(PROGRAM);
        let mut s = FakeAccount::new([1; 32], PROGRAM, 1000, false, true, &session(STATUS_VERIFIED));
        let mut a = FakeAccount::new(AUTH, [0; 32], 5, true, true, &[]);
        let ctx = [0u8; 32];
        let mut ix = vec![4u8];
        ix.extend_from_slice(&ctx);
        {
            let mut views = [s.view(), a.view()];
            super::processor::process(&program, &mut views, &ix).unwrap();
            // Wrong context, then wrong status.
            assert!(super::processor::process(&program, &mut views, &ix).is_err());
        }
        assert_eq!(header(s.data()).unwrap().status, STATUS_CONSUMED);
        {
            let mut views = [s.view(), a.view()];
            super::processor::process(&program, &mut views, &[5]).unwrap();
            assert_eq!((views[0].lamports(), views[1].lamports()), (0, 1005));
        }
        assert!(s.data().iter().all(|&b| b == 0));
    }

    #[test]
    fn malformed_instructions_fail() {
        let program = Address::new_from_array(PROGRAM);
        let mut s = FakeAccount::new([1; 32], PROGRAM, 1000, true, true, &session(STATUS_VERIFIED));
        let mut a = FakeAccount::new(AUTH, [0; 32], 5, true, true, &[]);
        let mut views = [s.view(), a.view()];
        for ix in [&[][..], &[7], &[0, 1, 2], &[2, 1, 0, 0], &[3, 0], &[4; 5], &[5, 0], &[6, 0]] {
            assert!(super::processor::process(&program, &mut views, ix).is_err(), "{ix:?}");
        }
        assert!(super::processor::process(&program, &mut [], &[3]).is_err());
    }

    #[test]
    fn registry_rejects_until_sysvars() {
        let reg = Address::new_from_array([7; 32]);
        let verifier = *starkraft_registry::STARK_PROGRAM_ID.as_array();
        let mut s = FakeAccount::new([1; 32], verifier, 1000, false, false, &session(STATUS_VERIFIED));
        let mut e = FakeAccount::new([2; 32], [0; 32], 0, false, true, &[]);
        let mut p = FakeAccount::new([4; 32], [0; 32], 1 << 30, true, true, &[]);
        let mut sys = FakeAccount::new([0; 32], [0; 32], 1, false, false, &[]);
        let mut views = [e.view(), s.view(), p.view(), sys.view()];
        let mut ix = vec![0u8, 4, 0];
        ix.extend_from_slice(&[0; 32]);
        // Context mismatch (the session carries a zero context).
        let r = starkraft_registry::processor::process(&reg, &mut views, &ix);
        assert_eq!(r, Err(pinocchio::error::ProgramError::Custom(starkraft_registry::processor::err::CONTEXT_MISMATCH)));
        ix[1] = 99;
        assert!(starkraft_registry::processor::process(&reg, &mut views, &ix).is_err());
    }
}
