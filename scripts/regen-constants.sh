#!/usr/bin/env bash
# Regenerates crates/protocol/src/generated.rs. The verifier references the
# generated modules, so it is temporarily pointed at placeholders while the
# generator (which links the verifier through the prover) is built.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CFG="$ROOT/crates/verifier/src/config.rs"
BAK="$(mktemp)"
cp "$CFG" "$BAK"
trap 'cp "$BAK" "$CFG"' EXIT
python3 - "$CFG" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
s = re.sub(r"macro_rules! cfg_from \{.*?\n\}\n", '''macro_rules! cfg_from {
    ($m:ident) => {
        VerifierConfig {
            params: stark_protocol::StarkParams::KEY_B256_Q19_P100,
            shape: ShapeConstants { width: 0, num_periodic: 0, log_trace_height: 0, degree_bits: 0, log_num_quotient_chunks: 0, num_quotient_chunks: 0, num_fri_layers: 0, log_lde_height: 0 },
            log_arities: &[],
            stark_seed: &[],
            pcs_seed: &[],
            fri_seed: &[],
            periodic: &[],
        }
    };
}
''', s, flags=re.S)
open(p, "w").write(s)
PY
cd "$ROOT"
# A stub generated.rs keeps stark-protocol compiling if it is stale.
if ! cargo build -q -p stark-protocol 2>/dev/null; then
  echo "#![allow(clippy::all)]" > crates/protocol/src/generated.rs
fi
UPDATE_GENERATED=1 cargo test -q --release -p stark-prover --test generated
