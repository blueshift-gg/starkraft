#!/usr/bin/env bash
# Runs every Kani bounded-model-checking harness, one at a time.
#
#   scripts/kani.sh                 # all harnesses (~30 minutes)
#   scripts/kani.sh climb_is_total  # harnesses whose name contains a filter
#
# Needs `cargo install --locked kani-verifier && cargo kani setup`. The
# harnesses live in `#[cfg(kani)]` modules and never affect normal builds:
#   stark-field      base.rs, extension.rs, wide.rs: canonical results,
#                    no overflow, exactness against u64/u128 references
#   stark-protocol   transcript.rs: query-index sampling in range
#   stark-verifier   kani_proofs.rs: Merkle climbs, query-index sorting,
#                    item-buffer and out-of-domain copies, FRI
#                    row/position arithmetic, query cursors of any state
#                    `check_bounds` admits
#   starkraft-verifier-interface  instruction.rs, state.rs: instruction
#                    parsing, header decoding, status transitions,
#                    buffered chunk ranges
# Kissat (bundled with Kani) solves the modular-arithmetic harnesses far
# faster than the default CaDiCaL. Each harness takes under ~5 minutes;
# times are printed per harness.
set -euo pipefail
cd "$(dirname "$0")/.."

HARNESSES=(
    "stark-field add_sub_neg_are_exact"
    "stark-field mul_is_exact"
    "stark-field halve_is_exact"
    "stark-field decoding_is_exact"
    "stark-field to_monty_is_exact"
    "stark-field pow_is_total"
    "stark-field reverse_bits_len_is_total"
    "stark-field add_sub_neg_are_coefficientwise"
    "stark-field mul_is_canonical"
    "stark-field square_is_canonical"
    "stark-field mul_x_pow_is_exact"
    "stark-field from_monty_bytes_is_exact"
    "stark-field dot_words_checked_is_total"
    "stark-field dot_base_is_total"
    "stark-field add_sub_match_ext"
    "stark-field mul_is_reduced"
    "stark-field square_and_mul_base_are_reduced"
    "stark-protocol sample_bits_in_range"
    "stark-verifier climb_is_total"
    "stark-verifier sort_dedup_is_exact"
    "stark-verifier sort_dedup_19_is_sorted"
    "stark-verifier fill_is_exact"
    "stark-verifier fill_ood_is_exact"
    "stark-verifier query_cursors_key"
    "stark-verifier query_cursors_preimage"
    "stark-verifier fri_position_is_exact"
    "stark-verifier fri_row_is_total -Z stubbing"
    "starkraft-verifier-interface tags_roundtrip"
    "starkraft-verifier-interface parse_chunk_is_total"
    "starkraft-verifier-interface parse_initialize_is_total"
    "starkraft-verifier-interface parse_write_is_total"
    "starkraft-verifier-interface parse_initialize_buffered_is_total"
    "starkraft-verifier-interface status_only_moves_forward"
    "starkraft-verifier-interface header_decode_is_total"
    "starkraft-verifier-interface buffered_window_in_bounds"
    "starkraft-verifier-interface chunk_ranges_in_bounds"
)

failed=()
for entry in "${HARNESSES[@]}"; do
    read -r pkg harness extra <<<"$entry"
    if [[ $# -gt 0 && "$harness" != *"$1"* ]]; then
        continue
    fi
    echo "==> $pkg::$harness"
    start=$SECONDS
    if cargo kani -p "$pkg" --harness "$harness" --solver kissat ${extra:-}; then
        echo "<== $harness: verified in $((SECONDS - start)) s"
    else
        echo "<== $harness: FAILED after $((SECONDS - start)) s"
        failed+=("$harness")
    fi
done

if [[ ${#failed[@]} -gt 0 ]]; then
    echo "kani: failed: ${failed[*]}"
    exit 1
fi
echo "kani: all harnesses verified"
