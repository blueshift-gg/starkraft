#!/usr/bin/env bash
# Builds the WebAssembly packages of `crates/wasm` into sdk/wasm/pkg/:
#
#   pkg/node          Node (CommonJS), single-threaded
#   pkg/web           browsers (ES module, `--target web`), single-threaded
#   pkg/web-threads   browsers, rayon thread pool (wasm-bindgen-rayon); needs
#                     cross-origin isolation (COOP/COEP) at run time
#
#   sdk/wasm/build.sh                 # all three
#   sdk/wasm/build.sh node web        # a subset
#
# Needs wasm-pack (pinned below; it fetches the wasm-bindgen CLI matching
# Cargo.lock) and the wasm32-unknown-unknown target of rust-toolchain.toml.
# The threaded build needs the pinned nightly with rust-src
# (`rustup toolchain install $WASM_NIGHTLY -c rust-src`): std is rebuilt
# with atomics (`-Z build-std`), as wasm-bindgen-rayon requires.
set -euo pipefail
cd "$(dirname "$0")/../.."

WASM_PACK_VERSION=0.15.0
WASM_NIGHTLY="${WASM_NIGHTLY:-nightly-2026-11-29}"
OUT="$PWD/sdk/wasm/pkg"
CRATE=crates/wasm

have=$(wasm-pack --version 2>/dev/null | awk '{print $2}' || true)
if [[ "$have" != "$WASM_PACK_VERSION" ]]; then
    echo "wasm-pack $WASM_PACK_VERSION required (found: ${have:-none}):" >&2
    echo "  cargo install --locked wasm-pack --version $WASM_PACK_VERSION" >&2
    exit 1
fi

# WASM SIMD on. Wasm memory is at most 4 GiB; a key proof peaks near 1 GiB.
SIMD="-C target-feature=+simd128"
MEM="-C link-arg=--max-memory=4294967296"

build() { # <target> <out> [extra wasm-pack/cargo args...]
    local target=$1 out=$2
    shift 2
    rm -rf "$OUT/$out"
    wasm-pack build "$CRATE" --release --no-pack --target "$target" --out-dir "$OUT/$out" --out-name starkraft_wasm "$@"
    rm -f "$OUT/$out/.gitignore"
    ls -l "$OUT/$out/starkraft_wasm_bg.wasm"
}

targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && targets=(node web web-threads)
for t in "${targets[@]}"; do
    case "$t" in
        node) RUSTFLAGS="$SIMD $MEM" build nodejs node ;;
        web) RUSTFLAGS="$SIMD $MEM" build web web ;;
        web-threads)
            # rustc does not make the memory shared by itself when atomics
            # are on: ask the linker for an imported shared memory and the
            # TLS exports wasm-bindgen's thread support needs.
            SHARED="-C link-arg=--shared-memory -C link-arg=--import-memory"
            for s in __wasm_init_tls __tls_size __tls_align __tls_base; do SHARED="$SHARED -C link-arg=--export=$s"; done
            RUSTFLAGS="$SIMD $MEM -C target-feature=+atomics,+bulk-memory $SHARED" \
                RUSTUP_TOOLCHAIN="$WASM_NIGHTLY" \
                build web web-threads --features threads -Z build-std=panic_abort,std
            ;;
        *) echo "unknown target $t (node, web, web-threads)" >&2; exit 1 ;;
    esac
done
