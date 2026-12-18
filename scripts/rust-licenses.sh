#!/bin/sh
# Copy the licence and notice files of every crate linked into the x86_64 musl
# release binary into OUTDIR/<crate>-<version>/, and list them in OUTDIR/CRATES.tsv.
# Fails if a linked crate ships no such file and OVERRIDES/<crate>-<version>/ has none.
# Runs offline: the crates must already be in the cargo registry (cargo build or fetch).
#
# Usage: scripts/rust-licenses.sh OUTDIR [OVERRIDES]
set -eu

out=$1
overrides=${2:-}
target=x86_64-unknown-linux-musl
registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
# File names, at any depth in a crate, that carry licence or notice text.
pattern='/(licen[cs]e|copying|notice|copyright|unlicense)([-._][^/]*)?$'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Normal dependency edges without proc-macros are the crates compiled into the
# binary; build scripts and proc-macros only run at build time. The first line
# is the inspector itself.
cargo tree --locked --offline --target "$target" -e normal,no-proc-macro \
    --prefix none --no-dedupe -f '{p}|{l}' | tail -n +2 | sort -u > "$tmp/crates"
if grep ' (' "$tmp/crates" >&2; then
    echo "ERROR: the linked crates above do not come from crates.io" >&2
    exit 1
fi

mkdir -p "$out"
printf 'crate\tversion\tlicense\tfiles\n' > "$out/CRATES.tsv"
: > "$tmp/missing"
while IFS='|' read -r pkg licence; do
    name=${pkg% v*}
    version=${pkg##* v}
    crate="$name-$version"
    # A crates.io version is immutable, so any extracted copy of it is the same.
    dir=$(find "$registry" -mindepth 2 -maxdepth 2 -type d -name "$crate" | head -n 1)
    if [ -z "$dir" ]; then
        echo "ERROR: $crate is not in $registry; build or fetch first" >&2
        exit 1
    fi
    (cd "$dir" && find . -type f ! -name '*.rs' | grep -iE "$pattern" || true) > "$tmp/files"
    declared=$(sed -n 's/^license-file = "\(.*\)"$/\1/p' "$dir/Cargo.toml")
    [ -z "$declared" ] || echo "./$declared" >> "$tmp/files"
    src=$dir
    if [ ! -s "$tmp/files" ] && [ -n "$overrides" ] && [ -d "$overrides/$crate" ]; then
        src="$overrides/$crate"
        (cd "$src" && find . -type f) > "$tmp/files"
    fi
    if [ ! -s "$tmp/files" ]; then
        echo "  - $crate ($licence)" >> "$tmp/missing"
        continue
    fi
    sort -u -o "$tmp/files" "$tmp/files"
    while IFS= read -r f; do
        mkdir -p "$out/$crate/$(dirname "$f")"
        cp "$src/$f" "$out/$crate/$f"
    done < "$tmp/files"
    files=$(sed 's|^\./||' "$tmp/files" | tr '\n' ' ' | sed 's/ $//')
    printf '%s\t%s\t%s\t%s\n' "$name" "$version" "$licence" "$files" >> "$out/CRATES.tsv"
done < "$tmp/crates"

if [ -s "$tmp/missing" ]; then
    echo "ERROR: linked crates that ship no licence file:" >&2
    cat "$tmp/missing" >&2
    echo "Vendor each crate's licence text under ${overrides:-an overrides directory}/<crate>-<version>/." >&2
    exit 1
fi
echo "=== Rust crate licences: $(($(wc -l < "$out/CRATES.tsv") - 1)) linked crates ==="
