# Licence texts for the Rust toolchain parts linked into `/init`

`/init` is a static `x86_64-unknown-linux-musl` binary. Besides the crates in `Cargo.lock`, whose texts the build
collects with `scripts/rust-licenses.sh`, rustc links parts of its own toolchain into it. Their texts ship in the
initrd and the image under `/licenses/rust-toolchain/`.

| Part | Licence | Text | Source |
|---|---|---|---|
| Rust standard library (`core`, `alloc`, `std`) and its dependencies | mostly MIT OR Apache-2.0 | `COPYRIGHT-library.html` and `spdx/`, copied from the toolchain at build time | `$(rustc --print sysroot)/share/doc/rust/` |
| musl libc 1.2.5 (`libc.a` and the start files rustc bundles for this target) | MIT, with notices for parts from other projects | `musl-COPYRIGHT` | `COPYRIGHT` in `musl-1.2.5.tar.gz`, checked against the sha512 in Alpine's musl 1.2.5 recipe |
| LLVM libunwind (`libunwind.a`) | Apache-2.0 WITH LLVM-exception | `libunwind-LICENSE.TXT` | `libunwind/LICENSE.TXT` in rust-lang/llvm-project at `0a5579eb649d3634a9c30ac873300cc2944fa070` |
| LLVM compiler-rt (`crtbeginS.o`, `crtendS.o`) | Apache-2.0 WITH LLVM-exception | `compiler-rt-LICENSE.TXT` | `compiler-rt/LICENSE.TXT` at the same commit |

The musl version and the LLVM commit are the ones rustc 1.100 was built with: `src/ci/docker/scripts/musl-toolchain.sh`
and the `src/llvm-project` submodule at that rustc commit.

`COPYRIGHT-library.html` does not list four crates the standard library depends on: `addr2line` (Apache-2.0 OR
MIT), `adler2` (0BSD OR MIT OR Apache-2.0), `miniz_oxide` (MIT OR Zlib OR Apache-2.0) and `object` (Apache-2.0 OR
MIT). The texts of those licences are in `spdx/`.

## When the toolchain changes

`RUST_VERSION` names the Rust minor version these texts belong to. The image build fails if the builder's rustc is
another version, and `tests/rust_toolchain_licences.rs` fails if the `rust:` image in the `Dockerfile` is. When you
move to a new Rust version, check the musl version and the LLVM commit of that rustc, replace the texts above if they
changed, and update `RUST_VERSION`.
