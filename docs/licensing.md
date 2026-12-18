# Licensing

## Kernel licensing

`vmlinuz` and the kernel modules in `initrd.img` are the Linux kernel, taken unmodified
from Alpine's `linux-lts` package and licensed under GPL-2.0 with the Linux syscall note.
Each release publishes their complete corresponding source from the same places as the
binaries:

- the release asset `linux-lts-<version>-source.tar`, which holds the upstream kernel
  source, Alpine's patches, configuration and build recipe, and the files that select
  which modules ship;
- the image `ghcr.io/beskar7/beskar7-inspector:<release>-source`.

`kernel-source.txt` names the exact package and the Alpine commit it was built from. The
license texts are in [`licenses/kernel/`](../licenses/kernel/), and ship in the image and in
`initrd.img` at `/licenses/kernel/` and in the release asset `kernel-licenses.tar.gz`.

The modules carry Alpine's module signatures, made with the signing key of Alpine's
kernel build. This project does not hold that key, and the published source does not
contain it, so a module rebuilt from that source is not signed with it.

Releases up to v0.5.1 have the same source attached to their release pages. Their images
also contain an Alpine userland, whose source is attached as
`alpine-userland-<release>-source.tar`.

## Firmware licensing

The firmware in `initrd.img` is not covered by this project's Apache-2.0
license. It comes unmodified (only decompressed) from Alpine's `linux-firmware-*`
packages, which repackage the upstream
[linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git)
repository. Each file is redistributed under the terms its vendor set.

Those license texts ship with the firmware. They are vendored in
[`firmware-licenses/`](../firmware-licenses/): the `LICENCE.*`/`LICENSE.*` files,
plus the `WHENCE` entries that map each shipped file to its license. Their
upstream source and tag are recorded in that directory's README. The texts are
copied:

- into `initrd.img` at `/lib/firmware/LICENSES/`, beside the firmware;
- into the container image at `/firmware-licenses/`.

The image build fails if it would ship a firmware file that those `WHENCE`
entries do not cover.

## Package versions

The base images are pinned by digest, but the build installs the kernel, the
firmware and the build tools with `apk add` from the live Alpine repositories.
Each build records what it installed in `packages.tsv`: every package of both
build stages with its version, its aports commit and the apk checksum that pins
its contents. It ships in `initrd.img` at `/licenses/packages.tsv`, in the
image at `/packages.tsv` and as a release asset. This identifies the inputs of a build; it does not make
the build bit-for-bit reproducible.

## Rust licensing

`/init` is a static binary. It links the Rust crates in `Cargo.lock` that the
build for `x86_64-unknown-linux-musl` uses, and parts of the Rust toolchain: the
standard library, musl libc, LLVM libunwind and LLVM compiler-rt start files. All
are under permissive licences. Their texts ship in `initrd.img` and the image:

- `/licenses/rust/`: each linked crate's licence and notice files, collected at
  build time by [`scripts/rust-licenses.sh`](../scripts/rust-licenses.sh), with an
  index in `CRATES.tsv`. The build fails if a linked crate ships no licence file;
  the same check runs in CI on every pull request.
- `/licenses/rust-toolchain/`: the toolchain's texts, described in
  [`licenses/rust-toolchain/README.md`](../licenses/rust-toolchain/README.md).

Each release also attaches them as `rust-licenses.tar.gz`, and the firmware
licence texts as `firmware-licenses.tar.gz`.

The inspector's own licence is at `/licenses/beskar7-inspector/LICENSE` in
`initrd.img`, and at `/LICENSE` in the image.
