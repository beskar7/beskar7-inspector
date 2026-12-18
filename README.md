# beskar7-inspector

The hardware-inspection and provisioning ramdisk for
[Beskar7](https://github.com/beskar7/beskar7), a Cluster API infrastructure
provider for bare-metal hosts.

The inspector is a single **static Rust binary** (`x86_64-unknown-linux-musl`)
used directly as the initramfs `/init`. It PXE-boots on a target machine, probes
its hardware natively, reports to the Beskar7 controller, then writes the target
OS image to disk and reboots into it. There is no shell, no busybox, and no
external tools — every probe and provisioning syscall is performed in-process.

## Install (operators)

**You do not need to build this.** Each release publishes the two boot files your
boot server serves, plus their checksums:

```bash
TAG=v0.8.0   # the release you install
REL=https://github.com/beskar7/beskar7-inspector/releases/download/$TAG
curl -fsSLO $REL/vmlinuz
curl -fsSLO $REL/initrd.img
curl -fsSLO $REL/sha256sums.txt
sha256sum -c sha256sums.txt --ignore-missing
```

These artifacts boot your hardware, so verify them before serving. Releases are
signed with [cosign](https://docs.sigstore.dev/) keyless signing (no long-lived key),
bound to the release workflow run of that tag. Verify against the exact tag you
install, and that the run was started by the tag push:

```bash
IDENTITY=https://github.com/beskar7/beskar7-inspector/.github/workflows/release.yml@refs/tags/$TAG
ISSUER=https://token.actions.githubusercontent.com

curl -fsSLO $REL/sha256sums.txt.cosign.bundle
cosign verify-blob --bundle sha256sums.txt.cosign.bundle \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  --certificate-github-workflow-trigger push \
  sha256sums.txt
```

Releases up to v0.5.0 were built in the old `projectbeskar` org: for those, use
`IDENTITY=https://github.com/projectbeskar/beskar7-inspector/.github/workflows/release.yml@refs/tags/$TAG`.

A failed verification means the artifacts were not produced by this project's
release workflow — do not boot them.

Serve both files from one directory and point `Beskar7Machine.spec.inspectionImageURL`
at that directory — the controller appends `/vmlinuz` and `/initrd.img` when it
renders the per-host iPXE script.

### Matching the inspector to your controller

The controller and inspector share a **versioned wire contract**. A controller
speaking contract `vN` requires an inspector implementing `vN`. Every release
states its contract version, ships it as `contract-version.txt`, and tags its
container image accordingly — so you can pull the right one without guessing:

```bash
# the contract version your controller speaks: test/contract/VERSION in the beskar7 repo
docker pull ghcr.io/beskar7/beskar7-inspector:contract-v5
```

Images from v0.5.1 on are published under `ghcr.io/beskar7`. Images up to v0.5.0
stay at their old path, `ghcr.io/projectbeskar/beskar7-inspector`.

The image carries both files at `/vmlinuz` and `/initrd.img` (convenient for
air-gapped mirrors). It has no base image and nothing to run, so copy the files out
of it:

```bash
cid=$(docker create ghcr.io/beskar7/beskar7-inspector:contract-v5)
docker cp $cid:/vmlinuz . && docker cp $cid:/initrd.img . && docker rm $cid
```

Building from source is still supported — see [Build, test, lint](#build-test-lint).

## How it works (contract v5)

Beskar7 renders a per-host iPXE script that boots this image with the `beskar7.*`
parameters on the kernel cmdline. The inspector then runs two phases:

1. **Enroll & inspect** (always) — parse the cmdline, probe hardware from
   firmware truth (SMBIOS/DMI via `/sys/firmware/dmi/tables`, plus `/sys` and
   `/proc`), select a target disk, and `POST` the report to the controller over
   verified TLS (success is `202 Accepted`). `--dry-run` stops here.
2. **Provision** (when bootstrap data is ready) — `GET` the CAPI bootstrap
   user-data and the host's network data (if any; a `409` refusal fails the
   host before the disk is touched), stream the digest-pinned whole-disk OS image (a Kairos or cloud raw image)
   onto the selected disk while verifying its SHA-256, register a UEFI boot
   entry for the image's ESP loader, inject a per-host cloud-config (carrying
   the join secret), the provider-id and the network data into the image's
   `COS_OEM` partition, and `reboot(2)` into
   the provisioned OS.

   With `beskar7.layout=generic` (v5, for Ubuntu, Debian or RHEL-like cloud
   images) there is no `COS_OEM`. The inspector adds an 8 MiB partition at the
   end of the disk, formats it vfat with the label `CIDATA`, and writes `user-data` (the bootstrap data, verbatim),
   `meta-data` (`instance-id`, `provider-id` and `local-hostname` from
   `beskar7.hostname`) and `network-config` (the network data, when there is
   any) to it, which cloud-init's NoCloud datasource reads on first boot. The
   space between the image and the drive stays free for `growpart`. On a GPT
   image the backup GPT moves to the end of the disk first, and the drive gets
   a basic data entry named `CIDATA`. On an MBR image the drive takes a free
   primary slot with type `0x0e`; an MBR image with no free primary slot, or on
   a disk larger than MBR can address (2^32 sectors, 2 TiB with 512-byte
   sectors), fails the deploy, so use a GPT image on such disks. An image with
   neither table fails the deploy. If a step after the drive was added fails,
   the drive is zeroed and its table entry removed; when the drive could not be
   unmounted, the entry is kept so a release wipe still finds and zeroes it.

   The boot entry starts the removable-media loader for the inspector's
   architecture, `\EFI\BOOT\BOOTX64.EFI` on x86_64 and `\EFI\BOOT\BOOTAA64.EFI`
   on aarch64; an image whose ESP lacks it fails the deploy. An existing entry
   that already starts that loader on that partition is reused; otherwise the
   previous `beskar7` entry is overwritten, or a new one created. It goes in
   `BootOrder` right after the network entries that lead it (counting only
   entries the firmware boots on its own), or first when the boot order doesn't
   start with network. A firmware that refuses the NVRAM write (boot order locked
   in setup, NVRAM full) is logged and left to find the loader itself; legacy
   BIOS boots and images without an ESP skip the step. Another disk carrying a
   partition with the same GUID is logged, since the firmware may boot either.

   Some AMI Aptio versions rebuild `BootOrder` at every POST and drop that
   entry; with their built-in EFI Shell first, every boot ends in the Shell. For
   that case, when the image has no `startup.nsh` of its own, the inspector also
   writes a random per-deploy marker `\EFI\beskar7\<random>.id` and a
   `startup.nsh` at the ESP root — both or neither. The script looks for the
   marker on `FS0:`–`FS31:` and starts the loader there, or says no disk matched
   and stops at the Shell prompt. An image's own `startup.nsh` (at the root, in
   `\EFI\BOOT\` or in `\EFI\tools\`, where the Shell looks) is left in place, and
   that is logged; one of ours from an earlier deploy (an image captured from a
   provisioned disk) is recognised by its `# Written by beskar7-inspector`
   comment and replaced. The fallback is optional: a full or read-only ESP skips
   it with a warning; any other write error fails the deploy. Limit: the Shell
   runs the *first* `startup.nsh` it finds, so one on an earlier mapping (BMC
   virtual media, another disk) runs instead, and it only sees disks the
   firmware connected before starting the Shell.

**Clean mode** (`beskar7.mode=clean`, v4.4): when a released host has
`spec.cleaning.mode: Metadata`, the controller boots the inspector in clean mode
instead. It brings up the network, waits for the disk list to settle, and zeroes
the first and last 8 MiB of every eligible disk (the same eligibility as target
selection: physical, non-removable, writable, not backing the ramdisk) and of
every partition on it. That removes the partition tables, the GPT backup, and
filesystem/RAID/LVM signatures, so nothing old mounts, assembles or boots. This
is **not** a secure erase: the data blocks in between, including the previous
`COS_OEM` files and join secret, stay recoverable from the raw disk. After the
wipe it lists the disks again. If every disk was wiped it `POST`s
`/api/v1/cleaned` and powers off. If any disk failed, none was found, or a new
eligible disk appeared, it `POST`s `/api/v1/clean-failed` and parks, and the
controller holds the host until the operator acts. It never inspects, fetches
bootstrap data or writes an image. The wipe only runs as PID 1; `--dry-run`
lists what it would wipe and touches nothing.

**Inspect mode** (`beskar7.mode=inspect`, since v4.5): to onboard a host before any
claim, the controller boots the inspector with only the callback parameters. It
brings up the network (DHCP), probes the hardware, picks the disk a claim without
a pin would write (but never writes it), `POST`s the report and powers off. No
eligible disk is not a failure. If the network doesn't come up or the report is
not accepted, it also powers off. While the controller can't be reached it keeps
retrying the report within `beskar7.timeout` (30 minutes by default). A boot
whose cmdline can't be parsed parks, since the inspector can't tell it's an
inspect boot. Two different `beskar7.mode` values on one cmdline are refused. It never
calls any other endpoint, fetches an image, or touches a disk, the ESP or the UEFI
boot entries.

Every report (both modes) also carries the optional fields added in v4.5
`contractVersion`, `systemUUID` (SMBIOS Type 1), `bootMACAddress` (the NIC the
inspector brought up) and `targetDisk` (the selected disk). A value the inspector
can't determine is left out.

```
power on → PXE → controller-rendered iPXE → inspector
              Phase 1: probe → POST report (202)
              Phase 2: GET bootstrap + network-data → write image (digest-verified)
                       → UEFI boot entry for the ESP → inject COS_OEM config
                         (generic: → CIDATA config drive instead)
                       → reboot → target OS
```

The wire contract — endpoints, cmdline parameters, the report schema, the
digest-pinning trust model, and the disk/`COS_OEM` behavior — is specified in
[`docs/inspector-contract.md`](https://github.com/beskar7/beskar7/blob/main/docs/inspector-contract.md)
in the beskar7 repo (the **source of truth**). This repo implements contract
**v5** (`CONTRACT_VERSION` in `src/lib.rs`).

## Console output

The inspector prints one line per step to every active console (each device in
`/sys/class/tty/console/active`), so the VGA remote view and the serial console
show the same thing:

```
[    4.812] beskar7: network: DHCP lease 10.0.0.17/24 on eno1 from 10.0.0.1, gateway 10.0.0.1, 1 DNS servers
[    5.604] beskar7: inspect: report accepted
[    5.711] beskar7: bootstrap: not ready yet (callback returned HTTP 404), next try in 5s (1/360)
[   41.230] beskar7: image: 1.2 GiB / 4.0 GiB (30%), 48.0 MiB/s
```

The timestamp is the same monotonic clock the kernel stamps its own messages with.
The word after `beskar7:` is the step: `boot`, `modules`, `network`, `inspect`,
`disk`, `callback`, `bootstrap`, `image`, `deploy`, `esp` or `clean`. Image
progress is printed at most every 5 seconds, because serial is slow.

To see the output on a serial console, the kernel cmdline needs a `console=` for
it, e.g. `console=tty0 console=ttyS0,115200n8`. beskar7 renders one per entry of
`spec.inspector.console` on the `PhysicalHost`. It also renders `loglevel=5`,
which keeps the kernel's print of its cmdline, token included, off the consoles
while kernel warnings, such as missing firmware, still show; it does not hide the
inspector's lines.

`beskar7.debug=true` adds detail: each NIC and disk the probe found, why each disk
candidate was skipped, each kernel module, each DHCP message, and each callback
request with its status and duration.

No line ever carries the bearer token, the bootstrap user-data, the network data
or the raw cmdline. Callback requests are logged by method and route only, never
headers or bodies, and image URLs lose their userinfo and query string. Log
records from dependencies (`ureq`, `rustls`) are dropped.

## Hardware support

The image boots Alpine's `linux-lts` kernel, which builds its storage and network
drivers as modules. The initramfs ships a curated set of them
([`modules.list`](modules.list)) and loads all of them at startup. A driver whose
hardware is absent binds nothing.

| Kind | Families | Drivers |
|---|---|---|
| Storage | SATA (AHCI; legacy Intel PIIX/ICH) | `ahci`, `ata_piix` |
| | NVMe | `nvme` |
| | SAS HBAs and RAID: Broadcom/LSI MegaRAID, SAS2/SAS3 HBAs, SAS4 Tri-Mode; Microchip SmartPQI (HPE Smart Array Gen10+); HPE Smart Array before Gen10; Adaptec | `megaraid_sas`, `mpt3sas`, `mpi3mr`, `smartpqi`, `hpsa`, `aacraid` |
| | SCSI disks (SATA, SAS and RAID volumes appear as `/dev/sdX`) | `sd_mod` |
| | Virtual: virtio, VMware PVSCSI | `virtio_blk`, `virtio_scsi`, `vmw_pvscsi` |
| Network | Intel 1/2.5/10/25/40/100GbE | `e1000`, `e1000e`, `igb`, `igc`, `ixgbe`, `i40e`, `ice` |
| | Broadcom NetXtreme, NetXtreme II, NetXtreme-C/E | `tg3`, `bnx2`, `bnx2x`, `bnxt_en` |
| | NVIDIA/Mellanox ConnectX-3 and ConnectX-4+ | `mlx4_en`, `mlx5_core` |
| | Realtek | `r8169` |
| | Marvell/QLogic FastLinQ, Emulex OneConnect, Marvell/Aquantia AQtion, AMD/Solarflare, Chelsio T4–T6, Cisco UCS VIC | `qede`, `be2net`, `atlantic`, `sfc`, `cxgb4`, `enic` |
| | Virtual: virtio, VMware vmxnet3 | `virtio_net`, `vmxnet3` |
| Filesystem | ext4 (for the image's `COS_OEM` partition) | `ext4` |
| | FAT (for the image's ESP: the loader check and the `startup.nsh` fallback; the `CIDATA` config drive) | `vfat`, `nls_cp437`, `nls_ascii` |
| | efivarfs (for the disk's UEFI boot entry) | `efivarfs` |

Drivers that need device firmware get it from the image. At build time, every
firmware file the shipped modules declare is copied into `/lib/firmware`, where
the kernel loads it directly.

The image has been boot-tested on QEMU's emulated NVMe, AHCI, PIIX and PVSCSI
controllers and its igb, e1000e, e1000, vmxnet3 and virtio NICs. On physical
hardware only `i40e` (Intel X710) and NVMe have run, on the server in Beskar7's
[tested hardware](https://github.com/beskar7/beskar7/blob/main/docs/hardware-compatibility.md#tested-hardware) list, with
inspector v0.7.0. The other drivers are the kernel's upstream drivers and have
not been tested on physical hardware by this project, nor has firmware loading
on a real card.

**If your NIC or storage controller is missing,** the console shows
`no network interface found` or `no eligible target disk found`. Please
[open an issue](https://github.com/beskar7/beskar7/issues) and
include the output of `lspci -nn` from that host. Boot any Linux live image to
get it.

### Kernel licensing

`vmlinuz` and the kernel modules in `initrd.img` are the Linux kernel, taken unmodified
from Alpine's `linux-lts` package and licensed under GPL-2.0 with the Linux syscall note.
Each release publishes their complete corresponding source from the same places as the
binaries:

- the release asset `linux-lts-<version>-source.tar`, which holds the upstream kernel
  source, Alpine's patches, configuration and build recipe, and the files that select
  which modules ship;
- the image `ghcr.io/beskar7/beskar7-inspector:<release>-source`.

`kernel-source.txt` names the exact package and the Alpine commit it was built from. The
license texts are in [`licenses/kernel/`](licenses/kernel/), and ship in the image and in
`initrd.img` at `/licenses/kernel/` and in the release asset `kernel-licenses.tar.gz`.

The modules carry Alpine's module signatures, made with the signing key of Alpine's
kernel build. This project does not hold that key, and the published source does not
contain it, so a module rebuilt from that source is not signed with it.

Releases up to v0.5.1 have the same source attached to their release pages. Their images
also contain an Alpine userland, whose source is attached as
`alpine-userland-<release>-source.tar`.

### Firmware licensing

The firmware in `initrd.img` is not covered by this project's Apache-2.0
license. It comes unmodified (only decompressed) from Alpine's `linux-firmware-*`
packages, which repackage the upstream
[linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git)
repository. Each file is redistributed under the terms its vendor set.

Those license texts ship with the firmware. They are vendored in
[`firmware-licenses/`](firmware-licenses/): the `LICENCE.*`/`LICENSE.*` files,
plus the `WHENCE` entries that map each shipped file to its license. Their
upstream source and tag are recorded in that directory's README. The texts are
copied:

- into `initrd.img` at `/lib/firmware/LICENSES/`, beside the firmware;
- into the container image at `/firmware-licenses/`.

The image build fails if it would ship a firmware file that those `WHENCE`
entries do not cover.

### Package versions

The base images are pinned by digest, but the build installs the kernel, the
firmware and the build tools with `apk add` from the live Alpine repositories.
Each build records what it installed in `packages.tsv`: every package of both
build stages with its version, its aports commit and the apk checksum that pins
its contents. It ships in `initrd.img` at `/licenses/packages.tsv`, in the
image at `/packages.tsv` and as a release asset. This identifies the inputs of a build; it does not make
the build bit-for-bit reproducible.

### Rust licensing

`/init` is a static binary. It links the Rust crates in `Cargo.lock` that the
build for `x86_64-unknown-linux-musl` uses, and parts of the Rust toolchain: the
standard library, musl libc, LLVM libunwind and LLVM compiler-rt start files. All
are under permissive licences. Their texts ship in `initrd.img` and the image:

- `/licenses/rust/`: each linked crate's licence and notice files, collected at
  build time by [`scripts/rust-licenses.sh`](scripts/rust-licenses.sh), with an
  index in `CRATES.tsv`. The build fails if a linked crate ships no licence file;
  the same check runs in CI on every pull request.
- `/licenses/rust-toolchain/`: the toolchain's texts, described in
  [`licenses/rust-toolchain/README.md`](licenses/rust-toolchain/README.md).

Each release also attaches them as `rust-licenses.tar.gz`, and the firmware
licence texts as `firmware-licenses.tar.gz`.

The inspector's own licence is at `/licenses/beskar7-inspector/LICENSE` in
`initrd.img`, and at `/LICENSE` in the image.

## Security posture

- **Verified TLS** to the callback (rustls, CA delivered on the cmdline); no
  insecure-skip-verify on the report/bootstrap path.
- The **target image is integrity-checked by content digest**, not TLS — it may
  be served over plain HTTP and is gated by `beskar7.target-digest`; the inspector
  never boots a non-matching image. It writes the image to disk as it downloads it,
  so after a mismatch the bytes already written stay on the disk: it reports the
  failure, injects no join secret, registers no boot entry and stops without
  rebooting, but it does not make the disk unbootable. Beskar7's
  [security policy](https://github.com/beskar7/beskar7/blob/main/SECURITY.md#known-limitations-by-design-not-vulnerabilities)
  says how to handle such a host.
- The **join secret** is written only to a `0600`/root file on the verified
  `COS_OEM` partition (or, for `beskar7.layout=generic`, to `user-data` on the
  `CIDATA` config drive the inspector adds to the target disk; vfat has no file
  modes, so it is readable by whoever can mount the drive), held in zeroizing buffers, and pinned out of swap with
  `mlockall`. The bearer token, boot nonce, full cmdline, and user-data are never
  logged.
- Device identity is re-verified (`st_rdev`) before every destructive write, so a
  repointed `/dev` node cannot redirect the image or the join secret.

## Build, test, lint

```bash
cargo test --all-targets                       # unit + contract tests
cargo fmt --all -- --check                     # formatting (CI-enforced)
cargo clippy --all-targets -- -D warnings      # lint (CI-enforced)
make check                                     # all three of the above
make image                                     # build build/vmlinuz + build/initrd.img
make test-vm                                   # boot the image in QEMU (Phase 1 smoke)
```

`make image` produces the two boot files (`build/vmlinuz`, `build/initrd.img`)
from the multi-stage `Dockerfile`: it builds the static binary, assembles a
minimal initramfs (the binary as `/init`, the curated kernel modules and the
firmware they declare, and the mountpoints it needs), and
takes the kernel from Alpine's `linux-lts`. An operator serves these two files to
the boot infrastructure the controller's iPXE script points at.

> **Status:** the inspector implements contract v5 (the provisioning-complete
> and provision-failed callbacks, clean mode, inspect mode and the `Generic`
> config drive). This repository's CI runs `cargo fmt --check`, `cargo clippy
> -D warnings`, `cargo test --all-targets` (unit and contract-fixture tests), a
> build on the minimum supported Rust version, and a byte-for-byte check of the
> vendored contract fixtures against Beskar7's `contract/v5` tag. No CI job
> boots the image, here or in Beskar7: Beskar7's end-to-end jobs use a
> simulator, `cmd/mock-inspector`, instead. `make test-vm` boots the image in
> QEMU by hand and stops after cmdline parsing, without a live controller. Full
> runs (PXE, inspect, write, reboot) are done by hand, in the maintainers' VM lab
> and on the server in Beskar7's
> [tested hardware](https://github.com/beskar7/beskar7/blob/main/docs/hardware-compatibility.md#tested-hardware) list,
> last with inspector v0.7.0.

## Layout

```
src/cmdline.rs      parse /proc/cmdline into the beskar7.* params
src/probe/          native hardware probing (SMBIOS/DMI + /sys + /proc)
src/report.rs       serde structs that serialize to the contract report schema
src/client.rs       rustls callback client: POST report (202), GET bootstrap
src/image.rs        digest-pinned streaming target-image fetch
src/logger.rs       console logger: every active console, one line format
src/target_disk.rs  target-disk selection
src/clean.rs        clean mode: zero both ends of every eligible disk and partition
src/esp.rs          locate the EFI System Partition (GPT type GUID) on the target disk
src/efiboot.rs      register the disk's UEFI boot entry over efivarfs (native efibootmgr)
src/oem.rs          locate the COS_OEM partition on the target disk
src/gpt.rs          GPT editing: move the backup header, add/remove a partition
src/mbr.rs          MBR editing: add/remove a primary partition at the end of the disk
src/partition_table.rs  the image's GPT or MBR, for the config drive
src/config_drive.rs the Generic layout's CIDATA config drive: place, find, meta-data
src/deploy.rs       whole-disk write + ESP loader check + COS_OEM or config drive inject + reboot
src/run.rs          the PID-1 two-phase pipeline
src/main.rs         thin PID-1 entrypoint over run::run
tests/contract.rs   golden-fixture report round-trip (shared with beskar7)
modules.list        the curated kernel modules the image ships
firmware-licenses/  licence texts + WHENCE mapping for the shipped firmware
licenses/kernel/    the kernel's license texts and where its source is published
licenses/rust-toolchain/  licence texts of the Rust toolchain parts linked into /init
scripts/            collects the kernel source each release publishes, and the
                    licence texts of the crates linked into /init
```

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the inspector's build and test steps and points to
the project-wide guide. Open issues in [`beskar7/beskar7`](https://github.com/beskar7/beskar7/issues), and report
vulnerabilities privately as [SECURITY.md](SECURITY.md) describes. The project's
[governance](https://github.com/beskar7/beskar7/blob/main/GOVERNANCE.md),
[maintainers](MAINTAINERS.md) and [Code of Conduct](CODE_OF_CONDUCT.md) are shared with `beskar7`.

## License

Copyright 2026 The Beskar7 Authors.

The inspector is licensed under the [Apache License, Version 2.0](LICENSE). The boot
artifacts also carry third-party components under their own licenses: the Linux kernel
and its modules (see [Kernel licensing](#kernel-licensing)), the firmware described in
[Firmware licensing](#firmware-licensing), and the Rust crates and toolchain parts
linked into `/init` (see [Rust licensing](#rust-licensing)).
