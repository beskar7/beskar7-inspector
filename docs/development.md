# Development

## Build, test, lint

```bash
cargo test --all-targets                       # unit + contract tests
cargo fmt --all -- --check                     # formatting (CI-enforced)
cargo clippy --all-targets -- -D warnings      # lint (CI-enforced)
make check                                     # all three of the above
make image                                     # build build/vmlinuz + build/initrd.img
make test-vm                                   # boot the image in QEMU (Phase 1 smoke)
make test-block-device                         # write a sparse OCI image to loop devices, needs sudo (CI-enforced)
```

`make image` produces the two boot files (`build/vmlinuz`, `build/initrd.img`)
from the multi-stage `Dockerfile`: it builds the static binary, assembles a
minimal initramfs (the binary as `/init`, the curated kernel modules and the
firmware they declare, and the mountpoints it needs), and
takes the kernel from Alpine's `linux-lts`. An operator serves these two files to
the boot infrastructure the controller's iPXE script points at.

> **Status:** the inspector implements contract v5.5 (the provisioning-complete
> and provision-failed callbacks, clean mode, inspect mode, the `Generic`
> config drive, PCI devices in the report, the power-off handoff, `oci://`
> images, target disk requirements and the shorter callback CA). This repository's CI runs `cargo fmt --check`,
> `cargo clippy -D warnings`, `cargo test --all-targets` (unit and
> contract-fixture tests), a build on the minimum supported Rust version, and a byte-for-byte check of the
> vendored contract fixtures against Beskar7's `contract/v5.5` tag. No CI job
> boots the image, here or in Beskar7: Beskar7's end-to-end jobs use a
> simulator, `cmd/mock-inspector`, instead. `make test-vm` boots the image in
> QEMU by hand and stops after cmdline parsing, without a live controller. Full
> runs (PXE, inspect, write, reboot) are done by hand: in the maintainers' VM lab
> with release candidates, and on the servers in Beskar7's
> [tested hardware](https://github.com/beskar7/beskar7/blob/main/docs/hardware-compatibility.md#tested-hardware) list,
> which names the inspector version each one ran.

On a machine with udev, this compares the disk link names the inspector computes with
the ones udev made. It only reads:

```bash
cargo test --lib computed_names -- --ignored --nocapture
```

## Layout

```
src/cmdline.rs      parse /proc/cmdline into the beskar7.* params
src/probe/          native hardware probing (SMBIOS/DMI + /sys + /proc)
src/report.rs       serde structs that serialize to the contract report schema
src/client.rs       rustls callback client: POST report (202), GET bootstrap
src/image.rs        digest-pinned streaming target-image fetch
src/oci/            target images from an OCI registry: reference, registry client, manifest checks, chunked write
src/logger.rs       console logger: every active console, one line format
src/target_disk.rs  target-disk selection
src/disk_requirements.rs  parse the beskar7.disk-* parameters and match disks against them
src/disk_links.rs   resolve a /dev/disk/by-id or by-path pin from sysfs, without udev
src/clean.rs        clean mode: zero both ends of every eligible disk and partition
src/esp.rs          locate the EFI System Partition (GPT type GUID) on the target disk
src/efiboot.rs      register the disk's UEFI boot entry and set BootNext over efivarfs (native efibootmgr)
src/oem.rs          locate the COS_OEM partition on the target disk
src/gpt.rs          GPT editing: move the backup header, add/remove a partition
src/mbr.rs          MBR editing: add/remove a primary partition at the end of the disk
src/partition_table.rs  the image's GPT or MBR, for the config drive
src/config_drive.rs the Generic layout's CIDATA config drive: place, find, meta-data
src/deploy.rs       whole-disk write + ESP loader check + COS_OEM or config drive inject + reboot/power off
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
