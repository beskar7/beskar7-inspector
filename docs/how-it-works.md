# How it works

Beskar7 renders a per-host iPXE script that boots this image with the `beskar7.*`
parameters on the kernel cmdline. The inspector then runs two phases:

1. **Enroll & inspect** (always): parse the cmdline, probe hardware from
   firmware truth (SMBIOS/DMI via `/sys/firmware/dmi/tables`, plus `/sys` and
   `/proc`), select a target disk ([Pinning the target disk](#pinning-the-target-disk),
   [Describing the target disk](#describing-the-target-disk)),
   and `POST` the report to the controller over verified TLS (success is
   `202 Accepted`). `--dry-run` stops here.
2. **Provision** (when bootstrap data is ready): `GET` the CAPI bootstrap
   user-data and the host's network data (if any; a `409` refusal fails the
   host before the disk is touched), stream the digest-pinned whole-disk OS image (a Kairos or cloud raw image)
   onto the selected disk while verifying its SHA-256, register a UEFI boot
   entry for the image's ESP loader, inject a per-host cloud-config (carrying
   the join secret), the provider-id and the network data into the image's
   `COS_OEM` partition, and `reboot(2)` into
   the provisioned OS.

   With `beskar7.handoff=power-off` (v5.2, on every claim boot from a v5.2
   controller) the inspector does not reboot. After the `2xx` on
   `/provisioned` it sets `BootNext` to the disk's boot entry and powers the
   host off. The controller then waits for any pre-boot hook and powers the host
   on, and the firmware boots the disk once even if PXE comes first in
   `BootOrder`. If `BootNext` can't be written (no boot entry, legacy BIOS boot,
   NVRAM refused), the inspector logs it and still powers off. If the power-off
   fails, the inspector parks and the controller forces the host off. The
   inspector refuses any other `beskar7.handoff` value before it calls an
   endpoint or touches a disk. Clean and inspect boots ignore the parameter.

   Since v0.10.0 (v5.3) the image can also come from an OCI registry, with
   `beskar7.target=oci://<registry>/<repository>[:<tag>]` and
   `beskar7.target-digest` set to the digest of its manifest. Such an image
   uses the neutral `rawdisk` media types or KubeSwift's, never a mix. It is
   stored in chunks, so only the parts of the disk that hold data are
   downloaded. With the neutral names it can also be one layer with the whole
   disk, as a plain `oras push` makes it: its size is then the disk size, no
   config is needed, and the zeros are downloaded too. The inspector fetches
   the manifest by digest (the tag is only logged) and checks it, the image
   config and the disk size before it opens the disk. It then zeroes every
   range up to the image size that no chunk covers, since the disk can hold a
   previous tenant's data, and streams each chunk to its offset while verifying
   its size and SHA-256. A broken request is tried up to three times, each time
   from the start of its layer; a digest mismatch fails the deploy at once. All
   requests together have two hours, the time an http(s) image gets. The
   registry must allow anonymous pulls. It is tried over https first, then over
   plain http when no TLS connection can be made. Redirects are followed (at
   most five per request), and the registry token is never sent to another
   host. A redirect or token realm on another host than the registry's is
   refused when it has a loopback or link-local address. The 16 GiB limit of
   http(s) images does not apply.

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
   `startup.nsh` at the ESP root, both or neither. The script looks for the
   marker on `FS0:` to `FS31:` and starts the loader there, or says no disk matched
   and stops at the Shell prompt. An image's own `startup.nsh` (at the root, in
   `\EFI\BOOT\` or in `\EFI\tools\`, where the Shell looks) is left in place, and
   that is logged; one of ours from an earlier deploy (an image captured from a
   provisioned disk) is recognised by its `# Written by beskar7-inspector`
   comment and replaced. The fallback is optional: a full or read-only ESP skips
   it with a warning; any other write error fails the deploy. Limit: the Shell
   runs the *first* `startup.nsh` it finds, so one on an earlier mapping (BMC
   virtual media, another disk) runs instead, and it only sees disks the
   firmware connected before starting the Shell.

`beskar7.timeout` (seconds, 30 minutes by default) is one time budget for the whole
run, counted from the start of the inspector, so driver loading and DHCP use it
too. While the controller can't be reached, the inspector keeps retrying the
report and the network data fetch until the budget runs out. The wait for
bootstrap data stops at the same deadline. A `401` or another refusal stops the
run at once. If an earlier step used up the budget, each later call still gets one
round of up to 5 tries, so a run can end a few minutes past the deadline. The
budget doesn't limit the image write or the callbacks after it, and clean mode
ignores it.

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
controller holds the host until the operator acts. The same goes for a multipath
NVMe drive without a live path: nothing can open it, so its data is still there.
It never inspects, fetches bootstrap data or writes an image. The wipe only runs
as PID 1; `--dry-run` lists what it would wipe and touches nothing.

**Inspect mode** (`beskar7.mode=inspect`, since v4.5): to onboard a host before any
claim, the controller boots the inspector with only the callback parameters. It
brings up the network (DHCP), probes the hardware, picks the disk a claim without
a pin would write (but never writes it), `POST`s the report and powers off. No
eligible disk is not a failure. If the network doesn't come up or the report is
not accepted, it also powers off. While the controller can't be reached it keeps
retrying the report within `beskar7.timeout`. A boot
whose cmdline can't be parsed parks, since the inspector can't tell it's an
inspect boot. Two different `beskar7.mode` values on one cmdline are refused. It never
calls any other endpoint, fetches an image, or touches a disk, the ESP or the UEFI
boot entries.

Every report (both modes) also carries the optional fields added in v4.5
`contractVersion`, `systemUUID` (SMBIOS Type 1), `bootMACAddress` (the NIC the
inspector brought up) and `targetDisk` (the selected disk). A value the inspector
can't determine is left out.

Since v5.1 every report also has `pciDevices`: every PCI function under
`/sys/bus/pci/devices`, bridges and virtual functions included, sorted by
address, with its vendor, device and class IDs and its NUMA node (`-1` when it
can't be read or the kernel doesn't know it). The probe reads only the `vendor`,
`device`, `class` and `numa_node` files. The list is complete or `[]`: a function
removed during the scan (`ENOENT` or `ENODEV`) is skipped, and any other error
reading an ID, a value that isn't the expected hex, or more than 2048 functions
sends `[]` and logs why.

```
power on → PXE → controller-rendered iPXE → inspector
              Phase 1: probe → POST report (202)
              Phase 2: GET bootstrap + network-data → write image (digest-verified)
                       → UEFI boot entry for the ESP → inject COS_OEM config
                         (generic: → CIDATA config drive instead)
                       → reboot → target OS
                         (handoff=power-off: → BootNext → power off,
                          the controller powers on → target OS)
```

The wire contract (endpoints, cmdline parameters, the report schema, the
digest-pinning trust model, and the disk/`COS_OEM` behavior) is specified in
[`docs/inspector-contract.md`](https://github.com/beskar7/beskar7/blob/main/docs/inspector-contract.md)
in the beskar7 repo (the **source of truth**). This repo implements contract
**v5.5** (`CONTRACT_VERSION` in `src/lib.rs`).

## Pinning the target disk

Without a pin the inspector writes to the smallest eligible disk. `beskar7.disk`
(`Beskar7Machine.spec.targetDisk`) pins one disk. The inspector then uses that disk or
fails the run. It never falls back to another one. The pin is one of:

- a kernel name, `nvme0n1` or `/dev/nvme0n1`. The kernel hands these out in the order it
  finds the disks, so on a host with several disks the name can move to another disk.
- since v0.9.0, a `/dev/disk/by-id/...` or `/dev/disk/by-path/...` link.

The initramfs has no udev, so the links don't exist in it. The inspector computes from
sysfs the names udev gives each disk, and takes the disk whose name equals the pin
exactly. Copy the name from `ls -l /dev/disk/by-id /dev/disk/by-path` in an OS running on
that host. These names work:

| Disk | `/dev/disk/by-id/` | `/dev/disk/by-path/` |
|---|---|---|
| NVMe | `nvme-eui.<id>`, `nvme-uuid.<id>`, `nvme-nvme.<id>`, `nvme-<model>_<serial>_<namespace>`, `nvme-<model>_<serial>` (namespace 1 only) | `pci-<address>-nvme-<namespace>` |
| SATA | `ata-<model>_<serial>`, `wwn-0x<id>`, `scsi-3<id>` | `pci-<address>-ata-<port>.<device>`, `pci-<address>-ata-<port>` (first device on the port only) |
| SAS, and volumes of a RAID controller | `wwn-0x<id>`, `scsi-3<id>` | `pci-<address>-scsi-0:<channel>:<target>:<lun>`, not behind a SAS HBA (see below) |
| virtio | `virtio-<serial>` | `pci-<address>`, `virtio-pci-<address>` |
| virtio SCSI, VMware PVSCSI | `wwn-0x<id>`, `scsi-3<id>` | `pci-<address>-scsi-0:<channel>:<target>:<lun>` |

These fail the run, and no disk is written:

- A name that no disk has. The console lists the names each disk has first, on lines like
  `beskar7: disk: /dev/sda has the links by-id/wwn-0x...`.
- A name that more than one disk has: two paths to the same disk, or two disks with the
  same serial. Use a by-path name, or a by-id name only one of them has.
- A partition link (`...-part1`).
- A link in any other directory. `/dev/disk/by-uuid` and `/dev/disk/by-label`, for example,
  name the disk's content, which the write replaces.
- A by-id name of another kind: `scsi-0`, `scsi-1`, `scsi-2`, `scsi-8`, `scsi-S`, `usb-`, `mmc-`,
  `dm-`, `md-`, `lvm-`.
- A by-path name of a disk behind a SAS HBA or expander (`...-sas-...`), Fibre Channel
  (`...-fc-...`), iSCSI (`ip-...`) or USB, of an NVMe drive the kernel runs in multipath mode, or of
  a controller with more than one SCSI host.

A SATA disk behind a SAS HBA has its `ata-` name only if the HBA passes on the drive's
identification data. If it doesn't, use the `wwn-` name.

## Describing the target disk

Since v0.10.0 (v5.4) the target disk can be described instead of pinned, with
`Beskar7Machine.spec.hardwareRequirements.targetDisk`. Each field that is set becomes a
cmdline parameter:

| Parameter | A disk matches when |
|---|---|
| `beskar7.disk-min-gb`, `beskar7.disk-max-gb` | its `sizeGB` is within the limits, both included |
| `beskar7.disk-type` | its `type` is the same: `HDD`, `SSD` or `NVMe` |
| `beskar7.disk-model` | its whole `model` fits the pattern, case included; `*` stands for any text, or none |

The values are the ones in the report's `disks[]`. `sizeGB` is in decimal GB, rounded down, so
a "2 TB" disk of 2,000,398,934,016 bytes fits `beskar7.disk-max-gb=2000`. The model is
percent-encoded on the cmdline (`ACME%20SSD*`).

The inspector takes the smallest eligible disk that meets every parameter given. When none does,
it sends the report without `targetDisk`, fails the run with `no disk matches the requirements`
and writes nothing. The console then says what each eligible disk missed:

```
beskar7: disk: /dev/sda does not match: 240 GB is below the minimum of 400 GB
```

An invalid value fails the run the same way, with `invalid target disk requirements`. So does
any of these parameters next to `beskar7.disk`. Clean and inspect boots ignore all four.
