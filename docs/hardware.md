# Hardware support

The image boots Alpine's `linux-lts` kernel, which builds its storage and network
drivers as modules. The initramfs ships a curated set of them
([`modules.list`](../modules.list)) and loads all of them at startup. A driver whose
hardware is absent binds nothing.

| Kind | Families | Drivers |
|---|---|---|
| Storage | SATA (AHCI; legacy Intel PIIX/ICH) | `ahci`, `ata_piix` |
| | NVMe | `nvme` |
| | SAS HBAs and RAID: Broadcom/LSI MegaRAID (Dell PERC and others), SAS2/SAS3 HBAs, SAS4 Tri-Mode; Microchip SmartPQI (HPE Smart Array Gen10+); HPE Smart Array before Gen10; Adaptec | `megaraid_sas`, `mpt3sas`, `mpi3mr`, `smartpqi`, `hpsa`, `aacraid` |
| | SCSI disks (SATA, SAS and RAID volumes appear as `/dev/sdX`) | `sd_mod` |
| | Virtual: virtio, VMware PVSCSI | `virtio_blk`, `virtio_scsi`, `vmw_pvscsi` |
| Network | Intel 1/2.5/10/25/40/100GbE | `e1000`, `e1000e`, `igb`, `igc`, `ixgbe`, `i40e`, `ice` |
| | Broadcom NetXtreme, NetXtreme II, NetXtreme-C/E | `tg3`, `bnx2`, `bnx2x`, `bnxt_en` |
| | NVIDIA/Mellanox ConnectX-3 and ConnectX-4+ | `mlx4_en`, `mlx5_core` |
| | Realtek | `r8169` |
| | Marvell/QLogic FastLinQ, Emulex OneConnect, Marvell/Aquantia AQtion, AMD/Solarflare, Chelsio T4 to T6, Cisco UCS VIC | `qede`, `be2net`, `atlantic`, `sfc`, `cxgb4`, `enic` |
| | Virtual: virtio, VMware vmxnet3 | `virtio_net`, `vmxnet3` |
| Filesystem | ext4 (for the image's `COS_OEM` partition) | `ext4` |
| | FAT (for the image's ESP: the loader check and the `startup.nsh` fallback; the `CIDATA` config drive) | `vfat`, `nls_cp437`, `nls_ascii` |
| | efivarfs (for the disk's UEFI boot entry) | `efivarfs` |

Which names can pin a disk on each kind of controller is in
[Pinning the target disk](how-it-works.md#pinning-the-target-disk).

Drivers that need device firmware get it from the image. At build time, every
firmware file the shipped modules declare is copied into `/lib/firmware`, where
the kernel loads it directly.

The image has been boot-tested on QEMU's emulated NVMe, AHCI, PIIX, PVSCSI and
MegaRAID controllers and its igb, e1000e, e1000, vmxnet3 and virtio NICs. On physical
hardware only `i40e` (Intel 10 GbE) and NVMe have run, on the servers in Beskar7's
[tested hardware](https://github.com/beskar7/beskar7/blob/main/docs/hardware-compatibility.md#tested-hardware) list, which
names the inspector version each one ran. The other drivers are the kernel's upstream drivers and have
not been tested on physical hardware by this project, nor has firmware loading
on a real card.

**If your NIC or storage controller is missing,** the console shows
`beskar7: boot: run failed: no network interface found` or
`beskar7: boot: run failed: no eligible target disk found`. For what the
controller shows in each case, see Beskar7's
[When a driver is missing](https://github.com/beskar7/beskar7/blob/main/docs/hardware-compatibility.md#when-a-driver-is-missing). Please
[open an issue](https://github.com/beskar7/beskar7/issues) and
include the output of `lspci -nn` from that host. Boot any Linux live image to
get it.
