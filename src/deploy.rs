//! Phase 2 deploy — write the digest-verified target image, inject the per-host
//! config, and reboot into the provisioned OS (contract §9.1 step 5).
//!
//! This is the **destructive** half of provisioning. It runs in five live steps,
//! each gated by the one before:
//!   1. [`write_image`] (§9.1 5.1–5.2) — stream the whole-disk OS image
//!      (`beskar7.target`) straight onto the block device chosen by
//!      [`crate::target_disk`], verifying it against `beskar7.target-digest`.
//!   2. [`reread_partition_table`] (§9.1 5.3) — `BLKRRPART` so the freshly-written
//!      image's partitions appear; the caller then locates the ESP
//!      ([`crate::esp`]) and `COS_OEM` ([`crate::oem`]).
//!   3. [`prepare_esp`] — mount the ESP (`vfat`, `nodev,nosuid,noexec`), check its
//!      [`ESP_LOADER_PATH`] loader exists, write the per-deploy marker and — unless
//!      the image ships one — the `startup.nsh` fallback, `fsync`, and unmount. The
//!      caller then registers the UEFI boot entry pointing at the loader
//!      ([`crate::efiboot`]). Runs before step 4 so a failure here leaves no join
//!      secret on disk.
//!   4. [`inject_oem_config`] (§9.1 5.3–5.4) — mount the `COS_OEM` partition
//!      (`nodev,nosuid,noexec`), write the per-host Kairos cloud-config
//!      (`99_beskar7.yaml`, carrying the CAPI join secret), the P2 provider-id
//!      artifact (`beskar7/provider-id`, `b7://<ns>/<host>` verbatim) and, when the
//!      host has any, the v4.3 network data (`beskar7/network-data`, removed
//!      when it has none), all
//!      `0600`/root, `fsync` files + directories, and unmount.
//!   5. [`reboot_now`] (§9.1 5.4) — `reboot(2)` into the provisioned OS.
//!
//! The image digest covers only the bytes streamed in step 1; the ESP and
//! `COS_OEM` writes happen after verification and do not affect it.
//!
//! ## The `startup.nsh` fallback
//! Some AMI Aptio versions rebuild `BootOrder` from their own setup priorities at
//! every POST, dropping the entry the inspector writes, and with the built-in EFI
//! Shell first it ends every boot in the Shell, which runs the first `startup.nsh`
//! it finds on a mapped filesystem. Unless the image ships a `startup.nsh` of its
//! own, [`prepare_esp`] writes a random per-deploy marker
//! `\EFI\beskar7\<marker>.id` and a `startup.nsh` at the ESP root — both or
//! neither — which looks for the marker on `FS0:`–`FS31:` and starts
//! [`ESP_LOADER_PATH`] there, or says so and stops at the Shell prompt. An image's
//! own script is left in place; one of ours from an earlier deploy (an image
//! captured from a provisioned disk) is recognised by its first comment and
//! replaced. The fallback is optional: a full or read-only ESP (`ENOSPC`, `EROFS`)
//! skips it with a warning, like a refused NVRAM write; any other write error
//! still fails the deploy.
//!
//! ## Identity, never a re-resolvable path (TOCTOU guard, §5 / §9.1 5.3)
//! Neither destructive operation trusts a `/dev/<kname>` path it could re-resolve
//! to the wrong device:
//!   * The **whole-disk write** opens `/dev/<kname>` once (`O_EXCL`), then checks
//!     the *held fd's* `st_rdev` against [`TargetDisk::dev_number`] and that it is a
//!     block device — the check and the write share one fd, so nothing can repoint
//!     the device between them. `O_EXCL` also fails `EBUSY` on a mounted-but-not-
//!     system disk rather than clobbering it.
//!   * The **`COS_OEM` and ESP mounts** do not mount a `/dev` path at all: each
//!     `mknod`s a private block node from the partition's enumerated `major:minor`
//!     ([`crate::oem::OemPartition::dev_number`], [`crate::esp::EspPartition::dev_number`])
//!     and mounts that, so the mount is bound to the exact kernel device enumerated
//!     on the target disk — immune to a `/dev` node being repointed between
//!     enumeration and mount.
//!
//! ## Bounded, RAM-free, digest-gated write (§8.1)
//! The image is streamed by [`crate::image::ImageFetcher::fetch_to`], hashing
//! incrementally (never buffering the multi-GB body) and returning `Ok` **only**
//! on a full-length digest match, bounded by `min(build max, disk capacity)`. On
//! any mismatch/short-read/size-breach the caller MUST NOT proceed to
//! mount/inject/reboot; the unbootable disk is recovered on the next attempt.
//! An `oci://` image (v5.3 §8.3) is bounded by the disk capacity alone and its
//! chunks are verified one by one ([`crate::oci`]).
//!
//! ## Mount lifetime & failure cleanup (§9.1 5.4–5.5, finding H2)
//! [`prepare_esp`] and [`inject_oem_config`] share one mount lifecycle
//! (`with_private_mount`). [`inject_oem_config`] **always unmounts `COS_OEM` before returning**, on
//! success or failure (falling back to a lazy `MNT_DETACH` if the eager unmount is
//! busy) — so the partition is never left mounted across a reboot or a drop to a
//! debug shell. On an inject failure it first removes the partial `99_beskar7.yaml`
//! (which may hold the join secret), the partial `beskar7/provider-id` and
//! `beskar7/network-data`, and *then* unmounts (§9.1 step 8). (Unlinking the partial
//! frees but does not wipe its ext blocks on the target disk; that freed-block
//! remanence is accepted — the secret lives on this disk by design, and the disk
//! is unbootable until the next attempt overwrites the whole device.)
//!
//! ## Secret hygiene (§9)
//! The image and its digest are public. The **CAPI join secret** flows through
//! [`inject_oem_config`] as the `user_data` bytes: it is written **only** to the
//! `0600`/root `99_beskar7.yaml` on the verified `COS_OEM` partition, never
//! logged, and never placed in a [`DeployError`] (every variant carries only
//! device paths / `major:minor` / public digests, all non-secret). The caller
//! zeroes its `user_data` buffer after [`inject_oem_config`] returns.

use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use nix::errno::Errno;
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sys::reboot::{reboot, RebootMode};
use nix::sys::stat::{makedev, mknod, Mode, SFlag};

use crate::config_drive::{
    ConfigDrive, CONFIG_DRIVE_LABEL, META_DATA_FILENAME, NETWORK_CONFIG_FILENAME,
    USER_DATA_FILENAME,
};
use crate::esp::EspPartition;
use crate::image::{ImageError, ImageFetcher, Sha256Digest};
use crate::logger::{TARGET_DEPLOY, TARGET_IMAGE};
use crate::oci::reference::{OciReference, OCI_SCHEME};
use crate::oci::OciImage;
use crate::oem::OemPartition;
use crate::target_disk::TargetDisk;

/// The per-host Kairos cloud-config filename injected into `COS_OEM`. The `99_`
/// prefix orders it after the image's baked-in OEM configs so it wins (§9.1 5.3).
const OEM_CONFIG_FILENAME: &str = "99_beskar7.yaml";
/// Subdirectory of the `COS_OEM` mount root holding the per-host artifacts
/// (contract §9.1 5.4). `beskar7/provider-id` here is `/oem/beskar7/provider-id`
/// once Kairos mounts `COS_OEM` at `/oem` on the provisioned OS.
const OEM_ARTIFACT_SUBDIR: &str = "beskar7";
/// The P2 provider-id artifact filename (contract §9.1 5.4). Holds the
/// `beskar7.provider-id` value (`b7://<ns>/<host>`) verbatim, so a *shared*
/// bootstrap stage can read a *per-host* kubelet `--provider-id` (D-014 P2).
const OEM_PROVIDER_ID_FILENAME: &str = "provider-id";
/// The v4.3 network data artifact filename (contract §9.1 5.4). Holds the
/// `/network-data` bytes verbatim; no extension, so Kairos does not load it as a
/// cloud-config.
const OEM_NETWORK_DATA_FILENAME: &str = "network-data";
/// Private mountpoint for the `COS_OEM` partition during injection. Created and
/// removed by [`inject_oem_config`]; on a fresh boot nothing else uses it.
const OEM_MOUNTPOINT: &str = "/run/beskar7-oem";
/// Private block-device node [`inject_oem_config`] creates from the enumerated
/// partition's `major:minor` and mounts — so the mount binds to the verified
/// device number, never a `/dev` path that could be repointed (§9.1 5.3).
const OEM_DEV_NODE: &str = "/run/beskar7-oem.dev";

/// The UEFI removable-media fallback loader for each supported architecture
/// (UEFI spec §3.5.1.1), keyed by Rust's `target_arch`, as a UEFI path relative to
/// the ESP root. Every bootable Kairos ESP carries the one for its architecture.
const REMOVABLE_LOADERS: [(&str, &str); 2] = [
    ("x86_64", r"\EFI\BOOT\BOOTX64.EFI"),
    ("aarch64", r"\EFI\BOOT\BOOTAA64.EFI"),
];

/// The loader the UEFI boot entry for the disk starts: the removable-media
/// loader for the architecture the inspector runs on. The inspector binary only
/// runs on its own architecture, so its `target_arch` is the machine's.
/// [`prepare_esp`] checks it exists before the entry is written, so an
/// image built for another architecture fails the deploy instead of producing a
/// boot entry the firmware cannot start.
#[cfg(target_arch = "x86_64")]
pub const ESP_LOADER_PATH: &str = REMOVABLE_LOADERS[0].1;
/// See the `x86_64` definition.
#[cfg(target_arch = "aarch64")]
pub const ESP_LOADER_PATH: &str = REMOVABLE_LOADERS[1].1;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("beskar7-inspector supports x86_64 and aarch64 only (no UEFI removable-media loader path for this architecture)");

/// The ESP subdirectory holding the per-deploy marker `startup.nsh` looks for.
const MARKER_DIR: &str = "beskar7";
/// The script the EFI Shell runs at start-up.
const STARTUP_NSH_FILENAME: &str = "startup.nsh";
/// Where the EFI Shell's default search path looks for `startup.nsh` on each
/// filesystem (EDK2: `\efi\tools\`, `\efi\boot\`, then the root). A script in any
/// of them means the image ships its own, which is left in place.
const STARTUP_NSH_DIRS: [&[&str]; 3] = [&["EFI", "tools"], &["EFI", "BOOT"], &[]];
/// The comment every `startup.nsh` the inspector writes carries (its second line),
/// so one left by an earlier deploy is told apart from an image's own and replaced.
const STARTUP_NSH_SIGNATURE: &str = "# Written by beskar7-inspector";
/// How many Shell filesystem mappings (`FS0:`–`FS31:`) the script scans.
const STARTUP_NSH_MAPPINGS: u32 = 32;

/// The partition a deploy-time mount opens. Names it in errors, and lets the
/// provision-failed reason tell the ESP check and the `COS_OEM` inject apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The Kairos `COS_OEM` partition (per-host config + artifacts).
    Oem,
    /// The EFI System Partition (loader check + `startup.nsh` fallback).
    Esp,
    /// The `CIDATA` config drive of the `Generic` layout (contract v5 §9.5).
    ConfigDrive,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Part::Oem => "COS_OEM",
            Part::Esp => "ESP",
            Part::ConfigDrive => "CIDATA",
        })
    }
}

/// How [`with_private_mount`] mounts one partition: a private device node and
/// mountpoint under `/run`, the filesystem type, its mount options, and whether
/// the mount is read-only.
struct PrivateMount {
    part: Part,
    node: &'static str,
    mountpoint: &'static str,
    fstype: &'static str,
    data: Option<&'static str>,
    read_only: bool,
}

/// The options every private mount carries, by the names the contract uses (§9.1 5.3, §9.5 step 3).
pub const MOUNT_OPTIONS: [&str; 3] = ["nodev", "nosuid", "noexec"];

/// The mount flag for a [`MOUNT_OPTIONS`] name.
fn mount_option_flag(option: &str) -> MsFlags {
    match option {
        "nodev" => MsFlags::MS_NODEV,
        "nosuid" => MsFlags::MS_NOSUID,
        "noexec" => MsFlags::MS_NOEXEC,
        _ => MsFlags::empty(),
    }
}

/// `COS_OEM` is ext2/3/4, which the ext4 driver mounts.
const OEM_MOUNT: PrivateMount = PrivateMount {
    part: Part::Oem,
    node: OEM_DEV_NODE,
    mountpoint: OEM_MOUNTPOINT,
    fstype: "ext4",
    data: None,
    read_only: false,
};

/// The ESP is FAT, written with the marker and the `startup.nsh` fallback.
/// The codepage and charset are explicit so the mount needs only the `nls_cp437`
/// and `nls_ascii` modules the initramfs ships, whatever the kernel's
/// `CONFIG_FAT_DEFAULT_*` defaults are (Alpine's iocharset is `utf8`).
const ESP_MOUNT: PrivateMount = PrivateMount {
    part: Part::Esp,
    node: "/run/beskar7-esp.dev",
    mountpoint: "/run/beskar7-esp",
    fstype: "vfat",
    data: Some("codepage=437,iocharset=ascii"),
    read_only: false,
};

/// The config drive is vfat, mounted like the ESP (contract v5 §9.5 step 3).
const CONFIG_DRIVE_MOUNT: PrivateMount = PrivateMount {
    part: Part::ConfigDrive,
    node: "/run/beskar7-cidata.dev",
    mountpoint: "/run/beskar7-cidata",
    fstype: "vfat",
    data: Some("codepage=437,iocharset=ascii"),
    read_only: false,
};

// BLKRRPART = _IO(0x12, 95): re-read a block device's partition table.
nix::ioctl_none!(blkrrpart, 0x12, 95);

/// Errors from the deploy path. All variants carry only non-secret material
/// (device paths, `major:minor` numbers, public digests, syscall errnos) — never
/// the join secret or image bytes — so logging a `DeployError` in full is safe (§9).
#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    /// A `/dev` node could not be opened (e.g. held exclusively, or permission
    /// denied).
    #[error("opening device {path}")]
    OpenTarget {
        /// The `/dev/<kname>` path.
        path: String,
        /// The underlying open error.
        #[source]
        source: std::io::Error,
    },
    /// The opened node is not a block device — refuse to touch it.
    #[error("device {path} is not a block device — refusing")]
    NotABlockDevice {
        /// The `/dev/<kname>` path.
        path: String,
    },
    /// The node's metadata could not be read to verify its identity.
    #[error("reading device {path} metadata")]
    Stat {
        /// The `/dev/<kname>` path.
        path: String,
        /// The underlying stat error.
        #[source]
        source: std::io::Error,
    },
    /// The device carried no `major:minor` to verify against, so identity cannot
    /// be confirmed — refuse rather than risk the wrong device (§5).
    #[error("device {path} has no recorded device number; cannot verify identity — refusing")]
    NoDeviceNumber {
        /// The `/dev/<kname>` path.
        path: String,
    },
    /// The opened node's `st_rdev` does not match the device selected/enumerated —
    /// the `/dev` node was repointed since. Refuse (§5 / §9.1 5.3 TOCTOU guard).
    #[error("device {path} identity changed since selection (expected dev {expected}, found {found}) — refusing")]
    DeviceIdentityMismatch {
        /// The `/dev/<kname>` path.
        path: String,
        /// The `major:minor` recorded at selection/enumeration time.
        expected: String,
        /// The `major:minor` of the node actually opened.
        found: String,
    },
    /// Building the image fetcher, streaming, or the digest verification failed
    /// (see [`ImageError`]). A [`ImageError::DigestMismatch`] here means the bytes
    /// on disk did not match `beskar7.target-digest`: the caller MUST NOT mount,
    /// inject, or reboot.
    #[error(transparent)]
    Image(#[from] ImageError),
    /// Flushing the written image to stable storage failed.
    #[error("flushing target disk to stable storage")]
    Sync(#[source] std::io::Error),
    /// Re-reading the partition table (`BLKRRPART`) failed — the freshly-written
    /// image's partitions did not become visible.
    #[error("re-reading the partition table of {path}")]
    Reread {
        /// The whole-disk `/dev/<kname>` path.
        path: String,
        /// The ioctl errno.
        #[source]
        source: Errno,
    },
    /// A partition mountpoint could not be created.
    #[error("creating the {part} mountpoint {path}")]
    Mountpoint {
        /// The partition being mounted.
        part: Part,
        /// The mountpoint path.
        path: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The enumerated partition `major:minor` could not be parsed, so the mount
    /// cannot be bound to a verified device number — refuse (§9.1 5.3).
    #[error("partition {dev} has no parseable device number; cannot bind the mount — refusing")]
    BadDeviceNumber {
        /// The partition `/dev/<kname>` path.
        dev: String,
    },
    /// Creating a private partition block-device node (`mknod`) failed.
    #[error("creating the {part} device node for {dev}")]
    MakeNode {
        /// The partition being mounted.
        part: Part,
        /// The partition `/dev/<kname>` path the node represents.
        dev: String,
        /// The mknod errno.
        #[source]
        source: Errno,
    },
    /// Mounting a partition failed.
    #[error("mounting {part} device {dev}")]
    Mount {
        /// The partition being mounted.
        part: Part,
        /// The partition `/dev/<kname>` path.
        dev: String,
        /// The mount errno.
        #[source]
        source: Errno,
    },
    /// Writing or flushing the per-host `99_beskar7.yaml` failed. The source is an
    /// I/O error only — it never contains the config contents (the join secret).
    #[error("writing the per-host COS_OEM config")]
    ConfigWrite(#[source] std::io::Error),
    /// Writing or flushing the P2 `beskar7/provider-id` artifact failed (§9.1 5.4).
    /// The value is non-secret (`b7://<ns>/<host>`), but the source is kept to an
    /// I/O error for symmetry with [`ConfigWrite`](Self::ConfigWrite).
    #[error("writing the COS_OEM provider-id artifact")]
    ProviderIdWrite(#[source] std::io::Error),
    /// Writing, removing or flushing the v4.3 `beskar7/network-data` artifact failed (§9.1
    /// 5.4). The source is an I/O error only, never the bytes.
    #[error("writing the COS_OEM network-data artifact")]
    NetworkDataWrite(#[source] std::io::Error),
    /// The located ESP has no loader at [`ESP_LOADER_PATH`] — the image cannot
    /// boot under UEFI, so a boot entry would point at nothing.
    #[error("the ESP has no loader at {path}")]
    EspLoaderMissing {
        /// The ESP-relative loader path.
        path: &'static str,
    },
    /// Looking up the loader on the mounted ESP failed with an I/O error.
    #[error("checking the ESP loader at {path}")]
    EspLoaderCheck {
        /// The ESP-relative loader path.
        path: &'static str,
        /// The underlying lookup error.
        #[source]
        source: std::io::Error,
    },
    /// Preparing the `startup.nsh` fallback failed: drawing the random marker,
    /// or reading, writing, renaming, flushing or removing the marker or the
    /// script on the ESP. `step` names which.
    #[error("ESP startup.nsh fallback: {step}")]
    EspWrite {
        /// What was being done, e.g. `writing the marker`.
        step: &'static str,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Formatting the config drive as vfat failed (contract v5 §9.5 step 3).
    #[error("formatting the config drive")]
    ConfigDriveFormat(#[source] std::io::Error),
    /// Writing or flushing a config drive file failed (contract v5 §9.5 step 4).
    /// The source is an I/O error only, never the file contents.
    #[error("writing the config drive")]
    ConfigDriveWrite(#[source] std::io::Error),
    /// Unmounting a partition failed.
    #[error("unmounting {part} at {path}")]
    Unmount {
        /// The partition being unmounted.
        part: Part,
        /// The mountpoint path.
        path: String,
        /// The umount errno.
        #[source]
        source: Errno,
    },
    /// The `reboot(2)` syscall itself failed (it does not return on success).
    #[error("reboot syscall failed")]
    Reboot(#[source] Errno),
}

/// Stream `image_url` onto `target`, verifying it against `target_digest`, and
/// flush it to stable storage (contract §9.1 steps 5.1–5.2). `build_max_bytes` is
/// the §8.1 build-default ceiling; the effective cap is the smaller of it and the
/// disk's capacity. Returns the size of the written image on a verified match.
///
/// For an `oci://` image (v5.3 §8.3) `target_digest` is the manifest digest and
/// `build_max_bytes` does not apply. The device is opened only after the manifest
/// and config passed their checks.
///
/// On a verified-matching digest this leaves the whole-disk image on the device,
/// flushed; the caller may then proceed to step 5.3 (re-read partitions, mount
/// `COS_OEM`, inject). On **any** error — including a digest mismatch — the caller
/// MUST NOT proceed; the (unverified, non-secret) bytes on disk are never booted
/// and are overwritten on the next attempt (§8.1).
pub fn write_image(
    target: &TargetDisk,
    image_url: &str,
    target_digest: &str,
    build_max_bytes: u64,
) -> Result<u64, DeployError> {
    let digest = Sha256Digest::parse(target_digest)?;
    if image_url.starts_with(OCI_SCHEME) {
        let reference = OciReference::parse(image_url)?;
        let mut image = OciImage::resolve(&reference, &digest, target.size_bytes)?;
        return write_target(target, |file| image.write_to(file));
    }
    let cap = effective_max_bytes(build_max_bytes, target.size_bytes);
    write_target(target, |file| {
        ImageFetcher::new().fetch_to(image_url, &digest, cap, file)
    })
}

/// Open `target` exclusively, verify it is the selected device, run `write` on it and
/// flush it to stable storage.
fn write_target(
    target: &TargetDisk,
    write: impl FnOnce(&mut File) -> Result<u64, ImageError>,
) -> Result<u64, DeployError> {
    let path = target.dev_path();

    // O_EXCL on a block device is the kernel's *exclusive* open: it fails with
    // EBUSY if the device is mounted or already held by another opener. Selection
    // already excludes system-backing disks, but this is defense-in-depth against
    // clobbering a mounted-but-not-system disk (an operator data disk) — a clean
    // unmounted spare opens fine.
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_EXCL)
        .open(&path)
        .map_err(|source| DeployError::OpenTarget {
            path: path.clone(),
            source,
        })?;
    verify_node_identity(&file, &path, &target.dev_number)?;

    log::info!(target: TARGET_IMAGE, "writing to {path}");
    let written = write(&mut file)?;
    log::info!(target: TARGET_IMAGE, "flushing {path}");
    file.sync_all().map_err(DeployError::Sync)?;
    log::info!(target: TARGET_IMAGE, "{path} synced");
    Ok(written)
}

/// The effective write ceiling: the smaller of the build maximum and the disk's
/// capacity (§8.1 — a whole-disk image larger than the disk can never deploy). A
/// `0` capacity (unknown) falls back to the build maximum, leaving the image
/// fetcher's own backstop as the only bound.
fn effective_max_bytes(build_max: u64, disk_capacity: u64) -> u64 {
    if disk_capacity == 0 {
        build_max
    } else {
        build_max.min(disk_capacity)
    }
}

/// Confirm the opened `file` is the intended block device: it must be a block
/// device, and its `st_rdev` must equal `expected_dev` (the `major:minor` recorded
/// at selection/enumeration). Refuses on any mismatch or when no device number was
/// recorded (§5 / §9.1 5.3 TOCTOU guard). Shared by the whole-disk write and the
/// `COS_OEM` partition mount.
pub(crate) fn verify_node_identity(
    file: &File,
    path: &str,
    expected_dev: &str,
) -> Result<(), DeployError> {
    if expected_dev.is_empty() {
        return Err(DeployError::NoDeviceNumber {
            path: path.to_string(),
        });
    }
    let meta = file.metadata().map_err(|source| DeployError::Stat {
        path: path.to_string(),
        source,
    })?;
    if !meta.file_type().is_block_device() {
        return Err(DeployError::NotABlockDevice {
            path: path.to_string(),
        });
    }
    match rdev_matches(meta.rdev(), expected_dev) {
        Ok(()) => Ok(()),
        Err(found) => Err(DeployError::DeviceIdentityMismatch {
            path: path.to_string(),
            expected: expected_dev.to_string(),
            found,
        }),
    }
}

/// Compare a raw `st_rdev` against an expected `"major:minor"` string (as
/// `/sys/block/<kname>/dev` renders it). `Ok(())` on a match; `Err(found)` carries
/// the actual `"major:minor"` for the mismatch diagnostic.
fn rdev_matches(rdev: u64, expected: &str) -> Result<(), String> {
    let found = format!(
        "{}:{}",
        nix::sys::stat::major(rdev),
        nix::sys::stat::minor(rdev)
    );
    if found == expected {
        Ok(())
    } else {
        Err(found)
    }
}

/// Re-read `target`'s partition table (`BLKRRPART`) so the freshly-written image's
/// partitions appear in `/sys` and `/dev` (contract §9.1 5.3). Re-opens the
/// whole-disk node and re-verifies its identity (§5) before the ioctl.
pub fn reread_partition_table(target: &TargetDisk) -> Result<(), DeployError> {
    let path = target.dev_path();
    let file = OpenOptions::new()
        .read(true)
        .open(&path)
        .map_err(|source| DeployError::OpenTarget {
            path: path.clone(),
            source,
        })?;
    verify_node_identity(&file, &path, &target.dev_number)?;
    // SAFETY: `file` is an open block-device fd; BLKRRPART takes no argument and
    // only asks the kernel to re-scan that device's partition table.
    unsafe { blkrrpart(file.as_raw_fd()) }.map_err(|source| DeployError::Reread {
        path: path.clone(),
        source,
    })?;
    Ok(())
}

/// What [`prepare_esp`] wrote on the ESP.
#[derive(Debug, PartialEq, Eq)]
pub struct EspPrepared {
    /// The random per-deploy marker (`\EFI\beskar7\<marker>.id`).
    pub marker: String,
    /// Whether our `startup.nsh` was written, or the image's own left in place.
    pub startup_nsh: StartupNsh,
}

/// What happened to `startup.nsh` on the ESP.
#[derive(Debug, PartialEq, Eq)]
pub enum StartupNsh {
    /// Ours and the marker were written; `replaced` when they replaced ours from
    /// an earlier deploy.
    Written {
        /// Whether an earlier `startup.nsh` of ours was replaced.
        replaced: bool,
    },
    /// The image ships its own (at this UEFI path); it was left in place, and no
    /// marker or script of ours written.
    LeftInPlace(String),
    /// The ESP is full or read-only (the step and error say which): the fallback
    /// was skipped and the ESP left as it was.
    NotWritten(String),
}

/// Mount the located ESP, check its [`ESP_LOADER_PATH`] loader is a regular file
/// (so neither the UEFI boot entry nor `startup.nsh` points at a missing file),
/// write the random per-deploy marker and the `startup.nsh` fallback unless the
/// image ships a script of its own ([`write_esp_fallback`]), and unmount.
///
/// The mount is bound to the ESP's enumerated `major:minor` exactly as for
/// `COS_OEM` (see [`inject_oem_config`]), and the ESP is **always unmounted before
/// returning**. A missing loader (the image cannot boot under UEFI) and an I/O
/// error on the located ESP (a bad disk) are hard failures; a full or read-only
/// ESP only skips the optional fallback ([`StartupNsh::NotWritten`]).
pub fn prepare_esp(esp: &EspPartition) -> Result<EspPrepared, DeployError> {
    let marker = new_marker().map_err(|source| DeployError::EspWrite {
        step: "reading /dev/urandom for the marker",
        source,
    })?;
    let mut startup_nsh = None;
    with_private_mount(&ESP_MOUNT, &esp.dev_path(), &esp.dev_number, |mnt| {
        check_loader(mnt, ESP_LOADER_PATH)?;
        startup_nsh = Some(write_esp_fallback(mnt, &marker)?);
        Ok(())
    })?;
    Ok(EspPrepared {
        marker,
        startup_nsh: startup_nsh.expect("the write closure ran and succeeded"),
    })
}

/// A random per-deploy marker: 16 hex digits from the kernel's CSPRNG, unrelated
/// to anything else in the deploy (the bearer token included), so `startup.nsh`
/// recognises exactly the disk this run wrote.
fn new_marker() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// What [`inject_oem_config`] writes to `COS_OEM` in one mount session (contract
/// §9.1 5.3-5.4). No `Debug`: `user_data` is the join secret.
pub struct OemArtifacts<'a> {
    /// The CAPI bootstrap user-data, written as `99_beskar7.yaml`.
    pub user_data: &'a [u8],
    /// The `beskar7.provider-id` value, written as `beskar7/provider-id`.
    pub provider_id: &'a str,
    /// The `/network-data` bytes, written as `beskar7/network-data`; `None` removes
    /// one the image already carries.
    pub network_data: Option<&'a [u8]>,
}

/// Mount the located `COS_OEM` partition, write the [`OemArtifacts`] into it, and
/// unmount (contract §9.1 5.3–5.5).
///
/// The mount is bound to the partition's **enumerated `major:minor`** (finding
/// H1 / §9.1 5.3 parentage check): rather than mounting a `/dev/<kname>` path that
/// could be repointed between enumeration and mount, this `mknod`s a private block
/// node from `oem.dev_number` and mounts *that* — so the device mounted is provably
/// the partition [`crate::oem`] enumerated on the target disk. `COS_OEM` is
/// **always unmounted before returning** — on success or failure — with the partial
/// artifacts removed first on failure (finding H2 / §9.1 step 8).
///
/// `user_data` is the join secret: it is written only to the `0600`/root file and
/// is never logged. `provider_id` (`b7://<ns>/<host>`) and `network_data` are
/// written `0600`/root in the same mount session, with no extra mount or fetch
/// (§9.1 5.4). The caller zeroes its `user_data` buffer after this returns.
pub fn inject_oem_config(
    oem: &OemPartition,
    artifacts: &OemArtifacts<'_>,
) -> Result<(), DeployError> {
    with_private_mount(&OEM_MOUNT, &oem.dev_path(), &oem.dev_number, |mnt| {
        let inject = write_oem_artifacts(mnt, artifacts);
        if inject.is_err() {
            remove_oem_artifacts(mnt);
        }
        inject
    })
}

/// Write every artifact into the mounted `COS_OEM` root, config first.
fn write_oem_artifacts(mount_dir: &Path, artifacts: &OemArtifacts<'_>) -> Result<(), DeployError> {
    write_and_sync_config(mount_dir, artifacts.user_data)?;
    write_and_sync_provider_id(mount_dir, artifacts.provider_id)?;
    match artifacts.network_data {
        Some(data) => write_and_sync_network_data(mount_dir, data),
        None => remove_stale_network_data(mount_dir),
    }
}

/// Remove a `beskar7/network-data` left on the image (e.g. one captured from a
/// provisioned disk) and `fsync` the directory, so a host without network data
/// never boots with another host's addresses.
fn remove_stale_network_data(mount_dir: &Path) -> Result<(), DeployError> {
    let dir = mount_dir.join(OEM_ARTIFACT_SUBDIR);
    match fs::remove_file(dir.join(OEM_NETWORK_DATA_FILENAME)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(DeployError::NetworkDataWrite(e)),
    }
    File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(DeployError::NetworkDataWrite)
}

/// Remove the partial artifacts after a failed inject, before the unmount (finding
/// H2 / §9.1 step 8). A path that was never created is a no-op.
fn remove_oem_artifacts(mount_dir: &Path) {
    let artifact_dir = mount_dir.join(OEM_ARTIFACT_SUBDIR);
    let _ = fs::remove_file(mount_dir.join(OEM_CONFIG_FILENAME));
    let _ = fs::remove_file(artifact_dir.join(OEM_PROVIDER_ID_FILENAME));
    let _ = fs::remove_file(artifact_dir.join(OEM_NETWORK_DATA_FILENAME));
}

/// What [`inject_config_drive`] writes to the config drive. No `Debug`: `user_data`
/// is the join secret.
pub struct ConfigDriveArtifacts<'a> {
    /// The CAPI bootstrap user-data, written as `user-data`.
    pub user_data: &'a [u8],
    /// The rendered [`crate::config_drive::MetaData`], written as `meta-data`.
    pub meta_data: &'a [u8],
    /// The `/network-data` bytes, written as `network-config` when present.
    pub network_config: Option<&'a [u8]>,
}

/// Format the config drive as vfat labelled `CIDATA` (contract v5 §9.5 step 3),
/// through a private node bound to its enumerated `major:minor` and identity-checked
/// once opened, so nothing but the enumerated partition is formatted.
pub fn format_config_drive(drive: &ConfigDrive) -> Result<(), DeployError> {
    let dev = drive.dev_path();
    let node = make_private_node(&CONFIG_DRIVE_MOUNT, &dev, &drive.dev_number)?;
    let result = format_node(node, &dev, drive);
    let _ = fs::remove_file(node);
    result
}

/// Open `node`, check it is `drive`, and write a fresh vfat filesystem on it.
fn format_node(node: &Path, dev: &str, drive: &ConfigDrive) -> Result<(), DeployError> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(node)
        .map_err(|source| DeployError::OpenTarget {
            path: dev.to_string(),
            source,
        })?;
    verify_node_identity(&file, dev, &drive.dev_number)?;
    let format = VfatFormat {
        block_size: drive.block_size,
        size_bytes: drive.size_bytes(),
        volume_id: drive.volume_id,
    };
    format_vfat(&mut file, &format).map_err(DeployError::ConfigDriveFormat)?;
    file.sync_all().map_err(DeployError::ConfigDriveFormat)
}

/// The geometry and serial of the vfat filesystem [`format_vfat`] writes.
#[derive(Clone, Copy, Debug)]
struct VfatFormat {
    /// The sector size, the disk's logical block size.
    block_size: u64,
    /// The filesystem size.
    size_bytes: u64,
    /// The FAT volume serial, unique per drive.
    volume_id: u32,
}

/// Write a vfat filesystem labelled `CIDATA` over `format.size_bytes` of `dev`.
/// Generic over the device so it is tested in memory.
fn format_vfat<D: std::io::Read + std::io::Write + std::io::Seek>(
    dev: &mut D,
    format: &VfatFormat,
) -> std::io::Result<()> {
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let sector = u16::try_from(format.block_size).map_err(|_| invalid())?;
    let sectors = u32::try_from(format.size_bytes / format.block_size).map_err(|_| invalid())?;
    let options = fatfs::FormatVolumeOptions::new()
        .bytes_per_sector(sector)
        .total_sectors(sectors)
        .volume_id(format.volume_id)
        .volume_label(fat_label(CONFIG_DRIVE_LABEL));
    fatfs::format_volume(dev, options)
}

/// `label` as the 11-byte, space-padded FAT volume label.
fn fat_label(label: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    for (o, b) in out.iter_mut().zip(label.bytes()) {
        *o = b;
    }
    out
}

/// Mount the formatted config drive, write the [`ConfigDriveArtifacts`], and
/// unmount (contract v5 §9.5 steps 3–5). The drive is **always unmounted before
/// returning**, with the partial files removed first on failure (§9.5 step 6). vfat
/// has no modes, so the files carry the mount's; the drive is only readable by
/// whoever can mount it (beskar7's `SECURITY.md`, contract v5 §9.5 step 4).
pub fn inject_config_drive(
    drive: &ConfigDrive,
    artifacts: &ConfigDriveArtifacts<'_>,
) -> Result<(), DeployError> {
    with_private_mount(
        &CONFIG_DRIVE_MOUNT,
        &drive.dev_path(),
        &drive.dev_number,
        |mnt| {
            let written = write_config_drive_files(mnt, artifacts);
            if written.is_err() {
                remove_config_drive_files(mnt);
            }
            written
        },
    )
}

/// Write each config drive file, then `fsync` the root directory.
fn write_config_drive_files(
    mount_dir: &Path,
    artifacts: &ConfigDriveArtifacts<'_>,
) -> Result<(), DeployError> {
    write_synced(&mount_dir.join(USER_DATA_FILENAME), artifacts.user_data)
        .map_err(DeployError::ConfigDriveWrite)?;
    write_synced(&mount_dir.join(META_DATA_FILENAME), artifacts.meta_data)
        .map_err(DeployError::ConfigDriveWrite)?;
    if let Some(network_config) = artifacts.network_config {
        write_synced(&mount_dir.join(NETWORK_CONFIG_FILENAME), network_config)
            .map_err(DeployError::ConfigDriveWrite)?;
    }
    File::open(mount_dir)
        .and_then(|d| d.sync_all())
        .map_err(DeployError::ConfigDriveWrite)
}

/// Remove the partial config drive files after a failed write, before the unmount.
fn remove_config_drive_files(mount_dir: &Path) {
    for name in [
        USER_DATA_FILENAME,
        META_DATA_FILENAME,
        NETWORK_CONFIG_FILENAME,
    ] {
        let _ = fs::remove_file(mount_dir.join(name));
    }
}

/// Mount the partition `dev` (enumerated as `dev_number`) per `spec`, run `write`
/// against the mount root, and unmount. Shared by [`prepare_esp`] and
/// [`inject_oem_config`]; always removes the private device node afterward.
fn with_private_mount(
    spec: &PrivateMount,
    dev: &str,
    dev_number: &str,
    write: impl FnOnce(&Path) -> Result<(), DeployError>,
) -> Result<(), DeployError> {
    let node = make_private_node(spec, dev, dev_number)?;
    let result = mount_write_unmount(spec, node, dev, write);
    let _ = fs::remove_file(node); // remove the private node after the mount lifetime
    result
}

/// Create `spec`'s private block node for the partition `dev`, enumerated as `dev_number`.
fn make_private_node(
    spec: &PrivateMount,
    dev: &str,
    dev_number: &str,
) -> Result<&'static Path, DeployError> {
    let devnum = parse_dev_number(dev_number).ok_or_else(|| DeployError::BadDeviceNumber {
        dev: dev.to_string(),
    })?;

    // Bind to the kernel partition by its verified major:minor: create a private
    // block node from the enumerated devnum and mount THAT — no /dev path to
    // repoint (§9.1 5.3). `/run` is a fresh tmpfs the PID-1 inspector solely owns;
    // the remove_file clears any stale node from a prior attempt, and mknod(2) does
    // NOT follow a symlink at the final component (it fails EEXIST), so a planted
    // symlink at this path cannot redirect the node — do not "harden" this into an
    // O_NOFOLLOW open, which has different semantics that don't apply to mknod.
    let node = Path::new(spec.node);
    let _ = fs::remove_file(node);
    mknod(
        node,
        SFlag::S_IFBLK,
        Mode::from_bits_truncate(0o600),
        devnum,
    )
    .map_err(|source| DeployError::MakeNode {
        part: spec.part,
        dev: dev.to_string(),
        source,
    })?;
    Ok(node)
}

/// The mount → write → unmount core, factored out so [`with_private_mount`] always
/// removes the private device node afterward. Mounts `node` (`nodev,nosuid,noexec`),
/// runs `write`, and **always unmounts before returning** (finding H2).
fn mount_write_unmount(
    spec: &PrivateMount,
    node: &Path,
    dev: &str,
    write: impl FnOnce(&Path) -> Result<(), DeployError>,
) -> Result<(), DeployError> {
    let mnt = Path::new(spec.mountpoint);
    fs::create_dir_all(mnt).map_err(|source| DeployError::Mountpoint {
        part: spec.part,
        path: spec.mountpoint.to_string(),
        source,
    })?;

    // nodev,nosuid,noexec: COS_OEM gets config, the ESP the marker and the
    // startup.nsh script — never device nodes, setuid binaries, or executables
    // (§9.1 5.3).
    let mut flags = MOUNT_OPTIONS
        .iter()
        .fold(MsFlags::empty(), |flags, option| {
            flags | mount_option_flag(option)
        });
    if spec.read_only {
        flags |= MsFlags::MS_RDONLY;
    }
    if let Err(source) = mount(Some(node), mnt, Some(spec.fstype), flags, spec.data) {
        let _ = fs::remove_dir(mnt);
        return Err(DeployError::Mount {
            part: spec.part,
            dev: dev.to_string(),
            source,
        });
    }

    let written = write(mnt);

    // Always unmount before returning — the partition is never left mounted across
    // a reboot or a drop to a debug shell (§9.1 5.4, finding H2). If the eager
    // unmount fails (e.g. EBUSY), fall back to a lazy MNT_DETACH so the mount is
    // still torn down before we return — the "detached before return" invariant is
    // unconditional. The original (eager) error is still surfaced to the caller.
    let unmount = match umount2(mnt, MntFlags::empty()) {
        Ok(()) => Ok(()),
        Err(eager) => {
            let _ = umount2(mnt, MntFlags::MNT_DETACH);
            Err(DeployError::Unmount {
                part: spec.part,
                path: spec.mountpoint.to_string(),
                source: eager,
            })
        }
    };
    let _ = fs::remove_dir(mnt); // best-effort tidy of the (now-empty) mountpoint

    mount_outcome(spec.part, written, unmount)
}

/// Combine the write and unmount outcomes of a mount of `part`. On the config
/// drive a failed unmount wins, because it changes the cleanup: a drive that may
/// still be mounted keeps its table entry (contract v5 §9.5 step 6), and the write
/// error it hides is logged. The ESP and `COS_OEM` keep reporting the write error first.
fn mount_outcome(
    part: Part,
    written: Result<(), DeployError>,
    unmount: Result<(), DeployError>,
) -> Result<(), DeployError> {
    match (part, written, unmount) {
        (Part::ConfigDrive, Err(write), Err(unmount)) => {
            log::warn!(target: TARGET_DEPLOY, "the unmount failed after an earlier error: {write}");
            Err(unmount)
        }
        (_, written, unmount) => written.and(unmount),
    }
}

/// Parse a `"major:minor"` string (as `/sys/block/.../dev` renders it) into a
/// `dev_t`, so the mount can be bound to the enumerated device number. Both parts
/// must be decimal integers; `None` otherwise (including an empty string).
fn parse_dev_number(s: &str) -> Option<nix::libc::dev_t> {
    let (major, minor) = s.split_once(':')?;
    let major: u64 = major.parse().ok()?;
    let minor: u64 = minor.parse().ok()?;
    Some(makedev(major, minor))
}

/// Write `contents` to `<mount_dir>/99_beskar7.yaml`, force mode `0600`, and
/// `fsync` both the file and its directory so the config is durable before the
/// unmount/reboot (contract §9.1 5.3–5.4). The file content is `user_data`
/// verbatim — v2 *places* a Kairos-compatible cloud-config, it does not transcode
/// (§9.1 5.3). Pure file I/O over an injected directory, so it is unit-tested
/// against a scratch dir without a real mount.
fn write_and_sync_config(mount_dir: &Path, contents: &[u8]) -> Result<(), DeployError> {
    let path = mount_dir.join(OEM_CONFIG_FILENAME);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(DeployError::ConfigWrite)?;
    // Force exactly 0600 regardless of the inherited umask — the file holds the
    // join secret and must never be group/other-readable.
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(DeployError::ConfigWrite)?;
    file.write_all(contents).map_err(DeployError::ConfigWrite)?;
    file.sync_all().map_err(DeployError::ConfigWrite)?;
    // fsync the directory so the new dirent survives the unmount/reboot.
    let dir = File::open(mount_dir).map_err(DeployError::ConfigWrite)?;
    dir.sync_all().map_err(DeployError::ConfigWrite)?;
    Ok(())
}

/// Write `provider_id` verbatim — **no trailing newline** — to
/// `<mount_dir>/beskar7/provider-id`, force mode `0600`, and `fsync` the file, its
/// `beskar7/` directory, and the mount root (so the new subdirectory's dirent is
/// durable) before the unmount/reboot (contract §9.1 5.4). The value is the
/// `beskar7.provider-id` cmdline param (`b7://<ns>/<host>`): non-secret, but written
/// `0600`/root to mirror the config's hygiene. A *shared* bootstrap stage reads
/// exactly these bytes to set a *per-host* kubelet `--provider-id` (D-014 P2), so a
/// trailing newline or wrong mode would corrupt a downstream consumer — the byte
/// exactness is pinned against the shared golden artifact fixture. Pure file I/O
/// over an injected directory, so it is unit-tested against a scratch dir without a
/// real mount.
fn write_and_sync_provider_id(mount_dir: &Path, provider_id: &str) -> Result<(), DeployError> {
    write_and_sync_artifact(
        mount_dir,
        OEM_PROVIDER_ID_FILENAME,
        provider_id.as_bytes(),
        DeployError::ProviderIdWrite,
    )
}

/// Write the `/network-data` bytes verbatim to `<mount_dir>/beskar7/network-data`,
/// mode `0600`, and `fsync` it like the provider-id (contract §9.1 5.4). The bytes
/// are opaque here: how the OS applies them is out of the contract's scope.
fn write_and_sync_network_data(mount_dir: &Path, network_data: &[u8]) -> Result<(), DeployError> {
    write_and_sync_artifact(
        mount_dir,
        OEM_NETWORK_DATA_FILENAME,
        network_data,
        DeployError::NetworkDataWrite,
    )
}

/// Write `contents` verbatim to `<mount_dir>/beskar7/<filename>`, force mode
/// `0600`, and `fsync` the file, the `beskar7/` directory and the mount root, so
/// the file and a freshly-created subdirectory both survive the unmount/reboot.
/// `error` wraps every I/O failure in the artifact's own [`DeployError`] variant.
fn write_and_sync_artifact(
    mount_dir: &Path,
    filename: &str,
    contents: &[u8],
    error: fn(std::io::Error) -> DeployError,
) -> Result<(), DeployError> {
    let dir = mount_dir.join(OEM_ARTIFACT_SUBDIR);
    fs::create_dir_all(&dir).map_err(error)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dir.join(filename))
        .map_err(error)?;
    // Force exactly 0600 regardless of the inherited umask.
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(error)?;
    // Verbatim: a downstream consumer reads exactly these bytes (§9.1 5.4).
    file.write_all(contents).map_err(error)?;
    file.sync_all().map_err(error)?;
    File::open(&dir).and_then(|d| d.sync_all()).map_err(error)?;
    File::open(mount_dir)
        .and_then(|d| d.sync_all())
        .map_err(error)?;
    Ok(())
}

/// Check that `loader` (a UEFI path, [`ESP_LOADER_PATH`] in production) is a
/// regular file under `mount_dir` (the ESP mount root). vfat lookups are case-insensitive, so `EFI/boot/bootx64.efi` in
/// the image matches too. A missing path or a non-file is
/// [`EspLoaderMissing`](DeployError::EspLoaderMissing); any other lookup error is
/// [`EspLoaderCheck`](DeployError::EspLoaderCheck). Pure file I/O over an
/// injected directory, so it is unit-tested against a scratch dir without a mount.
fn check_loader(mount_dir: &Path, loader: &'static str) -> Result<(), DeployError> {
    let rel = loader.trim_start_matches('\\').replace('\\', "/");
    match fs::metadata(mount_dir.join(rel)) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(DeployError::EspLoaderMissing { path: loader }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(DeployError::EspLoaderMissing { path: loader })
        }
        Err(source) => Err(DeployError::EspLoaderCheck {
            path: loader,
            source,
        }),
    }
}

/// The `startup.nsh` that boots the disk carrying `\EFI\beskar7\<marker>.id`:
/// for each Shell mapping `FS0:`–`FS31:`, if the marker is there, start
/// [`ESP_LOADER_PATH`] on it. If no mapping has the marker, say so and end, which
/// leaves the Shell at its prompt. `set -v` keeps the flag a volatile variable
/// (never written to NVRAM). CRLF line endings, as the EFI Shell expects.
fn render_startup_nsh(marker: &str) -> String {
    let last = STARTUP_NSH_MAPPINGS - 1;
    let loader = ESP_LOADER_PATH;
    let lines = [
        "@echo -off".to_string(),
        format!("{STARTUP_NSH_SIGNATURE}: boot the disk provisioned with marker {marker}."),
        "set -v b7found 0".to_string(),
        format!("for %i run (0 {last})"),
        format!("  if exist FS%i:\\EFI\\{MARKER_DIR}\\{marker}.id then"),
        "    set -v b7found 1".to_string(),
        format!("    echo beskar7: starting FS%i:{loader}"),
        format!("    FS%i:{loader}"),
        format!("    echo beskar7: {loader} on FS%i: returned"),
        "  endif".to_string(),
        "endfor".to_string(),
        "if %b7found% == 0 then".to_string(),
        format!("  echo beskar7: no disk with marker {marker} found, stopping at the Shell prompt"),
        "endif".to_string(),
    ];
    let mut script = lines.join("\r\n");
    script.push_str("\r\n");
    script
}

/// Write the per-deploy marker `EFI/beskar7/<marker>.id` and our `startup.nsh`
/// at the ESP root under `mount_dir` — both or neither — unless the image ships a
/// script of its own where the Shell looks for one ([`STARTUP_NSH_DIRS`], names
/// compared ignoring case as FAT does), which is left in place. Pure file I/O over
/// an injected directory, so it is unit-tested against a scratch dir without a
/// mount; see [`write_esp_files`] for the steps.
fn write_esp_fallback(mount_dir: &Path, marker: &str) -> Result<StartupNsh, DeployError> {
    fallback_outcome(write_esp_files(mount_dir, marker))
}

/// An I/O error from one step of [`write_esp_files`], with the step named.
#[derive(Debug)]
struct StepError {
    step: &'static str,
    source: std::io::Error,
}

/// Tag an I/O error with the [`write_esp_files`] step it came from.
fn at(step: &'static str) -> impl Fn(std::io::Error) -> StepError {
    move |source| StepError { step, source }
}

/// Map the fallback's write result: a full or read-only ESP only skips the
/// optional fallback ([`StartupNsh::NotWritten`]); any other I/O error (an `EIO`
/// from a bad disk, say) fails the deploy as [`EspWrite`](DeployError::EspWrite).
fn fallback_outcome(result: Result<StartupNsh, StepError>) -> Result<StartupNsh, DeployError> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(e) if is_full_or_read_only(&e.source) => {
            Ok(StartupNsh::NotWritten(format!("{}: {}", e.step, e.source)))
        }
        Err(e) => Err(DeployError::EspWrite {
            step: e.step,
            source: e.source,
        }),
    }
}

/// `ENOSPC` (the ESP is full) or `EROFS` (Linux remounted it read-only).
fn is_full_or_read_only(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(nix::libc::ENOSPC) | Some(nix::libc::EROFS)
    )
}

/// The file I/O of [`write_esp_fallback`]:
///   1. find the scripts where the Shell looks; one carrying
///      [`STARTUP_NSH_SIGNATURE`] is ours from an earlier deploy, anything else is
///      the image's. With an image script, leave it alone, remove stale scripts and
///      markers of ours (they'd look for a marker that no longer matches), and stop;
///   2. write the new marker and script under temporary names and `fsync` them;
///   3. rename the marker into place, then the script (over ours, if any);
///   4. only then remove older markers and stale scripts of ours elsewhere, and
///      `fsync` the directories.
///
/// A failure in steps 2–3 removes what this run wrote, leaving the ESP — and any
/// earlier marker-and-script pair of ours — as it was: the marker and the script
/// are both written or neither.
fn write_esp_files(mount_dir: &Path, marker: &str) -> Result<StartupNsh, StepError> {
    let read = at("reading the ESP");
    let efi_dir = match child(mount_dir, "EFI").map_err(&read)? {
        Some((_, path)) => path,
        None => mount_dir.join("EFI"),
    };
    let marker_dir = efi_dir.join(MARKER_DIR);
    let script = mount_dir.join(STARTUP_NSH_FILENAME);

    // 1. Ours from an earlier deploy, or the image's own.
    let mut ours = Vec::new();
    let mut image_script = None;
    for dir in STARTUP_NSH_DIRS {
        let parts: Vec<&str> = dir.iter().copied().chain([STARTUP_NSH_FILENAME]).collect();
        let Some(uefi) = resolve_file(mount_dir, &parts).map_err(&read)? else {
            continue;
        };
        let path = mount_dir.join(uefi.trim_start_matches('\\').replace('\\', "/"));
        if is_ours(&path).map_err(&read)? {
            ours.push((dir.is_empty(), path));
        } else if image_script.is_none() {
            image_script = Some(uefi);
        }
    }
    if let Some(image_script) = image_script {
        for (_, path) in &ours {
            fs::remove_file(path).map_err(at("removing an earlier startup.nsh of ours"))?;
        }
        remove_markers(&marker_dir, None)?;
        sync_dirs(&[mount_dir, &efi_dir, &marker_dir])?;
        return Ok(StartupNsh::LeftInPlace(image_script));
    }

    // 2. Both files under temporary names.
    fs::create_dir_all(&marker_dir).map_err(at("creating \\EFI\\beskar7"))?;
    let new_marker = marker_dir.join(format!("{marker}.id"));
    let tmp_marker = marker_dir.join(format!("{marker}.id.tmp"));
    let tmp_script = mount_dir.join(format!("{STARTUP_NSH_FILENAME}.tmp"));
    let undo = |also: &[&Path]| {
        for path in [tmp_marker.as_path(), tmp_script.as_path()]
            .iter()
            .chain(also)
        {
            let _ = fs::remove_file(path);
        }
    };
    let written = write_synced(&tmp_marker, b"beskar7 deploy marker\r\n")
        .map_err(at("writing the marker"))
        .and_then(|()| {
            write_synced(&tmp_script, render_startup_nsh(marker).as_bytes())
                .map_err(at("writing startup.nsh"))
        });
    if let Err(e) = written {
        undo(&[]);
        return Err(e);
    }

    // 3. Into place: the marker, then the script (replacing ours, if any).
    let place = at("putting the marker and startup.nsh in place");
    if let Err(e) = fs::rename(&tmp_marker, &new_marker) {
        undo(&[]);
        return Err(place(e));
    }
    if let Err(e) = fs::rename(&tmp_script, &script) {
        undo(&[&new_marker]);
        return Err(place(e));
    }

    // 4. Older markers, and stale scripts of ours outside the root (the root one
    // was just replaced by the rename).
    remove_markers(&marker_dir, Some(&new_marker))?;
    for (at_root, path) in &ours {
        if !at_root {
            fs::remove_file(path).map_err(at("removing an earlier startup.nsh of ours"))?;
        }
    }
    sync_dirs(&[mount_dir, &efi_dir, &marker_dir])?;
    Ok(StartupNsh::Written {
        replaced: !ours.is_empty(),
    })
}

/// Whether the script at `path` is one the inspector wrote (carries
/// [`STARTUP_NSH_SIGNATURE`]).
fn is_ours(path: &Path) -> std::io::Result<bool> {
    let contents = fs::read(path)?;
    Ok(String::from_utf8_lossy(&contents).contains(STARTUP_NSH_SIGNATURE))
}

/// Remove every `*.id` marker in `marker_dir` except `keep`. A missing directory
/// has none.
fn remove_markers(marker_dir: &Path, keep: Option<&Path>) -> Result<(), StepError> {
    let entries = match fs::read_dir(marker_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(at("reading the ESP")(e)),
    };
    for entry in entries {
        let path = entry.map_err(at("reading the ESP"))?.path();
        let is_marker = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("id"));
        if is_marker && Some(path.as_path()) != keep {
            fs::remove_file(&path).map_err(at("removing an old marker"))?;
        }
    }
    Ok(())
}

/// `fsync` each existing directory in `dirs`, so the renames and removals are
/// durable before the unmount.
fn sync_dirs(dirs: &[&Path]) -> Result<(), StepError> {
    for dir in dirs.iter().filter(|d| d.is_dir()) {
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(at("flushing the ESP directories"))?;
    }
    Ok(())
}

/// The entry of `dir` named `name` ignoring ASCII case: its stored name and path.
/// `None` when `dir` has no such entry (or `dir` itself doesn't exist).
fn child(dir: &Path, name: &str) -> std::io::Result<Option<(String, std::path::PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if let Ok(stored) = entry.file_name().into_string() {
            if stored.eq_ignore_ascii_case(name) {
                return Ok(Some((stored, entry.path())));
            }
        }
    }
    Ok(None)
}

/// Resolve `parts` under `root` ignoring case: the UEFI path (stored names) of
/// the regular file it names, or `None` if a part is missing or it isn't a file.
fn resolve_file(root: &Path, parts: &[&str]) -> std::io::Result<Option<String>> {
    let mut path = root.to_path_buf();
    let mut uefi = String::new();
    for part in parts {
        let Some((stored, next)) = child(&path, part)? else {
            return Ok(None);
        };
        uefi.push('\\');
        uefi.push_str(&stored);
        path = next;
    }
    Ok(path.is_file().then_some(uefi))
}

/// Create (or truncate) `path` with `contents` and `fsync` it.
fn write_synced(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// `sync(2)` then `reboot(2)` into the provisioned OS (contract §9.1 5.4). Does
/// **not** return on success (the host reboots); the returned [`DeployError`] is
/// reachable only if the syscall fails. The caller MUST have unmounted `COS_OEM`
/// (via [`inject_oem_config`]) and zeroed the `user_data` buffer first.
pub fn reboot_now() -> DeployError {
    // Belt-and-suspenders: the COS_OEM unmount and the image write's sync_all
    // already made everything durable, but a final sync costs nothing.
    nix::unistd::sync();
    match reboot(RebootMode::RB_AUTOBOOT) {
        // RB_AUTOBOOT diverges on success, so Ok is unreachable.
        Ok(infallible) => match infallible {},
        Err(source) => DeployError::Reboot(source),
    }
}

/// `sync(2)` then power the host off after a cleaning run (v4.4 §4.7), an inspect
/// run (v4.5 §9.4) or a power-off handoff (v5.2 §9.1 step 7). Does not return on
/// success; the controller forces the host off either way.
pub fn power_off_now() -> DeployError {
    nix::unistd::sync();
    match reboot(RebootMode::RB_POWER_OFF) {
        Ok(infallible) => match infallible {},
        Err(source) => DeployError::Reboot(source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_a_cidata_vfat_volume_for_512_and_4k_sectors() {
        for bs in [512u64, 4096] {
            let size = 8u64 << 20;
            let mut disk = std::io::Cursor::new(vec![0u8; size as usize]);
            let format = VfatFormat {
                block_size: bs,
                size_bytes: size,
                volume_id: 0x1122_3344,
            };
            format_vfat(&mut disk, &format).unwrap();
            let fs = fatfs::FileSystem::new(&mut disk, fatfs::FsOptions::new()).unwrap();
            assert_eq!(fs.volume_label(), CONFIG_DRIVE_LABEL);
            assert_eq!(
                fs.volume_id(),
                format.volume_id,
                "the serial is unique per drive"
            );
            assert_eq!(fs.stats().unwrap().cluster_size() as u64 % bs, 0);
        }
    }

    #[test]
    fn every_mount_option_maps_to_its_flag() {
        let flags = MOUNT_OPTIONS
            .iter()
            .map(|o| mount_option_flag(o))
            .collect::<Vec<_>>();
        assert_eq!(
            flags,
            [MsFlags::MS_NODEV, MsFlags::MS_NOSUID, MsFlags::MS_NOEXEC]
        );
    }

    #[test]
    fn fat_label_is_space_padded_to_eleven_bytes() {
        assert_eq!(&fat_label("CIDATA"), b"CIDATA     ");
    }

    #[test]
    fn a_failed_unmount_wins_over_a_failed_write_on_the_config_drive_only() {
        let write = || {
            Err(DeployError::ConfigDriveWrite(
                std::io::ErrorKind::Other.into(),
            ))
        };
        let unmount = |part| {
            Err(DeployError::Unmount {
                part,
                path: CONFIG_DRIVE_MOUNT.mountpoint.into(),
                source: nix::errno::Errno::EBUSY,
            })
        };
        let cidata = Part::ConfigDrive;
        assert!(matches!(
            mount_outcome(cidata, write(), unmount(cidata)),
            Err(DeployError::Unmount { .. })
        ));
        assert!(matches!(
            mount_outcome(cidata, Ok(()), unmount(cidata)),
            Err(DeployError::Unmount { .. })
        ));
        assert!(matches!(
            mount_outcome(cidata, write(), Ok(())),
            Err(DeployError::ConfigDriveWrite(_))
        ));
        assert!(mount_outcome(cidata, Ok(()), Ok(())).is_ok());

        // Kairos keeps the order main had: the write error is the more informative one.
        for part in [Part::Esp, Part::Oem] {
            assert!(
                matches!(
                    mount_outcome(part, write(), unmount(part)),
                    Err(DeployError::ConfigDriveWrite(_))
                ),
                "{part:?}"
            );
            assert!(matches!(
                mount_outcome(part, Ok(()), unmount(part)),
                Err(DeployError::Unmount { .. })
            ));
        }
    }

    #[test]
    fn config_drive_files_are_written_and_network_config_only_when_present() {
        let s = crate::probe::testutil::Scratch::new("cidata-files");
        let artifacts = ConfigDriveArtifacts {
            user_data: b"#cloud-config\n",
            meta_data: b"{}\n",
            network_config: None,
        };
        write_config_drive_files(s.path(), &artifacts).unwrap();
        assert_eq!(
            fs::read(s.path().join(USER_DATA_FILENAME)).unwrap(),
            b"#cloud-config\n"
        );
        assert_eq!(
            fs::read(s.path().join(META_DATA_FILENAME)).unwrap(),
            b"{}\n"
        );
        assert!(!s.path().join(NETWORK_CONFIG_FILENAME).exists());

        let with_network = ConfigDriveArtifacts {
            network_config: Some(b"version: 2\n"),
            ..artifacts
        };
        write_config_drive_files(s.path(), &with_network).unwrap();
        assert_eq!(
            fs::read(s.path().join(NETWORK_CONFIG_FILENAME)).unwrap(),
            b"version: 2\n"
        );

        remove_config_drive_files(s.path());
        for name in [
            USER_DATA_FILENAME,
            META_DATA_FILENAME,
            NETWORK_CONFIG_FILENAME,
        ] {
            assert!(!s.path().join(name).exists(), "{name} left behind");
        }
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn effective_max_is_capped_by_a_small_disk() {
        // A disk smaller than the build max caps the write to the disk size — a
        // whole-disk image larger than the disk can never deploy (§8.1).
        let disk = 8 * GIB; // < 16 GiB build max
        assert_eq!(effective_max_bytes(16 * GIB, disk), disk);
    }

    #[test]
    fn effective_max_is_the_build_max_when_disk_is_larger() {
        // A 480 GB disk dwarfs the 16 GiB build max, which stays in force.
        let disk = 480 * 1_000_000_000;
        assert_eq!(effective_max_bytes(16 * GIB, disk), 16 * GIB);
    }

    #[test]
    fn effective_max_falls_back_to_build_max_for_unknown_capacity() {
        assert_eq!(effective_max_bytes(16 * GIB, 0), 16 * GIB);
    }

    #[test]
    fn rdev_matches_accepts_the_recorded_major_minor() {
        // makedev encodes the same major:minor sysfs reports, so a round trip
        // through the kernel's dev_t must compare equal.
        let rdev = nix::sys::stat::makedev(259, 0);
        assert!(rdev_matches(rdev, "259:0").is_ok());
    }

    #[test]
    fn rdev_mismatch_reports_the_found_major_minor() {
        let rdev = nix::sys::stat::makedev(8, 0);
        // The device was selected as 8:0 but the opened node is now 8:16.
        let opened = nix::sys::stat::makedev(8, 16);
        match rdev_matches(opened, "8:0") {
            Err(found) => assert_eq!(found, "8:16"),
            Ok(()) => panic!("expected a mismatch"),
        }
        // Sanity: the matching case for the same recorded value still passes.
        assert!(rdev_matches(rdev, "8:0").is_ok());
    }

    #[test]
    fn no_device_number_refuses_identity() {
        // An empty dev_number means selection could not read /sys/block/<k>/dev;
        // verify_node_identity must refuse before any write. The empty-dev_number
        // guard fires before metadata is inspected, so the node's nature is
        // irrelevant — /dev/null is just a stand-in open File.
        let f = File::open("/dev/null").expect("/dev/null opens");
        let err = verify_node_identity(&f, "/dev/nvme0n1", "").unwrap_err();
        assert!(
            matches!(err, DeployError::NoDeviceNumber { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn non_block_device_is_refused() {
        // /dev/null is a *character* device (1:3): identity verification must
        // reject it as not-a-block-device rather than write to it.
        let f = File::open("/dev/null").expect("/dev/null opens");
        let err = verify_node_identity(&f, "/dev/null", "1:3").unwrap_err();
        assert!(
            matches!(err, DeployError::NotABlockDevice { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn invalid_digest_is_rejected_before_opening_anything() {
        // write_image parses the digest first, so a malformed digest fails fast
        // without touching the (here nonexistent) device.
        let target = TargetDisk {
            kname: "does-not-exist-zzz".into(),
            size_bytes: 1024,
            dev_number: "8:0".into(),
        };
        let err = write_image(&target, "http://example/img.raw", "not-a-digest", 1024).unwrap_err();
        assert!(
            matches!(err, DeployError::Image(ImageError::InvalidDigestFormat)),
            "got {err:?}"
        );
    }

    #[test]
    fn invalid_oci_reference_is_rejected_before_opening_anything() {
        let target = TargetDisk {
            kname: "does-not-exist-zzz".into(),
            size_bytes: 1024,
            dev_number: "8:0".into(),
        };
        let digest = Sha256Digest::of(b"manifest").to_string();
        let err = write_image(&target, "oci://r.example/Bad", &digest, 1024).unwrap_err();
        assert!(
            matches!(err, DeployError::Image(ImageError::InvalidReference)),
            "got {err:?}"
        );
    }

    #[test]
    fn write_and_sync_config_writes_0600_with_exact_contents() {
        let s = crate::probe::testutil::Scratch::new("oem-cfg");
        let user_data = b"#cloud-config\nstages:\n  boot:\n    - name: join\n";
        write_and_sync_config(s.path(), user_data).expect("config written");

        let path = s.path().join(OEM_CONFIG_FILENAME);
        let meta = std::fs::metadata(&path).expect("file exists");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "the join-secret config must be 0600"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            user_data,
            "contents verbatim"
        );
    }

    #[test]
    fn write_and_sync_config_truncates_a_previous_file() {
        // A retry must not leave stale trailing bytes from a longer prior write.
        let s = crate::probe::testutil::Scratch::new("oem-cfg-trunc");
        write_and_sync_config(s.path(), b"a much longer previous config body").unwrap();
        write_and_sync_config(s.path(), b"short").unwrap();
        let path = s.path().join(OEM_CONFIG_FILENAME);
        assert_eq!(std::fs::read(&path).unwrap(), b"short");
    }

    #[test]
    fn config_filename_is_the_contract_numbered_name() {
        // The 99_ prefix orders it after the image's baked-in OEM configs (§9.1 5.3).
        assert_eq!(OEM_CONFIG_FILENAME, "99_beskar7.yaml");
    }

    #[test]
    fn write_and_sync_provider_id_matches_golden_artifact() {
        // Byte-pin the P2 write against the shared golden fixture (§9.1 5.4):
        // content verbatim, NO trailing newline, mode 0600, at the mount-relative
        // path the fixture's absolute artifactPath implies.
        const GOLDEN: &str = include_str!("../test/contract/golden_provider_id_artifact.json");
        let g: serde_json::Value = serde_json::from_str(GOLDEN).expect("golden artifact decodes");

        let content = g["content"].as_str().expect("golden content");
        let artifact_path = g["artifactPath"].as_str().expect("golden artifactPath");
        assert_eq!(g["mode"].as_str(), Some("0600"), "golden mode is 0600");
        assert_eq!(g["owner"].as_str(), Some("root"), "golden owner is root");
        assert_eq!(
            g["contentHasTrailingNewline"].as_bool(),
            Some(false),
            "golden asserts no trailing newline"
        );

        // The fixture path is absolute (`/oem/<relpath>`) — the eventual mountpoint;
        // our write is relative to the COS_OEM mount root, so strip `/oem/` and
        // confirm the module composes exactly that relative path.
        let relpath = artifact_path
            .strip_prefix("/oem/")
            .expect("artifactPath is under /oem/");
        assert_eq!(
            relpath,
            format!("{OEM_ARTIFACT_SUBDIR}/{OEM_PROVIDER_ID_FILENAME}"),
            "the write path must match the golden artifactPath"
        );

        let s = crate::probe::testutil::Scratch::new("oem-pid");
        write_and_sync_provider_id(s.path(), content).expect("provider-id written");

        let path = s
            .path()
            .join(OEM_ARTIFACT_SUBDIR)
            .join(OEM_PROVIDER_ID_FILENAME);
        let meta = std::fs::metadata(&path).expect("file exists");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "the provider-id artifact must be 0600"
        );
        // Raw byte read (never a String compare that could normalize a newline).
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes, content.as_bytes(), "content byte-verbatim");
        assert_ne!(
            bytes.last(),
            Some(&b'\n'),
            "the provider-id artifact must have NO trailing newline"
        );
    }

    #[test]
    fn write_and_sync_provider_id_truncates_a_previous_file() {
        // A retry must not leave stale trailing bytes from a longer prior write.
        let s = crate::probe::testutil::Scratch::new("oem-pid-trunc");
        write_and_sync_provider_id(s.path(), "b7://ns/a-much-longer-host-name").unwrap();
        write_and_sync_provider_id(s.path(), "b7://n/h").unwrap();
        let path = s
            .path()
            .join(OEM_ARTIFACT_SUBDIR)
            .join(OEM_PROVIDER_ID_FILENAME);
        assert_eq!(std::fs::read(&path).unwrap(), b"b7://n/h");
    }

    #[test]
    fn write_and_sync_network_data_matches_golden_artifact() {
        // Byte-pin the v4.3 write against the shared golden fixture (§9.1 5.4).
        const GOLDEN: &str = include_str!("../test/contract/golden_network_data_artifact.json");
        let g: serde_json::Value = serde_json::from_str(GOLDEN).expect("golden artifact decodes");

        let content = g["content"].as_str().expect("golden content");
        let artifact_path = g["artifactPath"].as_str().expect("golden artifactPath");
        assert_eq!(g["mode"].as_str(), Some("0600"), "golden mode is 0600");
        assert_eq!(g["owner"].as_str(), Some("root"), "golden owner is root");

        let relpath = artifact_path
            .strip_prefix("/oem/")
            .expect("artifactPath is under /oem/");
        assert_eq!(
            relpath,
            format!("{OEM_ARTIFACT_SUBDIR}/{OEM_NETWORK_DATA_FILENAME}"),
            "the write path must match the golden artifactPath"
        );

        let s = crate::probe::testutil::Scratch::new("oem-netdata");
        write_and_sync_network_data(s.path(), content.as_bytes()).expect("network data written");

        let path = s
            .path()
            .join(OEM_ARTIFACT_SUBDIR)
            .join(OEM_NETWORK_DATA_FILENAME);
        let meta = std::fs::metadata(&path).expect("file exists");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "the network-data artifact must be 0600"
        );
        assert_eq!(std::fs::read(&path).unwrap(), content.as_bytes());
    }

    fn artifacts(network_data: Option<&[u8]>) -> OemArtifacts<'_> {
        OemArtifacts {
            user_data: b"#cloud-config\n",
            provider_id: "b7://ns/host",
            network_data,
        }
    }

    #[test]
    fn write_oem_artifacts_skips_network_data_when_there_is_none() {
        let s = crate::probe::testutil::Scratch::new("oem-all-none");
        write_oem_artifacts(s.path(), &artifacts(None)).expect("artifacts written");

        let dir = s.path().join(OEM_ARTIFACT_SUBDIR);
        assert!(s.path().join(OEM_CONFIG_FILENAME).exists());
        assert!(dir.join(OEM_PROVIDER_ID_FILENAME).exists());
        assert!(
            !dir.join(OEM_NETWORK_DATA_FILENAME).exists(),
            "a 404 writes no network-data file"
        );
    }

    #[test]
    fn write_oem_artifacts_removes_a_stale_network_data_when_there_is_none() {
        let s = crate::probe::testutil::Scratch::new("oem-stale-netdata");
        let dir = s.path().join(OEM_ARTIFACT_SUBDIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(OEM_NETWORK_DATA_FILENAME), b"network: {}\n").unwrap();

        write_oem_artifacts(s.path(), &artifacts(None)).expect("artifacts written");

        assert!(
            !dir.join(OEM_NETWORK_DATA_FILENAME).exists(),
            "a 404 removes the network-data file the image carried"
        );
    }

    #[test]
    fn write_oem_artifacts_writes_network_data_when_present() {
        let s = crate::probe::testutil::Scratch::new("oem-all-some");
        let data: &[u8] = b"network:\n  version: 2\n";
        write_oem_artifacts(s.path(), &artifacts(Some(data))).expect("artifacts written");

        let path = s
            .path()
            .join(OEM_ARTIFACT_SUBDIR)
            .join(OEM_NETWORK_DATA_FILENAME);
        assert_eq!(std::fs::read(path).unwrap(), data);
    }

    #[test]
    fn remove_oem_artifacts_clears_every_partial() {
        let s = crate::probe::testutil::Scratch::new("oem-cleanup");
        let data: &[u8] = b"network: {}\n";
        write_oem_artifacts(s.path(), &artifacts(Some(data))).unwrap();
        remove_oem_artifacts(s.path());

        let dir = s.path().join(OEM_ARTIFACT_SUBDIR);
        for path in [
            s.path().join(OEM_CONFIG_FILENAME),
            dir.join(OEM_PROVIDER_ID_FILENAME),
            dir.join(OEM_NETWORK_DATA_FILENAME),
        ] {
            assert!(!path.exists(), "{} must be removed", path.display());
        }
    }

    #[test]
    fn the_loader_is_the_removable_media_path_of_the_build_architecture() {
        let (_, want) = REMOVABLE_LOADERS
            .iter()
            .find(|(arch, _)| *arch == std::env::consts::ARCH)
            .expect("the build architecture has a loader entry");
        assert_eq!(ESP_LOADER_PATH, *want);
    }

    #[test]
    fn removable_loaders_follow_the_uefi_naming() {
        // UEFI spec §3.5.1.1: \EFI\BOOT\BOOT{X64,AA64}.EFI.
        assert_eq!(
            REMOVABLE_LOADERS,
            [
                ("x86_64", r"\EFI\BOOT\BOOTX64.EFI"),
                ("aarch64", r"\EFI\BOOT\BOOTAA64.EFI"),
            ]
        );
    }

    #[test]
    fn check_loader_accepts_each_architectures_loader() {
        for (arch, loader) in REMOVABLE_LOADERS {
            let s = crate::probe::testutil::Scratch::new(&format!("esp-loader-{arch}"));
            let rel = loader.trim_start_matches('\\').replace('\\', "/");
            crate::probe::testutil::write(s.path(), &rel, "MZ");
            check_loader(s.path(), loader).unwrap_or_else(|e| panic!("{arch}: {e:?}"));
        }
    }

    #[test]
    fn check_loader_rejects_an_esp_for_the_other_architecture() {
        // An x86_64 image on an aarch64 host (and vice versa) has only the other
        // architecture's loader: the check must fail, not register a dead entry.
        let [(_, x64), (_, aa64)] = REMOVABLE_LOADERS;
        for (present, wanted) in [(x64, aa64), (aa64, x64)] {
            let s = crate::probe::testutil::Scratch::new("esp-loader-cross");
            let rel = present.trim_start_matches('\\').replace('\\', "/");
            crate::probe::testutil::write(s.path(), &rel, "MZ");
            let err = check_loader(s.path(), wanted).unwrap_err();
            assert!(
                matches!(err, DeployError::EspLoaderMissing { path } if path == wanted),
                "got {err:?}"
            );
        }
    }

    #[test]
    fn check_loader_reports_a_missing_loader() {
        // An ESP with only the distro loader, no removable-media fallback.
        let s = crate::probe::testutil::Scratch::new("esp-noloader");
        crate::probe::testutil::write(s.path(), "EFI/ubuntu/grub.cfg", "");
        let err = check_loader(s.path(), ESP_LOADER_PATH).unwrap_err();
        assert!(
            matches!(err, DeployError::EspLoaderMissing { path } if path == ESP_LOADER_PATH),
            "got {err:?}"
        );
    }

    #[test]
    fn check_loader_rejects_a_directory_at_the_loader_path() {
        let s = crate::probe::testutil::Scratch::new("esp-loaderdir");
        let rel = ESP_LOADER_PATH.trim_start_matches('\\').replace('\\', "/");
        crate::probe::testutil::write(s.path(), &format!("{rel}/x"), "");
        let err = check_loader(s.path(), ESP_LOADER_PATH).unwrap_err();
        assert!(
            matches!(err, DeployError::EspLoaderMissing { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn esp_mount_is_writable_vfat_with_explicit_nls_tables() {
        // The initramfs ships nls_cp437 + nls_ascii (modules.list); the mount must
        // name exactly those rather than rely on the kernel's FAT defaults. The
        // ESP gets the marker and the startup.nsh fallback, so it is writable.
        assert_eq!(ESP_MOUNT.fstype, "vfat");
        assert_eq!(ESP_MOUNT.data, Some("codepage=437,iocharset=ascii"));
        const { assert!(!ESP_MOUNT.read_only) };
        const { assert!(!OEM_MOUNT.read_only) };
        assert_ne!(ESP_MOUNT.node, OEM_MOUNT.node);
        assert_ne!(ESP_MOUNT.mountpoint, OEM_MOUNT.mountpoint);
    }

    #[test]
    fn parse_dev_number_round_trips_through_makedev() {
        // The parsed major:minor must reconstruct the same dev_t the kernel uses,
        // so the mknod'd node binds to exactly the enumerated partition.
        assert_eq!(
            parse_dev_number("259:3"),
            Some(nix::sys::stat::makedev(259, 3))
        );
        assert_eq!(parse_dev_number("8:0"), Some(nix::sys::stat::makedev(8, 0)));
    }

    #[test]
    fn parse_dev_number_rejects_malformed_input() {
        for bad in ["", "259", "259:", ":3", "a:b", "259:3:1", "8 0"] {
            assert_eq!(parse_dev_number(bad), None, "{bad:?} should not parse");
        }
    }

    // --- the startup.nsh fallback ------------------------------------------

    const MARKER: &str = "0123456789abcdef";

    /// An ESP-shaped scratch dir with the loader and `files` (`/`-separated).
    fn esp_with(name: &str, files: &[(&str, &str)]) -> crate::probe::testutil::Scratch {
        let s = crate::probe::testutil::Scratch::new(name);
        let loader = ESP_LOADER_PATH.trim_start_matches('\\').replace('\\', "/");
        crate::probe::testutil::write(s.path(), &loader, "MZ");
        for (path, contents) in files {
            crate::probe::testutil::write(s.path(), path, contents);
        }
        s
    }

    #[test]
    fn startup_nsh_starts_the_removable_loader_on_the_marked_disk() {
        let script = render_startup_nsh(MARKER);
        assert!(script.ends_with("\r\n"));
        assert_eq!(
            script.matches('\n').count(),
            script.matches("\r\n").count(),
            "no bare LF line endings"
        );
        let loader = ESP_LOADER_PATH;
        let lines: Vec<&str> = script.split("\r\n").collect();
        assert_eq!(
            lines,
            [
                "@echo -off".to_string(),
                "# Written by beskar7-inspector: boot the disk provisioned with marker 0123456789abcdef.".to_string(),
                "set -v b7found 0".to_string(),
                "for %i run (0 31)".to_string(),
                r"  if exist FS%i:\EFI\beskar7\0123456789abcdef.id then".to_string(),
                "    set -v b7found 1".to_string(),
                format!("    echo beskar7: starting FS%i:{loader}"),
                format!("    FS%i:{loader}"),
                format!("    echo beskar7: {loader} on FS%i: returned"),
                "  endif".to_string(),
                "endfor".to_string(),
                "if %b7found% == 0 then".to_string(),
                "  echo beskar7: no disk with marker 0123456789abcdef found, stopping at the Shell prompt".to_string(),
                "endif".to_string(),
                String::new(),
            ]
        );
    }

    #[test]
    fn writes_the_marker_and_our_script_when_the_image_has_none() {
        let s = esp_with("esp-fb-none", &[("EFI/beskar7/feedfacecafebeef.id", "old")]);
        assert_eq!(
            write_esp_fallback(s.path(), MARKER).unwrap(),
            StartupNsh::Written { replaced: false }
        );
        assert_eq!(
            markers_in(&s),
            vec![format!("{MARKER}.id")],
            "older marker removed"
        );
        assert_eq!(
            std::fs::read_to_string(s.path().join("startup.nsh")).unwrap(),
            render_startup_nsh(MARKER)
        );
        assert_no_temporaries(&s);
    }

    /// The `*.id` (and any other) files in `EFI/beskar7`, sorted.
    fn markers_in(s: &crate::probe::testutil::Scratch) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(s.path().join("EFI/beskar7"))
            .map(|d| {
                d.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    fn assert_no_temporaries(s: &crate::probe::testutil::Scratch) {
        assert!(!s.path().join("startup.nsh.tmp").exists());
        assert!(!s
            .path()
            .join(format!("EFI/beskar7/{MARKER}.id.tmp"))
            .exists());
    }

    #[test]
    fn our_script_from_an_earlier_deploy_is_replaced() {
        // An image captured from a provisioned disk: our script and its marker.
        let old = "feedfacecafebeef";
        let s = esp_with(
            "esp-fb-ours",
            &[
                ("startup.nsh", &render_startup_nsh(old)),
                (&format!("EFI/beskar7/{old}.id"), "old"),
            ],
        );
        assert_eq!(
            write_esp_fallback(s.path(), MARKER).unwrap(),
            StartupNsh::Written { replaced: true }
        );
        assert_eq!(
            std::fs::read_to_string(s.path().join("startup.nsh")).unwrap(),
            render_startup_nsh(MARKER),
            "the new script looks for the new marker"
        );
        assert_eq!(markers_in(&s), vec![format!("{MARKER}.id")]);
        assert_no_temporaries(&s);
    }

    #[test]
    fn an_image_script_is_left_in_place_wherever_the_shell_finds_it() {
        const IMAGE_NSH: &str = "echo the image's own script\r\n";
        for (name, at, uefi) in [
            ("esp-fb-root", "startup.nsh", r"\startup.nsh"),
            ("esp-fb-upper", "STARTUP.NSH", r"\STARTUP.NSH"),
            (
                "esp-fb-boot",
                "EFI/BOOT/startup.nsh",
                r"\EFI\BOOT\startup.nsh",
            ),
            (
                "esp-fb-tools",
                "EFI/tools/startup.nsh",
                r"\EFI\tools\startup.nsh",
            ),
        ] {
            let s = esp_with(name, &[(at, IMAGE_NSH)]);
            assert_eq!(
                write_esp_fallback(s.path(), MARKER).unwrap(),
                StartupNsh::LeftInPlace(uefi.to_string()),
                "{name}"
            );
            assert_eq!(
                std::fs::read_to_string(s.path().join(at)).unwrap(),
                IMAGE_NSH,
                "{name}"
            );
            if at != "startup.nsh" && at != "STARTUP.NSH" {
                assert!(
                    !s.path().join("startup.nsh").exists(),
                    "{name}: ours not written"
                );
            }
            // Neither half of the pair is written.
            assert!(markers_in(&s).is_empty(), "{name}: no marker");
        }
    }

    #[test]
    fn with_an_image_script_our_stale_script_and_markers_are_removed() {
        // The image's own script at the root, and a stale one of ours searched
        // earlier (\EFI\BOOT\) that would otherwise run first, looking for a
        // marker that no longer exists.
        let old = "feedfacecafebeef";
        let s = esp_with(
            "esp-fb-stale",
            &[
                ("startup.nsh", "echo the image's own script\r\n"),
                ("EFI/BOOT/startup.nsh", &render_startup_nsh(old)),
                (&format!("EFI/beskar7/{old}.id"), "old"),
            ],
        );
        assert_eq!(
            write_esp_fallback(s.path(), MARKER).unwrap(),
            StartupNsh::LeftInPlace(r"\startup.nsh".into())
        );
        assert!(!s.path().join("EFI/BOOT/startup.nsh").exists());
        assert!(markers_in(&s).is_empty());
    }

    #[test]
    fn a_failed_write_leaves_the_earlier_pair_untouched() {
        // Our earlier script + marker, and something in the way of the new
        // script's temporary file (a directory), so writing it fails half-way.
        let old = "feedfacecafebeef";
        let s = esp_with(
            "esp-fb-atomic",
            &[
                ("startup.nsh", &render_startup_nsh(old)),
                (&format!("EFI/beskar7/{old}.id"), "old"),
                ("startup.nsh.tmp/blocker", ""),
            ],
        );
        let err = write_esp_fallback(s.path(), MARKER).unwrap_err();
        assert!(
            matches!(
                err,
                DeployError::EspWrite {
                    step: "writing startup.nsh",
                    ..
                }
            ),
            "got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "ESP startup.nsh fallback: writing startup.nsh"
        );
        assert_eq!(
            std::fs::read_to_string(s.path().join("startup.nsh")).unwrap(),
            render_startup_nsh(old),
            "the earlier script is untouched"
        );
        assert_eq!(
            markers_in(&s),
            vec![format!("{old}.id")],
            "the earlier marker is untouched and no new one is left behind"
        );
    }

    #[test]
    fn markers_are_random_16_hex_digits() {
        let a = new_marker().unwrap();
        let b = new_marker().unwrap();
        assert_eq!(a.len(), 16);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn a_full_or_read_only_esp_skips_the_fallback_but_eio_fails() {
        let step = |errno| {
            Err(StepError {
                step: "writing the marker",
                source: std::io::Error::from_raw_os_error(errno),
            })
        };
        for errno in [nix::libc::ENOSPC, nix::libc::EROFS] {
            let got = fallback_outcome(step(errno)).unwrap();
            assert!(
                matches!(&got, StartupNsh::NotWritten(cause) if cause.starts_with("writing the marker: ")),
                "errno {errno}: {got:?}"
            );
        }
        let err = fallback_outcome(step(nix::libc::EIO)).unwrap_err();
        assert!(
            matches!(
                err,
                DeployError::EspWrite {
                    step: "writing the marker",
                    ..
                }
            ),
            "got {err:?}"
        );
        assert_eq!(
            fallback_outcome(Ok(StartupNsh::Written { replaced: false })).unwrap(),
            StartupNsh::Written { replaced: false }
        );
    }
}
