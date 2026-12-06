//! The `CIDATA` config drive of the `Generic` layout (contract v5 §9.5).
//!
//! A cloud image (Ubuntu, Debian, RHEL-like) has no `COS_OEM`; it reads its
//! first-boot configuration with cloud-init. For `beskar7.layout=generic` the
//! inspector adds a small partition at the end of the target disk, formats it
//! vfat with the label `CIDATA` (cloud-init's NoCloud datasource), and writes
//! `user-data`, `meta-data` and `network-config` to it.
//!
//! This module places and removes the partition ([`add_partition`],
//! [`discard`]), maps it to the kernel partition the target disk exposes
//! ([`find_partition`]), and renders `meta-data` ([`meta_data`]). Formatting and
//! writing the files share the deploy step's private-mount machinery
//! ([`crate::deploy::format_config_drive`], [`crate::deploy::inject_config_drive`]).
//!
//! ## Identity (§5 / §9.5 step 3)
//! The whole disk is opened once and identity-checked against
//! [`TargetDisk::dev_number`] before its GPT is changed, and the new partition is
//! found among the target disk's own sysfs partitions by its GPT entry number, as
//! [`crate::esp`] does for the ESP.
//!
//! ## Secret hygiene (§9)
//! Nothing here handles the join secret. [`ConfigDriveError`] carries only the
//! disk name and non-secret errors.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::deploy::{self, DeployError};
use crate::esp::logical_block_size;
use crate::gpt::{self, GptError, GptTable, NewPartition, Placed};
use crate::oem::target_partitions;
use crate::probe::read_trimmed;
use crate::target_disk::TargetDisk;

/// Kernel whole-block-device directory; a disk's partitions are its subdirectories.
const SYSFS_BLOCK: &str = "/sys/block";
/// The GPT partition name and the vfat label cloud-init's NoCloud looks for.
pub const CONFIG_DRIVE_LABEL: &str = "CIDATA";
/// The smallest config drive. A `Metadata` wipe zeroes 8 MiB at each end of every
/// partition, so a drive under 16 MiB is wiped whole (§9.3, §9.5).
pub const CONFIG_DRIVE_MIN_BYTES: u64 = 8 << 20;
/// The alignment of the config drive's first LBA.
pub const CONFIG_DRIVE_ALIGN_BYTES: u64 = 1 << 20;
/// The basic data partition type `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`, as stored on disk.
pub const BASIC_DATA_TYPE_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// The config drive file holding the bootstrap user-data, verbatim.
pub const USER_DATA_FILENAME: &str = "user-data";
/// The config drive file holding [`MetaData`].
pub const META_DATA_FILENAME: &str = "meta-data";
/// The config drive file holding the `/network-data` bytes, verbatim.
pub const NETWORK_CONFIG_FILENAME: &str = "network-config";

/// The config drive partition the deploy added and the kernel exposes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigDrive {
    /// The partition's kernel name, e.g. `nvme0n1p3` or `sda3`.
    pub kname: String,
    /// The partition's `major:minor`, the format and the mount bind to it.
    pub dev_number: String,
    /// The disk's logical block size, the filesystem's sector size.
    pub block_size: u64,
    /// The GPT entry [`add_partition`] wrote.
    pub placed: Placed,
}

impl ConfigDrive {
    /// The `/dev` node path, used in error messages.
    pub fn dev_path(&self) -> String {
        format!("/dev/{}", self.kname)
    }

    /// The partition size in bytes.
    pub fn size_bytes(&self) -> u64 {
        (self.placed.last_lba - self.placed.first_lba + 1) * self.block_size
    }
}

/// Why the config drive could not be placed or found. Non-secret.
#[derive(Debug, thiserror::Error)]
pub enum ConfigDriveError {
    /// Opening or identity-checking the whole disk failed.
    #[error(transparent)]
    Device(#[from] DeployError),
    /// Reading or changing the GPT failed (see [`GptError`]).
    #[error("config drive on target disk {disk:?}")]
    Gpt {
        /// The target disk kernel name.
        disk: String,
        /// What went wrong with the table.
        #[source]
        source: GptError,
    },
    /// Drawing the partition's unique GUID, zeroing it, or flushing the disk failed.
    #[error("config drive I/O on target disk {disk:?}")]
    Io {
        /// The target disk kernel name.
        disk: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The kernel exposes no partition with the config drive's entry number.
    #[error("target disk {disk:?} exposes no config drive partition")]
    NotFound {
        /// The target disk kernel name.
        disk: String,
    },
}

/// The NoCloud `meta-data` of a `Generic` deploy (§9.5 step 4). JSON is valid
/// YAML, so it is written with `serde_json`, never assembled by hand.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct MetaData<'a> {
    /// `beskar7.provider-id`, cloud-init's instance identity.
    #[serde(rename = "instance-id")]
    pub instance_id: &'a str,
    /// `beskar7.provider-id` again, for `{{ ds.meta_data.provider_id }}`.
    #[serde(rename = "provider-id")]
    pub provider_id: &'a str,
    /// `beskar7.hostname`, the owner Machine's name.
    #[serde(rename = "local-hostname")]
    pub local_hostname: &'a str,
}

/// The `meta-data` bytes for `provider_id` and `hostname`.
pub fn meta_data(provider_id: &str, hostname: &str) -> Vec<u8> {
    let doc = MetaData {
        instance_id: provider_id,
        provider_id,
        local_hostname: hostname,
    };
    let mut bytes = serde_json::to_vec_pretty(&doc).expect("three strings always serialize");
    bytes.push(b'\n');
    bytes
}

/// Move the backup GPT of the freshly-written image to the end of `target`, add
/// the config drive partition there, zero its range, and flush (§9.5 steps 1–2).
pub fn add_partition(target: &TargetDisk) -> Result<(u64, Placed), ConfigDriveError> {
    let disk = target.kname.clone();
    let io_err = |source| ConfigDriveError::Io {
        disk: disk.clone(),
        source,
    };
    let gpt_err = |source| ConfigDriveError::Gpt {
        disk: disk.clone(),
        source,
    };
    let mut dev = open_target(target)?;
    let block_size = logical_block_size(Path::new(SYSFS_BLOCK), &target.kname);

    let mut table = GptTable::read(&mut dev, block_size, target.size_bytes).map_err(gpt_err)?;
    table.relocate_backup().map_err(gpt_err)?;
    let placed = table
        .add_partition(&NewPartition {
            type_guid: BASIC_DATA_TYPE_GUID,
            unique_guid: random_guid().map_err(io_err)?,
            name: CONFIG_DRIVE_LABEL,
            min_bytes: CONFIG_DRIVE_MIN_BYTES,
            align_bytes: CONFIG_DRIVE_ALIGN_BYTES,
        })
        .map_err(gpt_err)?;
    // Zeroed first, so nothing a previous tenant left there survives the format.
    gpt::zero_range(&mut dev, block_size, placed.first_lba, placed.last_lba).map_err(io_err)?;
    table.write(&mut dev).map_err(gpt_err)?;
    dev.sync_all().map_err(io_err)?;
    Ok((block_size, placed))
}

/// The kernel partition of `target` whose number is `placed`'s entry, after the
/// partition table was re-read (§9.5 step 3).
pub fn find_partition(
    target: &TargetDisk,
    block_size: u64,
    placed: Placed,
) -> Result<ConfigDrive, ConfigDriveError> {
    find_partition_in(Path::new(SYSFS_BLOCK), &target.kname, block_size, placed)
}

/// [`find_partition`] over an injected `/sys/block`-shaped `block_dir`.
fn find_partition_in(
    block_dir: &Path,
    disk: &str,
    block_size: u64,
    placed: Placed,
) -> Result<ConfigDrive, ConfigDriveError> {
    target_partitions(block_dir, disk)
        .into_iter()
        .find(|part| {
            read_trimmed(&block_dir.join(disk).join(part).join("partition"))
                .and_then(|n| n.parse::<u32>().ok())
                == Some(placed.number)
        })
        .map(|part| ConfigDrive {
            dev_number: read_trimmed(&block_dir.join(disk).join(&part).join("dev"))
                .unwrap_or_default(),
            kname: part,
            block_size,
            placed,
        })
        .ok_or_else(|| ConfigDriveError::NotFound {
            disk: disk.to_string(),
        })
}

/// Zero the config drive's range and remove its GPT entry after a failed deploy
/// (§9.5 step 6), so neither the join secret nor an empty drive is left behind.
pub fn discard(
    target: &TargetDisk,
    block_size: u64,
    placed: Placed,
) -> Result<(), ConfigDriveError> {
    let disk = target.kname.clone();
    let mut dev = open_target(target)?;
    gpt::zero_range(&mut dev, block_size, placed.first_lba, placed.last_lba).map_err(|source| {
        ConfigDriveError::Io {
            disk: disk.clone(),
            source,
        }
    })?;
    let gpt_err = |source| ConfigDriveError::Gpt {
        disk: disk.clone(),
        source,
    };
    let mut table = GptTable::read(&mut dev, block_size, target.size_bytes).map_err(gpt_err)?;
    table.remove_partition(placed.number);
    table.write(&mut dev).map_err(gpt_err)?;
    dev.sync_all()
        .map_err(|source| ConfigDriveError::Io { disk, source })
}

/// Open the whole target disk read-write and check it is the selected device (§5).
fn open_target(target: &TargetDisk) -> Result<File, ConfigDriveError> {
    let path = target.dev_path();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|source| DeployError::OpenTarget {
            path: path.clone(),
            source,
        })?;
    deploy::verify_node_identity(&file, &path, &target.dev_number)?;
    Ok(file)
}

/// A random (version 4) GUID in GPT's mixed-endian byte order.
fn random_guid() -> std::io::Result<[u8; 16]> {
    let mut guid = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut guid)?;
    // Byte 7 holds the high byte of the little-endian third field: the version.
    guid[7] = (guid[7] & 0x0F) | 0x40;
    // Byte 8 starts the big-endian fourth field: the RFC 4122 variant.
    guid[8] = (guid[8] & 0x3F) | 0x80;
    Ok(guid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::testutil::{write, Scratch};

    const PLACED: Placed = Placed {
        number: 3,
        first_lba: 2048,
        last_lba: 18431,
    };

    #[test]
    fn meta_data_is_a_yaml_mapping_with_exactly_the_three_keys() {
        let bytes = meta_data("b7://contract-test/host-01", "machine-01");
        let doc: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc.len(), 3);
        assert_eq!(doc["instance-id"], "b7://contract-test/host-01");
        assert_eq!(doc["provider-id"], "b7://contract-test/host-01");
        assert_eq!(doc["local-hostname"], "machine-01");
    }

    #[test]
    fn basic_data_guid_is_the_mixed_endian_encoding_of_the_spec_guid() {
        assert_eq!(
            crate::esp::guid_string(&BASIC_DATA_TYPE_GUID),
            "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
        );
    }

    #[test]
    fn random_guid_is_a_version_4_guid() {
        let g = crate::esp::guid_string(&random_guid().unwrap());
        assert_eq!(&g[14..15], "4");
        assert!(matches!(&g[19..20], "8" | "9" | "a" | "b"), "{g}");
    }

    #[test]
    fn finds_the_partition_by_its_entry_number_on_the_target_only() {
        let s = Scratch::new("cidata-find");
        for (part, n) in [("sda1", 1), ("sda2", 2), ("sda3", 3)] {
            write(
                s.path(),
                &format!("sda/{part}/partition"),
                &format!("{n}\n"),
            );
            write(s.path(), &format!("sda/{part}/dev"), &format!("8:{n}\n"));
        }
        write(s.path(), "sdb/sdb3/partition", "3\n");
        let drive = find_partition_in(s.path(), "sda", 512, PLACED).unwrap();
        assert_eq!(drive.kname, "sda3");
        assert_eq!(drive.dev_number, "8:3");
        assert_eq!(drive.size_bytes(), 8 << 20);
    }

    #[test]
    fn not_found_when_the_kernel_does_not_expose_the_entry() {
        let s = Scratch::new("cidata-missing");
        write(s.path(), "sda/sda1/partition", "1\n");
        assert!(matches!(
            find_partition_in(s.path(), "sda", 512, PLACED),
            Err(ConfigDriveError::NotFound { .. })
        ));
    }
}
