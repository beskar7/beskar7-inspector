//! The `CIDATA` config drive of the `Generic` layout (contract v5 §9.5).
//!
//! A cloud image (Ubuntu, Debian, RHEL-like) has no `COS_OEM`; it reads its
//! first-boot configuration with cloud-init. For `beskar7.layout=generic` the
//! inspector adds a small partition at the end of the target disk, formats it
//! vfat with the label `CIDATA` (cloud-init's NoCloud datasource), and writes
//! `user-data`, `meta-data` and `network-config` to it.
//!
//! This module places and removes the partition ([`add_partition`],
//! [`discard`], which keeps the table entry on request: [`DiscardEntry`]), maps it to the kernel partition the target disk exposes
//! ([`find_partition`]), and renders `meta-data` ([`meta_data`]). Formatting and
//! writing the files share the deploy step's private-mount machinery
//! ([`crate::deploy::format_config_drive`], [`crate::deploy::inject_config_drive`]).
//!
//! The image carries a GPT or an MBR ([`PartitionTable`]). On GPT the backup
//! header moves to the end of the disk first; on MBR the drive takes a free
//! primary slot, and a disk over 2^32 sectors is refused ([`crate::mbr`]).
//!
//! ## Identity (§5 / §9.5 step 3)
//! The whole disk is opened once and identity-checked against
//! [`TargetDisk::dev_number`] before its partition table is changed, and the new
//! partition is found among the target disk's own sysfs partitions by its entry
//! number (GPT entry or MBR primary slot), as [`crate::esp`] does for the ESP.
//!
//! ## Secret hygiene (§9)
//! Nothing here handles the join secret. [`ConfigDriveError`] carries only the
//! disk name and non-secret errors.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::Path;

use serde::Serialize;

use crate::deploy::{self, DeployError};
use crate::esp::logical_block_size;
use crate::gpt::{self, NewPartition, Placed};
use crate::mbr::NewPrimary;
use crate::oem::target_partitions;
use crate::partition_table::{PartitionTable, TableError};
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
/// The MBR type of the config drive: FAT16 with LBA. Informational, cloud-init finds the drive by label.
pub const MBR_FAT16_LBA_TYPE: u8 = 0x0E;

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
    /// The table entry [`add_partition`] wrote.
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
    /// Reading or changing the partition table failed (see [`TableError`]).
    #[error("config drive on target disk {disk:?}")]
    Table {
        /// The target disk kernel name.
        disk: String,
        /// What went wrong with the table.
        #[source]
        source: TableError,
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

/// Add the config drive partition at the end of `target`, zero its range, and
/// flush (§9.5 steps 1-2). On GPT the image's backup header moves to the end first.
pub fn add_partition(target: &TargetDisk) -> Result<(u64, Placed), ConfigDriveError> {
    let disk = target.kname.as_str();
    let mut dev = open_target(target)?;
    let block_size = logical_block_size(Path::new(SYSFS_BLOCK), &target.kname);
    let unique_guid = random_guid().map_err(|e| EditError::Io(e).on(disk))?;
    let placed = add_partition_on(&mut dev, block_size, target.size_bytes, unique_guid)
        .map_err(|e| e.on(disk))?;
    dev.sync_all().map_err(|e| EditError::Io(e).on(disk))?;
    Ok((block_size, placed))
}

/// [`add_partition`] over any disk of `disk_bytes`, without the identity check or the flush.
fn add_partition_on<D: Read + Write + Seek>(
    dev: &mut D,
    block_size: u64,
    disk_bytes: u64,
    unique_guid: [u8; 16],
) -> Result<Placed, EditError> {
    let mut table = PartitionTable::read(dev, block_size, disk_bytes)?;
    let placed = match &mut table {
        PartitionTable::Gpt(gpt) => {
            gpt.relocate_backup().map_err(TableError::from)?;
            gpt.add_partition(&NewPartition {
                type_guid: BASIC_DATA_TYPE_GUID,
                unique_guid,
                name: CONFIG_DRIVE_LABEL,
                min_bytes: CONFIG_DRIVE_MIN_BYTES,
                align_bytes: CONFIG_DRIVE_ALIGN_BYTES,
            })
            .map_err(TableError::from)?
        }
        PartitionTable::Mbr(mbr) => mbr
            .add_partition(&NewPrimary {
                part_type: MBR_FAT16_LBA_TYPE,
                min_bytes: CONFIG_DRIVE_MIN_BYTES,
                align_bytes: CONFIG_DRIVE_ALIGN_BYTES,
            })
            .map_err(TableError::from)?,
    };
    // Zeroed first, so nothing a previous tenant left there survives the format.
    gpt::zero_range(dev, block_size, placed.first_lba, placed.last_lba).map_err(EditError::Io)?;
    table.write(dev)?;
    Ok(placed)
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

/// Whether [`discard`] removes the config drive's table entry after zeroing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardEntry {
    /// Zero the range, then delete the entry: the drive is gone.
    Remove,
    /// Zero the range but keep the entry, because the drive may still be mounted,
    /// so the release wipe (§9.3) can find the partition and zero it again.
    Keep,
}

/// Zero the config drive's range and, per `entry`, remove its table entry after a
/// failed deploy (§9.5 step 6), so neither the join secret nor an empty drive is
/// left behind. A failed zeroing returns before the entry is touched.
pub fn discard(
    target: &TargetDisk,
    block_size: u64,
    placed: Placed,
    entry: DiscardEntry,
) -> Result<(), ConfigDriveError> {
    let disk = target.kname.as_str();
    let mut dev = open_target(target)?;
    discard_on(&mut dev, block_size, target.size_bytes, placed, entry).map_err(|e| e.on(disk))?;
    dev.sync_all().map_err(|e| EditError::Io(e).on(disk))
}

/// [`discard`] over any disk of `disk_bytes`, without the identity check or the flush.
fn discard_on<D: Read + Write + Seek>(
    dev: &mut D,
    block_size: u64,
    disk_bytes: u64,
    placed: Placed,
    entry: DiscardEntry,
) -> Result<(), EditError> {
    gpt::zero_range(dev, block_size, placed.first_lba, placed.last_lba).map_err(EditError::Io)?;
    if entry == DiscardEntry::Keep {
        return Ok(());
    }
    let mut table = PartitionTable::read(dev, block_size, disk_bytes)?;
    table.remove_partition(placed.number);
    table.write(dev)?;
    Ok(())
}

/// A failed disk edit, before it is tagged with the disk name.
#[derive(Debug)]
enum EditError {
    Io(std::io::Error),
    Table(TableError),
}

impl From<TableError> for EditError {
    fn from(e: TableError) -> Self {
        EditError::Table(e)
    }
}

impl EditError {
    /// The [`ConfigDriveError`] for this failure on target disk `disk`.
    fn on(self, disk: &str) -> ConfigDriveError {
        let disk = disk.to_string();
        match self {
            EditError::Io(source) => ConfigDriveError::Io { disk, source },
            EditError::Table(source) => ConfigDriveError::Table { disk, source },
        }
    }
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
    use std::io::Cursor;

    const MIB: u64 = 1 << 20;
    const GUID: [u8; 16] = [0x11; 16];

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

    /// Whether every byte of `placed`'s range on `disk` is zero.
    fn range_is_zero(disk: &[u8], block_size: u64, placed: Placed) -> bool {
        let from = (placed.first_lba * block_size) as usize;
        let to = ((placed.last_lba + 1) * block_size) as usize;
        disk[from..to].iter().all(|&b| b == 0)
    }

    /// Fill `placed`'s range with a stand-in for the drive's files.
    fn scribble(disk: &mut [u8], block_size: u64, placed: Placed) {
        let from = (placed.first_lba * block_size) as usize;
        let to = ((placed.last_lba + 1) * block_size) as usize;
        disk[from..to].fill(0xAB);
    }

    /// The entry number of the drive in `disk`'s table, if it is still there.
    fn entry_after(disk: &mut [u8], block_size: u64, disk_bytes: u64) -> Option<u32> {
        let mut probe = disk.to_vec();
        let placed =
            add_partition_on(&mut Cursor::new(&mut probe), block_size, disk_bytes, GUID).ok()?;
        Some(placed.number)
    }

    #[test]
    fn adds_the_drive_to_a_gpt_and_to_an_mbr_image() {
        for bs in [512u64, 4096] {
            let size = 64 * MIB;
            let mut gpt = crate::gpt::tests::disk_with_image(
                bs,
                32 * MIB,
                size,
                &[(MIB / bs, (16 * MIB) / bs)],
            );
            let mut mbr =
                crate::mbr::tests::disk_with_mbr(size, &[(0x83, MIB / bs, (16 * MIB) / bs)]);
            for disk in [&mut gpt, &mut mbr] {
                let placed =
                    add_partition_on(&mut Cursor::new(&mut *disk), bs, size, GUID).unwrap();
                assert_eq!(placed.number, 2, "block size {bs}");
                assert_eq!(placed.first_lba % (CONFIG_DRIVE_ALIGN_BYTES / bs), 0);
                assert!(range_is_zero(disk, bs, placed));
            }
        }
    }

    #[test]
    fn an_image_without_a_partition_table_is_refused() {
        let mut blank = vec![0u8; 64 * MIB as usize];
        assert!(matches!(
            add_partition_on(&mut Cursor::new(&mut blank), 512, 64 * MIB, GUID),
            Err(EditError::Table(TableError::NoTable))
        ));
    }

    #[test]
    fn discard_zeroes_the_range_and_removes_or_keeps_the_entry() {
        let size = 64 * MIB;
        let images = [
            crate::gpt::tests::disk_with_image(512, 32 * MIB, size, &[(2048, 4096)]),
            crate::mbr::tests::disk_with_mbr(size, &[(0x83, 2048, 4096)]),
        ];
        for image in images {
            for entry in [DiscardEntry::Remove, DiscardEntry::Keep] {
                let mut disk = image.clone();
                let placed =
                    add_partition_on(&mut Cursor::new(&mut disk), 512, size, GUID).unwrap();
                scribble(&mut disk, 512, placed);

                discard_on(&mut Cursor::new(&mut disk), 512, size, placed, entry).unwrap();

                assert!(range_is_zero(&disk, 512, placed), "{entry:?}");
                // With the entry kept, slot 2 is taken and the next drive lands in slot 3.
                let next = entry_after(&mut disk, 512, size);
                match entry {
                    DiscardEntry::Remove => assert_eq!(next, Some(placed.number)),
                    DiscardEntry::Keep => assert_ne!(next, Some(placed.number)),
                }
            }
        }
    }
}
