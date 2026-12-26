//! Resolves `/dev/disk/by-id` and `/dev/disk/by-path` names without udev.
//!
//! On an installed OS udev creates these links. The initramfs has no udev, so this
//! module computes from sysfs the names udev gives each whole disk and compares them
//! with the pin. The naming follows systemd's `60-persistent-storage.rules` and the
//! `ata_id`, `scsi_id` and `path_id` helpers it calls.
//!
//! A wrong match overwrites the wrong disk, so the module fails closed:
//!   * only an exact match counts, and a name that two disks have is refused;
//!   * a name is computed only when sysfs holds everything it is made of. A disk has
//!     no such name here otherwise, never a guessed one;
//!   * a name that means another disk in some udev versions never selects one
//!     ([`Names::disputed`]).
//!
//! [`by_id`] and [`by_path`] hold the rules per directory, [`vpd`] decodes the SCSI
//! identification pages, [`rule_text`] has udev's character replacement and [`sysfs`]
//! the walk from a disk up to its PCI function. Everything reads an injected
//! `/sys/block`-shaped tree, so it is tested without a live host.

use std::fs;
use std::path::Path;

use crate::logger::TARGET_DISK;
use crate::target_disk::dev_node;

mod by_id;
mod by_path;
mod rule_text;
mod sysfs;
#[cfg(test)]
pub(crate) mod testutil;
mod vpd;

/// Where udev puts its links; one directory per kind of name.
const DEV_DISK: &str = "/dev/disk/";
const BY_ID: &str = "by-id";
const BY_PATH: &str = "by-path";
/// What udev appends to a disk's name for its partitions, followed by the number.
const PARTITION_SUFFIX: &str = "-part";
/// The directory newer udev versions keep a disk's partition links in, below its by-path name.
const PARTITION_DIR: &str = "-part/";

/// Why a `/dev/disk/by-*` pin does not name exactly one disk.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    /// The link is in a directory whose names are not computed, such as `by-uuid`.
    #[error("only /dev/disk/by-id and /dev/disk/by-path links can name a disk")]
    UnsupportedDirectory,
    /// The link is a partition's (`-partN`).
    #[error("this link names a partition, not a whole disk")]
    Partition,
    /// No disk has the name.
    #[error("no disk on this host has this link name")]
    NoDisk,
    /// More than one disk has the name: two paths to one disk, or a duplicate serial.
    #[error("more than one disk has this link name: {knames}")]
    SeveralDisks {
        /// The kernel names of the disks, comma-separated.
        knames: String,
    },
}

/// The names udev gives a disk.
#[derive(Default)]
struct Names {
    /// Names that mean this disk whenever udev gives them.
    certain: Vec<String>,
    /// Names that udev may also give to another disk of the same controller. They count
    /// when a pin is checked for ambiguity, but never select this disk.
    disputed: Vec<String>,
}

impl Names {
    /// The same names below `directory`.
    fn below(self, directory: &str) -> Self {
        let place = |names: Vec<String>| {
            names
                .iter()
                .map(|name| format!("{directory}/{name}"))
                .collect()
        };
        Self {
            certain: place(self.certain),
            disputed: place(self.disputed),
        }
    }
}

/// A whole disk and its link names, relative to `/dev/disk/`.
struct NamedDisk {
    kname: String,
    certain: Vec<String>,
    disputed: Vec<String>,
}

impl NamedDisk {
    fn claims(&self, link: &str) -> bool {
        contains(&self.certain, link) || contains(&self.disputed, link)
    }
}

/// Whether `names` has exactly `link`: no prefix, case or whitespace tolerance.
fn contains(names: &[String], link: &str) -> bool {
    names.iter().any(|name| name == link)
}

/// Whether `pin` is a path below `/dev/disk/`.
pub(crate) fn is_link(pin: &str) -> bool {
    pin.starts_with(DEV_DISK)
}

/// The kernel name of the one disk udev would link `pin` to. When no disk has the
/// name, logs the names the disks do have.
pub(crate) fn resolve(pin: &str, block_dir: &Path) -> Result<String, LinkError> {
    let link = pin.strip_prefix(DEV_DISK).unwrap_or(pin);
    let (directory, name) = link.split_once('/').unwrap_or((link, ""));
    if ![BY_ID, BY_PATH].contains(&directory) {
        return Err(LinkError::UnsupportedDirectory);
    }
    if names_partition(name) {
        return Err(LinkError::Partition);
    }

    let disks = named_disks(block_dir);
    let claimants: Vec<&NamedDisk> = disks.iter().filter(|disk| disk.claims(link)).collect();
    match claimants.as_slice() {
        [disk] if contains(&disk.certain, link) => Ok(disk.kname.clone()),
        [] | [_] => {
            log_names(&disks);
            Err(LinkError::NoDisk)
        }
        several => Err(LinkError::SeveralDisks {
            knames: several
                .iter()
                .map(|disk| disk.kname.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        }),
    }
}

/// Whether a link name is a partition's: `<disk>-part<N>` or below `<disk>-part/`.
fn names_partition(name: &str) -> bool {
    let numbered = name
        .rsplit_once(PARTITION_SUFFIX)
        .is_some_and(|(_, number)| {
            !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
        });
    numbered || name.contains(PARTITION_DIR)
}

/// The physical whole disks in `block_dir` with their link names, in name order.
fn named_disks(block_dir: &Path) -> Vec<NamedDisk> {
    let Ok(entries) = fs::read_dir(block_dir) else {
        return Vec::new();
    };
    let mut knames: Vec<_> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|kname| has_node_and_device(&block_dir.join(kname)))
        .collect();
    knames.sort();
    knames
        .into_iter()
        .map(|kname| named_disk(kname, block_dir))
        .collect()
}

/// Virtual disks have no `device`. The hidden per-path disks of a multipath NVMe
/// namespace have no `dev`, so udev makes no links for them.
fn has_node_and_device(disk_dir: &Path) -> bool {
    disk_dir.join("dev").exists() && disk_dir.join("device").exists()
}

/// Compute the link names of disk `kname`.
fn named_disk(kname: String, block_dir: &Path) -> NamedDisk {
    let chain = sysfs::device_chain(&block_dir.join(&kname));
    let by_id = by_id::names(&kname, &chain).below(BY_ID);
    let by_path = by_path::names(&chain).below(BY_PATH);
    let mut certain = [by_id.certain, by_path.certain].concat();
    certain.sort();
    certain.dedup();
    NamedDisk {
        kname,
        certain,
        disputed: [by_id.disputed, by_path.disputed].concat(),
    }
}

/// Log the names each disk has, so the operator can correct the pin.
fn log_names(disks: &[NamedDisk]) {
    for disk in disks {
        let node = dev_node(&disk.kname);
        if disk.certain.is_empty() {
            log::info!(target: TARGET_DISK, "{node} has no supported link name");
            continue;
        }
        log::info!(target: TARGET_DISK, "{node} has the links {}", disk.certain.join(" "));
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{Nvme, Sata, SysTree};
    use super::*;

    fn nvme(serial: &'static str) -> Nvme {
        Nvme {
            model: "Test NVMe 1TB",
            serial,
            nsid: 1,
            wwid: "eui.00000000000000010000000000000002",
        }
    }

    #[test]
    fn a_link_resolves_to_the_disk_that_has_it() {
        let tree = SysTree::new("resolve");
        tree.nvme("nvme0n1", "0000:01:00.0", &nvme("SN1"));
        tree.nvme(
            "nvme1n1",
            "0000:02:00.0",
            &Nvme {
                wwid: "eui.0000000000000003",
                ..nvme("SN2")
            },
        );
        for (link, want) in [
            ("by-id/nvme-Test_NVMe_1TB_SN1", "nvme0n1"),
            ("by-id/nvme-Test_NVMe_1TB_SN2_1", "nvme1n1"),
            ("by-id/nvme-eui.0000000000000003", "nvme1n1"),
            ("by-path/pci-0000:01:00.0-nvme-1", "nvme0n1"),
        ] {
            let got = resolve(&format!("/dev/disk/{link}"), tree.block_dir());
            assert_eq!(got.as_deref(), Ok(want), "{link}");
        }
    }

    #[test]
    fn only_an_exact_name_matches() {
        let tree = SysTree::new("resolve-exact");
        tree.nvme("nvme0n1", "0000:01:00.0", &nvme("SN1"));
        for name in [
            "nvme-Test_NVMe_1TB_SN",
            "nvme-Test_NVMe_1TB_SN11",
            "nvme-Test_NVMe_1TB_sn1",
            "nvme-Test_NVMe_1TB",
            "nvme-Test NVMe 1TB_SN1",
            "Test_NVMe_1TB_SN1",
            "pci-0000:01:00.0-nvme-1",
            "../by-id/nvme-Test_NVMe_1TB_SN1",
            "",
        ] {
            let got = resolve(&format!("/dev/disk/by-id/{name}"), tree.block_dir());
            assert_eq!(got, Err(LinkError::NoDisk), "{name:?}");
        }
    }

    #[test]
    fn a_name_two_disks_have_is_refused() {
        let tree = SysTree::new("resolve-duplicate");
        tree.nvme("nvme0n1", "0000:01:00.0", &nvme("SAME"));
        tree.nvme("nvme1n1", "0000:02:00.0", &nvme("SAME"));
        let refused = Err(LinkError::SeveralDisks {
            knames: "nvme0n1, nvme1n1".into(),
        });
        for name in [
            "nvme-Test_NVMe_1TB_SAME",
            "nvme-Test_NVMe_1TB_SAME_1",
            "nvme-eui.00000000000000010000000000000002",
        ] {
            let got = resolve(&format!("/dev/disk/by-id/{name}"), tree.block_dir());
            assert_eq!(got, refused, "{name}");
        }
        // The path still tells them apart.
        let by_path = "/dev/disk/by-path/pci-0000:02:00.0-nvme-1";
        assert_eq!(resolve(by_path, tree.block_dir()).as_deref(), Ok("nvme1n1"));
    }

    #[test]
    fn the_nvme_name_without_a_namespace_selects_only_a_lone_first_namespace() {
        // Up to systemd 255 every namespace claims it, later only the first.
        let first = nvme("SN1");
        let second = Nvme {
            nsid: 2,
            wwid: "eui.0000000000000009",
            ..first
        };
        let bare = "/dev/disk/by-id/nvme-Test_NVMe_1TB_SN1";

        let tree = SysTree::new("resolve-first-namespace");
        tree.nvme("nvme0n1", "0000:01:00.0", &first);
        assert_eq!(resolve(bare, tree.block_dir()).as_deref(), Ok("nvme0n1"));
        tree.nvme("nvme0n2", "0000:01:00.0", &second);
        assert!(matches!(
            resolve(bare, tree.block_dir()),
            Err(LinkError::SeveralDisks { .. })
        ));

        let tree = SysTree::new("resolve-second-namespace");
        tree.nvme("nvme0n2", "0000:01:00.0", &second);
        assert_eq!(resolve(bare, tree.block_dir()), Err(LinkError::NoDisk));
        let numbered = format!("{bare}_2");
        assert_eq!(
            resolve(&numbered, tree.block_dir()).as_deref(),
            Ok("nvme0n2")
        );
    }

    #[test]
    fn the_ata_port_name_selects_only_a_lone_first_device() {
        let port = "/dev/disk/by-path/pci-0000:00:01.1-ata-1";
        let tree = SysTree::new("resolve-ata-first");
        tree.sata_at("sda", "0000:00:01.1", 1, "0:0:0:0");
        assert_eq!(resolve(port, tree.block_dir()).as_deref(), Ok("sda"));
        tree.sata_at("sdb", "0000:00:01.1", 1, "0:0:1:0");
        assert!(matches!(
            resolve(port, tree.block_dir()),
            Err(LinkError::SeveralDisks { .. })
        ));

        let tree = SysTree::new("resolve-ata-second");
        tree.sata_at("sdb", "0000:00:01.1", 1, "0:0:1:0");
        assert_eq!(resolve(port, tree.block_dir()), Err(LinkError::NoDisk));
        assert_eq!(
            resolve(&format!("{port}.1"), tree.block_dir()).as_deref(),
            Ok("sdb")
        );
    }

    #[test]
    fn a_partition_link_never_resolves_to_its_disk() {
        let tree = SysTree::new("resolve-partition");
        tree.nvme("nvme0n1", "0000:01:00.0", &nvme("SN1"));
        for link in [
            "by-id/nvme-Test_NVMe_1TB_SN1-part1",
            "by-id/nvme-eui.00000000000000010000000000000002-part12",
            "by-id/nvme-unknown-part3",
            "by-path/pci-0000:01:00.0-nvme-1-part2",
            "by-path/pci-0000:01:00.0-nvme-1-part/by-partnum/2",
        ] {
            let got = resolve(&format!("/dev/disk/{link}"), tree.block_dir());
            assert_eq!(got, Err(LinkError::Partition), "{link}");
        }
    }

    #[test]
    fn other_link_directories_are_unsupported() {
        let tree = SysTree::new("resolve-directory");
        tree.nvme("nvme0n1", "0000:01:00.0", &nvme("SN1"));
        for link in [
            "by-uuid/0000-0001",
            "by-label/root",
            "by-partuuid/00000000-0000-0000-0000-000000000001",
            "by-diskseq/1",
            "by-ID/nvme-Test_NVMe_1TB_SN1",
            "nvme-Test_NVMe_1TB_SN1",
        ] {
            let got = resolve(&format!("/dev/disk/{link}"), tree.block_dir());
            assert_eq!(got, Err(LinkError::UnsupportedDirectory), "{link}");
        }
    }

    #[test]
    fn a_hidden_nvme_path_disk_does_not_make_its_namespace_ambiguous() {
        let tree = SysTree::new("resolve-hidden");
        tree.nvme("nvme0n1", "0000:01:00.0", &nvme("SN1"));
        let hidden = tree.nvme("nvme0c0n1", "0000:01:00.0", &nvme("SN1"));
        std::fs::remove_file(hidden.join("dev")).unwrap();

        let link = "/dev/disk/by-id/nvme-eui.00000000000000010000000000000002";
        assert_eq!(resolve(link, tree.block_dir()).as_deref(), Ok("nvme0n1"));
    }

    #[test]
    fn a_disk_without_the_ata_page_has_no_ata_name() {
        let tree = SysTree::new("resolve-no-ata-page");
        let sata = Sata {
            model: "TESTDISK MODEL-LONGER THAN SIXTEEN",
            serial: "SN0001",
            wwn: Some(0x5000_0000_0000_0001),
        };
        let disk = tree.sata("sda", 1, &sata);
        let link = "/dev/disk/by-id/ata-TESTDISK_MODEL-LONGER_THAN_SIXTEEN_SN0001";
        assert_eq!(resolve(link, tree.block_dir()).as_deref(), Ok("sda"));

        std::fs::remove_file(disk.join("device/vpd_pg89")).unwrap();
        for name in [
            "ata-TESTDISK_MODEL-LONGER_THAN_SIXTEEN_SN0001",
            // `device/model` holds only the first 16 characters.
            "ata-TESTDISK_MODEL-L_SN0001",
        ] {
            let got = resolve(&format!("/dev/disk/by-id/{name}"), tree.block_dir());
            assert_eq!(got, Err(LinkError::NoDisk), "{name}");
        }
    }

    /// No computed name may be a link this machine's udev made to another disk.
    #[test]
    #[ignore = "reads the live /sys and /dev/disk of a host with udev"]
    fn computed_names_agree_with_the_links_udev_made() {
        let block_dir = Path::new("/sys/block");
        for disk in named_disks(block_dir) {
            for link in &disk.certain {
                let path = Path::new(DEV_DISK).join(link);
                let made = fs::canonicalize(&path);
                let verdict = match resolve(path.to_str().unwrap(), block_dir) {
                    Err(e) => e.to_string(),
                    Ok(kname) => match made {
                        Ok(node) => {
                            assert_eq!(node, Path::new(&dev_node(&kname)), "{link}");
                            "matches".to_string()
                        }
                        Err(_) => "is not a link here".to_string(),
                    },
                };
                println!("{}: {link}: {verdict}", disk.kname);
            }
        }
    }
}
