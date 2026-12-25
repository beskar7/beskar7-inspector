//! The `/dev/disk/by-id` names of a whole disk.
//!
//! | disk | names |
//! |------|-------|
//! | NVMe | `nvme-<wwid>`, `nvme-<model>_<serial>`, `nvme-<model>_<serial>_<nsid>` |
//! | virtio | `virtio-<serial>` |
//! | SCSI, SAS, RAID volume | `wwn-0x<naa>`, `scsi-3<naa>` |
//! | SATA | those, and `ata-<model>_<serial>` |
//!
//! The NVMe name without a namespace is certain only for namespace 1. A USB disk has
//! none: udev names it from USB descriptors.

use std::fs;
use std::path::Path;

use super::rule_text::{attr, link_name, replace};
use super::sysfs::Device;
use super::vpd::{ata_identity, lun_naa};
use super::Names;

const NVME_PREFIX: &str = "nvme";
const VIRTIO_PREFIX: &str = "vd";
const SCSI_PREFIX: &str = "sd";
const USB_SUBSYSTEM: &str = "usb";

const WWID_ATTR: &str = "wwid";
const NSID_ATTR: &str = "nsid";
const VIRTIO_SERIAL_ATTR: &str = "serial";
const NVME_MODEL_ATTR: &str = "device/model";
const NVME_SERIAL_ATTR: &str = "device/serial";
const SCSI_VENDOR_ATTR: &str = "device/vendor";
const DEVICE_ID_PAGE_ATTR: &str = "device/vpd_pg83";
const ATA_INFO_PAGE_ATTR: &str = "device/vpd_pg89";

/// The namespace whose name without a number every udev version makes.
const FIRST_NAMESPACE: &str = "1";
/// The SCSI vendor the kernel or a SAS HBA gives a SATA disk.
const ATA_VENDOR: &str = "ATA";

/// The by-id names of disk `kname`, whose own device is the first of `chain`.
pub(super) fn names(kname: &str, chain: &[Device]) -> Names {
    let on_usb = chain
        .iter()
        .any(|d| d.subsystem.as_deref() == Some(USB_SUBSYSTEM));
    let Some(disk) = chain.first().filter(|_| !on_usb) else {
        return Names::default();
    };
    if kname.starts_with(NVME_PREFIX) {
        return nvme(&disk.dir);
    }
    let certain = if kname.starts_with(VIRTIO_PREFIX) {
        virtio(&disk.dir)
    } else if kname.starts_with(SCSI_PREFIX) {
        scsi(&disk.dir)
    } else {
        Vec::new()
    };
    Names {
        certain,
        ..Names::default()
    }
}

fn nvme(disk: &Path) -> Names {
    let mut names = Names::default();
    let wwid = attr(&disk.join(WWID_ATTR)).and_then(|wwid| link_name(&wwid));
    names.certain.extend(wwid.map(nvme_name));

    let model = attr(&disk.join(NVME_MODEL_ATTR));
    let serial = attr(&disk.join(NVME_SERIAL_ATTR));
    let nsid = attr(&disk.join(NSID_ATTR));
    let Some(((model, serial), nsid)) = model.zip(serial).zip(nsid) else {
        return names;
    };
    let id = format!("{model}_{serial}");
    names
        .certain
        .push(nvme_name(replace(&format!("{id}_{nsid}"))));
    // udev links both spellings of a value with repeated spaces.
    let unnumbered = link_name(&id).into_iter().chain([replace(&id)]);
    let unnumbered = unnumbered.map(nvme_name);
    if nsid == FIRST_NAMESPACE {
        names.certain.extend(unnumbered);
    } else {
        names.disputed.extend(unnumbered);
    }
    names
}

fn nvme_name(id: String) -> String {
    format!("nvme-{id}")
}

fn virtio(disk: &Path) -> Vec<String> {
    attr(&disk.join(VIRTIO_SERIAL_ATTR))
        .and_then(|serial| link_name(&serial))
        .map(|serial| format!("virtio-{serial}"))
        .into_iter()
        .collect()
}

fn scsi(disk: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(naa) = page(disk, DEVICE_ID_PAGE_ATTR).and_then(|raw| lun_naa(&raw)) {
        names.push(format!("wwn-0x{naa}"));
        names.push(format!("scsi-3{naa}"));
    }
    if attr(&disk.join(SCSI_VENDOR_ATTR)).as_deref() != Some(ATA_VENDOR) {
        return names;
    }
    if let Some(ata) = page(disk, ATA_INFO_PAGE_ATTR).and_then(|raw| ata_identity(&raw)) {
        names.extend(ata.model_serial.map(|id| format!("ata-{id}")));
        names.extend(ata.wwn.map(|wwn| format!("wwn-0x{wwn}")));
    }
    names
}

fn page(disk: &Path, attr: &str) -> Option<Vec<u8>> {
    fs::read(disk.join(attr)).ok()
}

#[cfg(test)]
mod tests {
    use super::super::sysfs::device_chain;
    use super::super::testutil::{device_id_page, Nvme, Sata, SysTree};
    use super::*;

    const REGISTERED: [u8; 8] = [0x50, 0, 0xc5, 0, 0, 0, 0, 0x01];
    const EXTENDED: [u8; 16] = [0x60, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn all_names(tree: &SysTree, kname: &str) -> Names {
        names(kname, &device_chain(&tree.block_dir().join(kname)))
    }

    fn by_id(tree: &SysTree, kname: &str) -> Vec<String> {
        let mut names = all_names(tree, kname).certain;
        names.sort();
        names.dedup();
        names
    }

    #[test]
    fn nvme_names_come_from_the_wwid_and_the_model_and_serial() {
        let tree = SysTree::new("by-id-nvme");
        let disk = Nvme {
            model: "Test NVMe (A) 1TB",
            serial: "SN0001",
            nsid: 1,
            wwid: "uuid.00000000-0000-0000-0000-000000000001",
        };
        tree.nvme("nvme0n1", "0000:01:00.0", &disk);
        assert_eq!(
            by_id(&tree, "nvme0n1"),
            [
                "nvme-Test_NVMe__A__1TB_SN0001",
                "nvme-Test_NVMe__A__1TB_SN0001_1",
                "nvme-uuid.00000000-0000-0000-0000-000000000001",
            ]
        );
    }

    #[test]
    fn nvme_values_with_padding_or_a_slash_get_each_spelling_udev_links() {
        let tree = SysTree::new("by-id-nvme-spaces");
        let padded = Nvme {
            model: "Test  NVMe",
            serial: "  SN1",
            nsid: 1,
            wwid: "",
        };
        tree.nvme("nvme0n1", "0000:01:00.0", &padded);
        assert_eq!(
            by_id(&tree, "nvme0n1"),
            [
                "nvme-Test_NVMe__SN1",
                "nvme-Test__NVMe___SN1",
                "nvme-Test__NVMe___SN1_1",
            ]
        );

        let slashed = Nvme {
            model: "Test/NVMe",
            serial: "SN2",
            nsid: 1,
            wwid: "",
        };
        tree.nvme("nvme1n1", "0000:02:00.0", &slashed);
        assert_eq!(
            by_id(&tree, "nvme1n1"),
            ["nvme-Test_NVMe_SN2", "nvme-Test_NVMe_SN2_1"]
        );
    }

    #[test]
    fn only_the_first_namespace_is_certain_of_the_name_without_a_number() {
        let tree = SysTree::new("by-id-nvme-namespace");
        let second = Nvme {
            model: "Test NVMe",
            serial: "SN1",
            nsid: 2,
            wwid: "",
        };
        tree.nvme("nvme0n2", "0000:01:00.0", &second);
        let names = all_names(&tree, "nvme0n2");
        assert_eq!(names.certain, ["nvme-Test_NVMe_SN1_2"]);
        assert_eq!(names.disputed, ["nvme-Test_NVMe_SN1", "nvme-Test_NVMe_SN1"]);
    }

    #[test]
    fn nvme_without_a_serial_keeps_only_the_wwid_name() {
        let tree = SysTree::new("by-id-nvme-no-serial");
        let disk = Nvme {
            model: "Test NVMe",
            serial: "",
            nsid: 1,
            wwid: "eui.0000000000000001",
        };
        tree.nvme("nvme0n1", "0000:01:00.0", &disk);
        assert_eq!(by_id(&tree, "nvme0n1"), ["nvme-eui.0000000000000001"]);
    }

    #[test]
    fn virtio_name_is_the_serial() {
        let tree = SysTree::new("by-id-virtio");
        tree.virtio("vda", "0000:00:04.0", "root disk");
        tree.virtio("vdb", "0000:00:05.0", "");
        tree.virtio("vdc", "0000:00:06.0", "a/b");
        assert_eq!(by_id(&tree, "vda"), ["virtio-root_disk"]);
        assert!(by_id(&tree, "vdb").is_empty());
        assert!(by_id(&tree, "vdc").is_empty());
    }

    #[test]
    fn sata_names_come_from_the_identify_data() {
        let tree = SysTree::new("by-id-sata");
        let disk = Sata {
            model: "TESTDISK MODEL-LONGER THAN SIXTEEN",
            serial: "    SN0001",
            wwn: Some(0x5000_0000_0000_0001),
        };
        tree.sata("sda", 2, &disk);
        assert_eq!(
            by_id(&tree, "sda"),
            [
                "ata-TESTDISK_MODEL-LONGER_THAN_SIXTEEN_SN0001",
                "scsi-35000000000000001",
                "wwn-0x5000000000000001",
            ]
        );
    }

    #[test]
    fn scsi_names_come_from_the_naa_with_its_extension() {
        let tree = SysTree::new("by-id-scsi");
        tree.scsi("sda", "0000:03:00.0", "0:2:0:0", &[(1, 3, &EXTENDED)]);
        tree.scsi("sdb", "0000:03:00.0", "0:2:1:0", &[(1, 3, &REGISTERED)]);
        assert_eq!(
            by_id(&tree, "sda"),
            [
                "scsi-3600102030405060708090a0b0c0d0e0f",
                "wwn-0x600102030405060708090a0b0c0d0e0f",
            ]
        );
        assert_eq!(
            by_id(&tree, "sdb"),
            ["scsi-35000c50000000001", "wwn-0x5000c50000000001"]
        );
    }

    #[test]
    fn a_missing_device_id_page_gives_a_scsi_disk_no_name() {
        let tree = SysTree::new("by-id-no-page");
        let disk = tree.scsi("sda", "0000:03:00.0", "0:2:0:0", &[(1, 3, &REGISTERED)]);
        std::fs::remove_file(disk.join("device/vpd_pg83")).unwrap();
        assert!(by_id(&tree, "sda").is_empty());
    }

    #[test]
    fn only_a_disk_with_the_ata_vendor_gets_an_ata_name() {
        let tree = SysTree::new("by-id-vendor");
        let disk = tree.sata(
            "sda",
            1,
            &Sata {
                model: "TESTDISK",
                serial: "SN1",
                wwn: None,
            },
        );
        assert_eq!(by_id(&tree, "sda"), ["ata-TESTDISK_SN1"]);
        std::fs::write(disk.join("device/vendor"), "TESTCORP\n").unwrap();
        assert!(by_id(&tree, "sda").is_empty());
    }

    #[test]
    fn a_usb_disk_has_no_name() {
        let tree = SysTree::new("by-id-usb");
        tree.device("pci0000:00/0000:00:14.0", Some("pci"));
        tree.device("pci0000:00/0000:00:14.0/usb2", Some("usb"));
        let host = "pci0000:00/0000:00:14.0/usb2/host8";
        let disk = tree.scsi_disk("sda", host, "8:0:0:0");
        let page = device_id_page(&[(1, 3, &REGISTERED)]);
        std::fs::write(disk.join("device/vpd_pg83"), page).unwrap();
        assert!(by_id(&tree, "sda").is_empty());
    }
}
