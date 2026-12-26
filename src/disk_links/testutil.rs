//! A `/sys` tree with devices, buses and `/sys/block` links, for the link name tests.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::probe::testutil::{write, Scratch};

/// The AHCI controller the SATA disks hang from.
const AHCI: &str = "0000:00:17.0";
const PCI_ROOT: &str = "pci0000:00";
const PCI_BRIDGE: &str = "pci0000:00/0000:00:1d.0";
/// Size of the whole ATA Information page.
const ATA_PAGE_LEN: usize = 572;
const IDENTIFY_OFFSET: usize = 60;

/// What sysfs says about an NVMe namespace.
#[derive(Clone, Copy)]
pub struct Nvme {
    pub model: &'static str,
    pub serial: &'static str,
    pub nsid: u32,
    pub wwid: &'static str,
}

/// What a SATA disk's IDENTIFY data holds.
#[derive(Clone, Copy)]
pub struct Sata {
    pub model: &'static str,
    pub serial: &'static str,
    pub wwn: Option<u64>,
}

/// Code set, association and type, and identifier of a page 83h designator.
pub type Designator<'a> = (u8, u8, &'a [u8]);

/// A `/sys`-shaped scratch tree.
pub struct SysTree {
    scratch: Scratch,
    block_dir: PathBuf,
}

impl SysTree {
    pub fn new(tag: &str) -> Self {
        let scratch = Scratch::new(tag);
        let block_dir = scratch.path().join("block");
        fs::create_dir_all(&block_dir).unwrap();
        Self { scratch, block_dir }
    }

    pub fn root(&self) -> &Path {
        self.scratch.path()
    }

    pub fn block_dir(&self) -> &Path {
        &self.block_dir
    }

    /// Create the device `rel` below `devices/`, on `subsystem` if it is on one.
    pub fn device(&self, rel: &str, subsystem: Option<&str>) -> PathBuf {
        let dir = self.root().join("devices").join(rel);
        write(&dir, "uevent", "");
        let link = dir.join("subsystem");
        if let (Some(name), false) = (subsystem, link.is_symlink()) {
            symlink(self.root().join("bus").join(name), link).unwrap();
        }
        dir
    }

    /// Create a 1 TB disk `kname` at `rel` below its parent device, with its
    /// `/sys/block` link.
    pub fn disk(&self, kname: &str, parent: &str, rel: &str) -> PathBuf {
        let dir = self.device(&format!("{parent}/{rel}"), Some("block"));
        write(&dir, "dev", "8:0\n");
        write(&dir, "size", "1953125000\n");
        write(&dir, "removable", "0\n");
        write(&dir, "ro", "0\n");
        symlink(self.root().join("devices").join(parent), dir.join("device")).unwrap();
        symlink(&dir, self.block_dir.join(kname)).unwrap();
        dir
    }

    /// An NVMe namespace on the PCI function at `address`, behind a bridge.
    pub fn nvme(&self, kname: &str, address: &str, nvme: &Nvme) -> PathBuf {
        self.device(PCI_ROOT, None);
        self.device(PCI_BRIDGE, Some("pci"));
        self.device(&format!("{PCI_BRIDGE}/{address}"), Some("pci"));
        let controller = format!("{PCI_BRIDGE}/{address}/nvme/nvme0");
        let dir = self.device(&controller, Some("nvme"));
        write(&dir, "model", &format!("{}\n", nvme.model));
        write(&dir, "serial", &format!("{}\n", nvme.serial));
        let disk = self.disk(kname, &controller, kname);
        write(&disk, "nsid", &format!("{}\n", nvme.nsid));
        write(&disk, "wwid", &format!("{}\n", nvme.wwid));
        disk
    }

    /// A virtio disk on the PCI function at `address`; its serial has no newline.
    pub fn virtio(&self, kname: &str, address: &str, serial: &str) -> PathBuf {
        self.device(PCI_ROOT, None);
        self.device(&format!("{PCI_ROOT}/{address}"), Some("pci"));
        let parent = format!("{PCI_ROOT}/{address}/virtio1");
        self.device(&parent, Some("virtio"));
        let disk = self.disk(kname, &parent, &format!("block/{kname}"));
        write(&disk, "serial", serial);
        disk
    }

    /// A SATA disk on `port` of the AHCI controller, with the pages libata makes.
    pub fn sata(&self, kname: &str, port: u32, sata: &Sata) -> PathBuf {
        let host = port - 1;
        let disk = self.sata_at(kname, AHCI, port, &format!("{host}:0:0:0"));
        let device = disk.join("device");
        write(&device, "vendor", "ATA     \n");
        write(
            &device,
            "model",
            &format!("{}\n", &sata.model[..sata.model.len().min(16)]),
        );
        fs::write(device.join("vpd_pg89"), ata_page(sata)).unwrap();
        let mut designators: Vec<Designator> = vec![(2, 0, sata.serial.as_bytes())];
        let wwn = sata.wwn.map(u64::to_be_bytes);
        designators.extend(wwn.iter().map(|id| (1, 3, id.as_slice())));
        fs::write(device.join("vpd_pg83"), device_id_page(&designators)).unwrap();
        disk
    }

    /// A SATA disk with the SCSI address `hctl`, and no identification pages.
    pub fn sata_at(&self, kname: &str, controller: &str, port: u32, hctl: &str) -> PathBuf {
        self.device(PCI_ROOT, None);
        let function = format!("{PCI_ROOT}/{controller}");
        self.device(&function, Some("pci"));
        let port_dir = self.device(&format!("{function}/ata{port}"), None);
        write(
            &port_dir,
            &format!("ata_port/ata{port}/port_no"),
            &format!("{port}\n"),
        );
        let host = hctl.split(':').next().unwrap();
        self.scsi_disk(kname, &format!("{function}/ata{port}/host{host}"), hctl)
    }

    /// A SCSI disk of the controller at `address`, with these page 83h designators.
    pub fn scsi(&self, kname: &str, address: &str, hctl: &str, ids: &[Designator]) -> PathBuf {
        self.device(PCI_ROOT, None);
        let function = format!("{PCI_ROOT}/{address}");
        self.device(&function, Some("pci"));
        let host = hctl.split(':').next().unwrap();
        let disk = self.scsi_disk(kname, &format!("{function}/host{host}"), hctl);
        write(&disk, "device/vendor", "TESTCORP\n");
        fs::write(disk.join("device/vpd_pg83"), device_id_page(ids)).unwrap();
        disk
    }

    /// A SCSI disk with the address `hctl` on the SCSI host device `host`.
    pub fn scsi_disk(&self, kname: &str, host: &str, hctl: &str) -> PathBuf {
        self.device(host, Some("scsi"));
        self.scsi_disk_below(kname, host, hctl)
    }

    /// A SCSI disk with the address `hctl` whose target is below `parent`.
    pub fn scsi_disk_below(&self, kname: &str, parent: &str, hctl: &str) -> PathBuf {
        let (target, _lun) = hctl.rsplit_once(':').unwrap();
        let target = format!("{parent}/target{target}");
        self.device(&target, Some("scsi"));
        let lun = format!("{target}/{hctl}");
        self.device(&lun, Some("scsi"));
        self.disk(kname, &lun, &format!("block/{kname}"))
    }
}

/// An ATA Information page like libata's, with byte-swapped, space-padded strings.
pub fn ata_page(sata: &Sata) -> Vec<u8> {
    let mut page = vec![0; ATA_PAGE_LEN];
    page[..4].copy_from_slice(&[0, 0x89, 0x02, 0x38]);
    page[56] = 0xec;
    let identify = &mut page[IDENTIFY_OFFSET..];
    put_swapped(&mut identify[20..40], sata.serial.as_bytes());
    put_swapped(&mut identify[54..94], sata.model.as_bytes());
    if let Some(wwn) = sata.wwn {
        put_swapped(&mut identify[216..224], &wwn.to_be_bytes());
    }
    page
}

/// Fill `field` with `value`, padded with spaces, each pair of bytes swapped.
fn put_swapped(field: &mut [u8], value: &[u8]) {
    field.fill(b' ');
    field[..value.len()].copy_from_slice(value);
    for word in field.chunks_exact_mut(2) {
        word.swap(0, 1);
    }
}

/// A Device Identification page with these designators.
pub fn device_id_page(designators: &[Designator]) -> Vec<u8> {
    let mut page = vec![0, 0x83, 0, 0];
    for (code_set, kind, id) in designators {
        page.extend([*code_set, *kind, 0, u8::try_from(id.len()).unwrap()]);
        page.extend(*id);
    }
    let len = u16::try_from(page.len() - 4).unwrap();
    page[2..4].copy_from_slice(&len.to_be_bytes());
    page
}
