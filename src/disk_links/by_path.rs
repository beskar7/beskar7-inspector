//! The `/dev/disk/by-path` names of a whole disk: the PCI function it hangs from, then
//! its place on that controller.
//!
//! | disk | names |
//! |------|-------|
//! | NVMe | `pci-<address>-nvme-<nsid>` |
//! | virtio | `pci-<address>`, `virtio-pci-<address>` |
//! | SATA | `pci-<address>-ata-<port>.<device>`, `pci-<address>-ata-<port>` |
//! | SCSI, RAID volume | `pci-<address>-scsi-0:<channel>:<target>:<lun>` |
//!
//! The SATA name without the device is certain only for the first device on the port.
//! A disk reached any other way has none: behind a SAS port or expander, Fibre
//! Channel, iSCSI, USB, a multipath NVMe subsystem, or a bus other than PCI.

use std::fs;
use std::path::Path;

use super::rule_text::attr;
use super::sysfs::Device;
use super::Names;

const NVME_SUBSYSTEM: &str = "nvme";
const PCI_SUBSYSTEM: &str = "pci";
const SCSI_SUBSYSTEM: &str = "scsi";
const VIRTIO_SUBSYSTEM: &str = "virtio";

const NSID_ATTR: &str = "nsid";
const HOST_PREFIX: &str = "host";
const ATA_PORT_PREFIX: &str = "ata";
const ATA_PORT_CLASS: &str = "ata_port";
const ATA_PORT_NUMBER_ATTR: &str = "port_no";
/// The devices of Fibre Channel, SAS and iSCSI, whose disks udev names by transport address.
const TRANSPORT_PREFIXES: [&str; 3] = ["rport-", "end_device-", "session"];

/// A SCSI device's `<host>:<channel>:<target>:<lun>` name.
struct ScsiAddress {
    channel: u32,
    target: u32,
    lun: u32,
}

/// The by-path names of the disk that is the first of `chain`.
pub(super) fn names(chain: &[Device]) -> Names {
    derive(chain).unwrap_or_default()
}

fn derive(chain: &[Device]) -> Option<Names> {
    let (disk, above) = chain.split_first()?;
    let subsystem = above.first()?.subsystem.as_deref()?;
    let on_transport = above
        .iter()
        .take_while(|d| d.subsystem.as_deref() == Some(subsystem))
        .count();
    let (transport, controller) = above.split_at(on_transport);
    let bus = bus_path(controller)?;
    match subsystem {
        NVME_SUBSYSTEM => {
            let nsid = attr(&disk.dir.join(NSID_ATTR))?;
            Some(certain(vec![format!("{bus}-nvme-{nsid}")]))
        }
        VIRTIO_SUBSYSTEM => Some(certain(vec![format!("virtio-{bus}"), bus])),
        SCSI_SUBSYSTEM => scsi(&bus, transport, controller),
        _ => None,
    }
}

fn certain(names: Vec<String>) -> Names {
    Names {
        certain: names,
        ..Names::default()
    }
}

/// The PCI functions above the disk, outermost first. Bridges between them are left
/// out. `None` on any other bus, or without a PCI function.
fn bus_path(controller: &[Device]) -> Option<String> {
    let mut functions = Vec::new();
    for run in controller.chunk_by(|a, b| a.subsystem == b.subsystem) {
        match run[0].subsystem.as_deref() {
            Some(PCI_SUBSYSTEM) => functions.push(format!("pci-{}", run[0].name)),
            None | Some(VIRTIO_SUBSYSTEM) => {}
            Some(_) => return None,
        }
    }
    functions.reverse();
    (!functions.is_empty()).then(|| functions.join("-"))
}

/// The names of a SCSI disk, whose controller is at `bus`.
fn scsi(bus: &str, scsi: &[Device], controller: &[Device]) -> Option<Names> {
    let on_named_transport = scsi.iter().chain(controller).any(|d| {
        TRANSPORT_PREFIXES
            .iter()
            .any(|prefix| d.name.starts_with(prefix))
    });
    if on_named_transport {
        return None;
    }
    let address = scsi_address(&scsi.first()?.name)?;
    let port = controller
        .iter()
        .find(|d| is_numbered(&d.name, ATA_PORT_PREFIX));
    if let Some(port) = port {
        return ata(bus, port, &address);
    }
    // udev counts hosts from the controller's lowest; with one host that is always 0.
    let ScsiAddress {
        channel,
        target,
        lun,
    } = address;
    is_only_host(&scsi.last()?.dir)
        .then(|| certain(vec![format!("{bus}-scsi-0:{channel}:{target}:{lun}")]))
}

/// The names of a disk on an ATA port: the current form with the device on the port, and
/// the older one without it, which every device on the port gets.
fn ata(bus: &str, port: &Device, address: &ScsiAddress) -> Option<Names> {
    let class_dir = port.dir.join(ATA_PORT_CLASS).join(&port.name);
    let number = attr(&class_dir.join(ATA_PORT_NUMBER_ATTR))?;
    let port_name = format!("{bus}-ata-{number}");
    let names = match (address.channel, address.target) {
        (0, 0) => certain(vec![format!("{port_name}.0"), port_name]),
        (0, target) => Names {
            certain: vec![format!("{port_name}.{target}")],
            disputed: vec![port_name],
        },
        // Behind a port multiplier the channel is the device.
        (channel, _) => Names {
            certain: vec![format!("{port_name}.{channel}.0")],
            disputed: vec![port_name],
        },
    };
    Some(names)
}

fn scsi_address(name: &str) -> Option<ScsiAddress> {
    let fields: Vec<u32> = name
        .split(':')
        .map(|field| field.parse().ok())
        .collect::<Option<_>>()?;
    let [_host, channel, target, lun] = fields[..] else {
        return None;
    };
    Some(ScsiAddress {
        channel,
        target,
        lun,
    })
}

/// Whether `host_dir` is the only SCSI host of its controller.
fn is_only_host(host_dir: &Path) -> bool {
    let Some(entries) = host_dir.parent().and_then(|dir| fs::read_dir(dir).ok()) else {
        return false;
    };
    let hosts = entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| is_numbered(name, HOST_PREFIX))
        })
        .count();
    hosts == 1
}

/// Whether `name` is `prefix` followed by a number.
fn is_numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::super::sysfs::device_chain;
    use super::super::testutil::{Nvme, Sata, SysTree};
    use super::*;

    const NVME: Nvme = Nvme {
        model: "Test NVMe",
        serial: "SN1",
        nsid: 1,
        wwid: "eui.0000000000000001",
    };
    const SATA: Sata = Sata {
        model: "TESTDISK",
        serial: "SN1",
        wwn: None,
    };

    fn all_names(tree: &SysTree, kname: &str) -> Names {
        names(&device_chain(&tree.block_dir().join(kname)))
    }

    fn by_path(tree: &SysTree, kname: &str) -> Vec<String> {
        let names = all_names(tree, kname);
        assert!(names.disputed.is_empty(), "{:?}", names.disputed);
        names.certain
    }

    #[test]
    fn nvme_name_leaves_out_the_bridge() {
        let tree = SysTree::new("by-path-nvme");
        tree.nvme("nvme0n1", "0000:01:00.0", &NVME);
        tree.nvme("nvme0n2", "0000:01:00.0", &Nvme { nsid: 2, ..NVME });
        assert_eq!(by_path(&tree, "nvme0n1"), ["pci-0000:01:00.0-nvme-1"]);
        assert_eq!(by_path(&tree, "nvme0n2"), ["pci-0000:01:00.0-nvme-2"]);
    }

    #[test]
    fn a_nested_pci_domain_names_both_functions() {
        let tree = SysTree::new("by-path-domain");
        let nested = "pci0000:00/0000:00:0e.0/pci10000:e0/10000:e0:06.0/10000:e1:00.0";
        for (dir, bus) in [
            ("pci0000:00", None),
            ("pci0000:00/0000:00:0e.0", Some("pci")),
            ("pci0000:00/0000:00:0e.0/pci10000:e0", None),
            (
                "pci0000:00/0000:00:0e.0/pci10000:e0/10000:e0:06.0",
                Some("pci"),
            ),
            (nested, Some("pci")),
        ] {
            tree.device(dir, bus);
        }
        tree.device(&format!("{nested}/nvme/nvme0"), Some("nvme"));
        let disk = tree.disk("nvme0n1", &format!("{nested}/nvme/nvme0"), "nvme0n1");
        std::fs::write(disk.join("nsid"), "1\n").unwrap();
        assert_eq!(
            by_path(&tree, "nvme0n1"),
            ["pci-0000:00:0e.0-pci-10000:e1:00.0-nvme-1"]
        );
    }

    #[test]
    fn a_multipath_nvme_subsystem_has_no_name() {
        let tree = SysTree::new("by-path-multipath");
        let subsystem = "virtual/nvme-subsystem/nvme-subsys0";
        tree.device(subsystem, Some("nvme-subsystem"));
        let disk = tree.disk("nvme0n1", subsystem, "nvme0n1");
        std::fs::write(disk.join("nsid"), "1\n").unwrap();
        assert!(by_path(&tree, "nvme0n1").is_empty());
    }

    #[test]
    fn sata_names_are_the_port_with_and_without_the_device() {
        let tree = SysTree::new("by-path-sata");
        tree.sata("sda", 2, &SATA);
        assert_eq!(
            by_path(&tree, "sda"),
            ["pci-0000:00:17.0-ata-2.0", "pci-0000:00:17.0-ata-2"]
        );
    }

    #[test]
    fn a_later_device_on_an_ata_port_is_not_certain_of_the_port_name() {
        // A PATA slave, then a disk behind a port multiplier.
        for (hctl, want) in [
            ("3:0:1:0", "pci-0000:00:17.0-ata-3.1"),
            ("3:4:0:0", "pci-0000:00:17.0-ata-3.4.0"),
        ] {
            let tree = SysTree::new("by-path-ata-device");
            tree.sata_at("sda", "0000:00:17.0", 3, hctl);
            let names = all_names(&tree, "sda");
            assert_eq!(names.certain, [want]);
            assert_eq!(names.disputed, ["pci-0000:00:17.0-ata-3"]);
        }
    }

    #[test]
    fn a_sata_name_has_the_ports_number_on_its_controller_not_the_hosts() {
        let tree = SysTree::new("by-path-port-number");
        tree.sata("sda", 7, &SATA);
        let port = "devices/pci0000:00/0000:00:17.0/ata7/ata_port/ata7/port_no";
        std::fs::write(tree.root().join(port), "1\n").unwrap();
        assert_eq!(
            by_path(&tree, "sda"),
            ["pci-0000:00:17.0-ata-1.0", "pci-0000:00:17.0-ata-1"]
        );
    }

    #[test]
    fn an_ata_port_without_its_number_gives_no_name() {
        let tree = SysTree::new("by-path-no-port");
        tree.sata("sda", 2, &SATA);
        let port = "devices/pci0000:00/0000:00:17.0/ata2/ata_port/ata2/port_no";
        std::fs::remove_file(tree.root().join(port)).unwrap();
        assert!(by_path(&tree, "sda").is_empty());
    }

    #[test]
    fn virtio_name_has_the_legacy_form_too() {
        let tree = SysTree::new("by-path-virtio");
        tree.virtio("vda", "0000:00:04.0", "");
        assert_eq!(
            by_path(&tree, "vda"),
            ["virtio-pci-0000:00:04.0", "pci-0000:00:04.0"]
        );
    }

    #[test]
    fn a_raid_volume_is_named_by_channel_target_and_lun() {
        let tree = SysTree::new("by-path-scsi");
        tree.scsi("sda", "0000:03:00.0", "6:2:1:0", &[]);
        assert_eq!(by_path(&tree, "sda"), ["pci-0000:03:00.0-scsi-0:2:1:0"]);
    }

    #[test]
    fn a_virtio_scsi_disk_is_named_below_its_pci_function() {
        let tree = SysTree::new("by-path-virtio-scsi");
        tree.device("pci0000:00", None);
        tree.device("pci0000:00/0000:00:05.0", Some("pci"));
        tree.device("pci0000:00/0000:00:05.0/virtio2", Some("virtio"));
        tree.scsi_disk("sda", "pci0000:00/0000:00:05.0/virtio2/host2", "2:0:0:1");
        assert_eq!(by_path(&tree, "sda"), ["pci-0000:00:05.0-scsi-0:0:0:1"]);
    }

    #[test]
    fn a_controller_with_two_hosts_gives_no_name() {
        let tree = SysTree::new("by-path-hosts");
        tree.scsi("sda", "0000:03:00.0", "6:0:0:0", &[]);
        tree.scsi("sdb", "0000:03:00.0", "7:0:0:0", &[]);
        assert!(by_path(&tree, "sda").is_empty());
        assert!(by_path(&tree, "sdb").is_empty());
    }

    #[test]
    fn disks_named_by_their_transport_have_no_name() {
        // On no bus as in sysfs today, or on the SCSI bus like the devices around them.
        for subsystem in [None, Some("scsi")] {
            for transport in ["rport-6:0-1", "end_device-6:0", "session1"] {
                let tree = SysTree::new("by-path-transport");
                tree.device("pci0000:00/0000:00:03.0", Some("pci"));
                tree.device("pci0000:00/0000:00:03.0/host6", Some("scsi"));
                let parent = format!("pci0000:00/0000:00:03.0/host6/{transport}");
                tree.device(&parent, subsystem);
                tree.scsi_disk_below("sda", &parent, "6:0:0:0");
                assert!(by_path(&tree, "sda").is_empty(), "{transport}");
            }
        }
    }

    #[test]
    fn a_disk_off_pci_has_no_name() {
        let tree = SysTree::new("by-path-usb");
        tree.device("pci0000:00/0000:00:14.0", Some("pci"));
        tree.device("pci0000:00/0000:00:14.0/usb2", Some("usb"));
        tree.scsi_disk("sda", "pci0000:00/0000:00:14.0/usb2/host8", "8:0:0:0");
        tree.device("platform/soc", Some("platform"));
        tree.scsi_disk("sdb", "platform/soc/host9", "9:0:0:0");
        tree.scsi_disk("sdc", "virtual/host10", "10:0:0:0");
        for kname in ["sda", "sdb", "sdc"] {
            assert!(by_path(&tree, kname).is_empty(), "{kname}");
        }
    }

    #[test]
    fn a_scsi_address_has_four_numbers() {
        assert!(scsi_address("6:0:1:2").is_some());
        for name in ["6:0:1", "6:0:1:2:3", "6:0:1:x", "target6:0:0"] {
            assert!(scsi_address(name).is_none(), "{name}");
        }
    }
}
