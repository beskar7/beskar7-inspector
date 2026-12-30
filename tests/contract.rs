//! Contract test: the report serde types are a lossless mirror of the shared
//! golden fixture and emit the values the controller's validation expects.
//!
//! `test/contract/golden_inspection_report.json` is byte-identical to the copy in
//! the beskar7 repo (`test/contract/golden_inspection_report.json`), decoded there
//! by `controllers/inspection_contract_test.go`. A schema change on either side
//! breaks one of the two suites, forcing a coordinated contract bump.
//! See `docs/inspector-contract.md` §10.

use beskar7_inspector::cmdline::{BootMode, BootParams, Handoff, ImageLayout};
use beskar7_inspector::config_drive::{
    self, BASIC_DATA_TYPE_GUID, CONFIG_DRIVE_ALIGN_BYTES, CONFIG_DRIVE_LABEL,
    CONFIG_DRIVE_MIN_BYTES, MBR_FAT16_LBA_TYPE, META_DATA_FILENAME, NETWORK_CONFIG_FILENAME,
    USER_DATA_FILENAME,
};
use beskar7_inspector::deploy::MOUNT_OPTIONS;
use beskar7_inspector::disk_requirements::DiskRequirements;
use beskar7_inspector::esp::guid_string;
use beskar7_inspector::image::Sha256Digest;
use beskar7_inspector::oci::reference::OciReference;
use beskar7_inspector::report::InspectionReport;
use beskar7_inspector::target_disk::DiskChoice;
use beskar7_inspector::CONTRACT_VERSION;

const GOLDEN: &str = include_str!("../test/contract/golden_inspection_report.json");

/// The vendored contract version marker — a byte-copy of beskar7's `VERSION` at the
/// pinned `contract/<version>` tag (see `test/contract/CONTRACT_REF`). The inspector
/// half of the cross-repo pin: `CONTRACT_VERSION` must equal its trimmed value, and
/// the CI `contract-sync` job separately diffs this copy against beskar7's canonical
/// bytes (GA-CONTRACT-SYNC Option D, §3.3).
const VENDORED_VERSION: &str = include_str!("../test/contract/VERSION");

/// The v4.2 deploy-path fixture: the byte-exact iPXE `/boot` script beskar7 renders
/// for a host. Its kernel cmdline carries every `beskar7.*` param the inspector must
/// parse, including `beskar7.provider-id` (added in v4.2).
const GOLDEN_BOOT_CMDLINE: &str = include_str!("../test/contract/golden_boot_cmdline.txt");

/// The v4.5 fixture: the byte-exact `/boot` render of an inspect boot.
const GOLDEN_INSPECT_BOOT_CMDLINE: &str =
    include_str!("../test/contract/golden_inspect_boot_cmdline.txt");

/// The v5 fixture: the byte-exact `/boot` render of a `Generic` machine.
const GOLDEN_GENERIC_BOOT_CMDLINE: &str =
    include_str!("../test/contract/golden_generic_boot_cmdline.txt");

/// The v5.3 fixture: the byte-exact `/boot` render for an `oci://` image.
const GOLDEN_OCI_BOOT_CMDLINE: &str = include_str!("../test/contract/golden_oci_boot_cmdline.txt");

/// The v5.4 fixture: the byte-exact `/boot` render of a machine with disk requirements.
const GOLDEN_DISK_REQUIREMENTS_BOOT_CMDLINE: &str =
    include_str!("../test/contract/golden_disk_requirements_boot_cmdline.txt");

/// The v5 fixture: the `CIDATA` config drive the inspector writes for `Generic`.
const GOLDEN_CONFIG_DRIVE_ARTIFACT: &str =
    include_str!("../test/contract/golden_config_drive_artifact.json");

const MIB: u64 = 1 << 20;

// Canonical aggregates the controller derives from the golden fixture. Kept in
// lockstep with the constants in beskar7's controllers/inspection_contract_test.go.
const GOLDEN_NUM_CPU_SOCKETS: usize = 2;
const GOLDEN_TOTAL_CPU_CORES: u32 = 64;
const GOLDEN_NUM_DIMMS: usize = 4;
const GOLDEN_NUM_DISKS: usize = 2;
const GOLDEN_TOTAL_DISK_GB: u64 = 1920;
const GOLDEN_NUM_NICS: usize = 3;
const GOLDEN_FIRST_NIC_NUM_IPS: usize = 2;
const GOLDEN_NUM_PCI_DEVICES: usize = 9;
const GOLDEN_NUM_PCI_BRIDGES: usize = 2;
const GOLDEN_NUM_PCI_GPUS: usize = 2;
const PCI_CLASS_BRIDGE: &str = "06";
const PCI_CLASS_3D_CONTROLLER: &str = "0302";
const PCI_VENDOR_NVIDIA: &str = "10de";

const ACCEPTED_MEMORY_SUFFIXES: [&str; 6] = ["GiB", "MiB", "TiB", "GB", "MB", "TB"];

/// Forward-drift catch: `deny_unknown_fields` makes a fixture field the structs
/// do not model fail to decode with a clear "unknown field" error.
#[test]
fn golden_fixture_decodes_strictly() {
    let report: InspectionReport = serde_json::from_str(GOLDEN)
        .expect("golden fixture must decode under the report schema (deny_unknown_fields)");
    assert_eq!(report.manufacturer, "Dell Inc.");
    assert_eq!(report.boot_mode_detected, "UEFI");
    assert_eq!(report.firmware_version, "2.10.2");
}

/// The four optional v4.5 fields decode from the golden report (§6).
#[test]
fn golden_fixture_carries_the_v4_5_fields() {
    let report: InspectionReport = serde_json::from_str(GOLDEN).expect("decode golden");
    assert_eq!(report.contract_version.as_deref(), Some("v5.1"));
    assert_eq!(
        report.system_uuid.as_deref(),
        Some("4c4c4544-0042-3510-8051-b4c04f565431")
    );
    // §6.1: each one names an entry of nics[] / disks[].
    let boot_mac = report.boot_mac_address.as_deref().expect("bootMACAddress");
    assert!(report.nics.iter().any(|n| n.mac_address == boot_mac));
    let target = report.target_disk.as_deref().expect("targetDisk");
    assert!(report.disks.iter().any(|d| d.name == target));
}

/// The v5.1 `pciDevices` list decodes, sorted by address, in the §6.1 forms.
#[test]
fn golden_fixture_carries_the_v5_1_pci_devices() {
    let report: InspectionReport = serde_json::from_str(GOLDEN).expect("decode golden");
    let pci = &report.pci_devices;
    assert_eq!(pci.len(), GOLDEN_NUM_PCI_DEVICES);
    assert!(pci.windows(2).all(|w| w[0].address < w[1].address));

    let hex = |v: &str, n: usize| {
        v.len() == n
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    for d in pci {
        assert!(hex(&d.vendor_id, 4) && hex(&d.device_id, 4), "{d:?}");
        assert!(hex(&d.class_code, 6), "{d:?}");
        assert!(d.numa_node >= -1, "{d:?}");
    }

    let bridges = pci
        .iter()
        .filter(|d| d.class_code.starts_with(PCI_CLASS_BRIDGE))
        .count();
    assert_eq!(bridges, GOLDEN_NUM_PCI_BRIDGES);
    let gpus = pci
        .iter()
        .filter(|d| {
            d.vendor_id == PCI_VENDOR_NVIDIA && d.class_code.starts_with(PCI_CLASS_3D_CONTROLLER)
        })
        .count();
    assert_eq!(gpus, GOLDEN_NUM_PCI_GPUS);
}

/// A report without the v4.5 fields serializes to the v4.4 shape (what an older
/// inspector sends): the fields are omitted, never sent empty (§6.1).
#[test]
fn a_report_without_the_v4_5_fields_omits_them() {
    let mut report: InspectionReport = serde_json::from_str(GOLDEN).expect("decode golden");
    report.contract_version = None;
    report.system_uuid = None;
    report.boot_mac_address = None;
    report.target_disk = None;
    let json = serde_json::to_value(&report).expect("serialize");
    let mut golden: serde_json::Value = serde_json::from_str(GOLDEN).expect("golden");
    let golden = golden.as_object_mut().expect("object");
    for key in [
        "contractVersion",
        "systemUUID",
        "bootMACAddress",
        "targetDisk",
    ] {
        golden.remove(key);
    }
    assert_eq!(json, serde_json::Value::Object(golden.clone()));
}

/// Lossless round-trip: re-serializing the decoded report reproduces the golden
/// value exactly. Bidirectional `Value` equality catches drift in both
/// directions — a fixture field the struct drops (forward) and a struct field
/// the fixture lacks (reverse, because every field is always serialized).
#[test]
fn report_round_trips_losslessly() {
    let report: InspectionReport = serde_json::from_str(GOLDEN).expect("decode golden");
    let from_struct: serde_json::Value =
        serde_json::to_value(&report).expect("re-serialize report");
    let from_golden: serde_json::Value =
        serde_json::from_str(GOLDEN).expect("golden as untyped value");
    assert_eq!(
        from_struct, from_golden,
        "report struct is not a lossless mirror of the golden fixture — schema drift"
    );
}

/// Hardware aggregates the controller computes, locked here so the inspector
/// cannot silently start emitting data the controller would reject.
#[test]
fn hardware_aggregates_match_contract() {
    let report: InspectionReport = serde_json::from_str(GOLDEN).expect("decode golden");

    assert_eq!(
        report.cpus.len(),
        GOLDEN_NUM_CPU_SOCKETS,
        "one CPU entry per physical package (§6.1)"
    );
    let total_cores: u32 = report.cpus.iter().map(|c| c.cores).sum();
    assert_eq!(
        total_cores, GOLDEN_TOTAL_CPU_CORES,
        "the controller sums cpus[].cores for MinCPUCores"
    );

    assert_eq!(
        report.memory.len(),
        GOLDEN_NUM_DIMMS,
        "one entry per populated DIMM (§6.1)"
    );
    for dimm in &report.memory {
        assert!(
            ACCEPTED_MEMORY_SUFFIXES
                .iter()
                .any(|s| dimm.capacity.len() > s.len() && dimm.capacity.ends_with(s)),
            "memory capacity {:?} must carry a controller-accepted unit suffix and a \
             magnitude (§6.1); a bare integer is rejected by parseMemoryCapacityGB",
            dimm.capacity
        );
    }

    assert_eq!(report.disks.len(), GOLDEN_NUM_DISKS);
    let total_disk_gb: u64 = report.disks.iter().map(|d| d.size_gb).sum();
    assert_eq!(
        total_disk_gb, GOLDEN_TOTAL_DISK_GB,
        "the controller sums disks[].sizeGB for MinDiskGB"
    );

    assert_eq!(report.nics.len(), GOLDEN_NUM_NICS);
    assert_eq!(
        report.nics[0].ip_addresses.len(),
        GOLDEN_FIRST_NIC_NUM_IPS,
        "ipAddresses is a real array, not a comma-joined string (§6.1)"
    );
}

/// The inspector-side half of the cross-repo version pin: the implemented
/// `CONTRACT_VERSION` must equal the vendored `VERSION` marker. The CI
/// `contract-sync` job proves that vendored copy is byte-identical to beskar7's
/// canonical file at the pinned tag; this test proves the Rust const agrees with it
/// (GA-CONTRACT-SYNC Option D, §3.3).
#[test]
fn contract_version_matches_vendored_version_file() {
    assert_eq!(
        CONTRACT_VERSION,
        VENDORED_VERSION.trim(),
        "CONTRACT_VERSION must equal the vendored test/contract/VERSION — bump both \
         together and re-pin test/contract/CONTRACT_REF"
    );
}

/// The v4.2 `beskar7.provider-id` param in the byte-pinned `/boot` render parses
/// into `BootParams::provider_id`. Guards that the inspector's cmdline parser
/// accepts every param beskar7 actually emits (deploy-path contract, §5/§9.1).
#[test]
fn golden_boot_cmdline_provider_id_parses() {
    // Parse the fixture's `kernel` line — the args the kernel sees on /proc/cmdline.
    // BootParams::parse ignores the leading `kernel <vmlinuz-url>` tokens (no `=`)
    // and every non-beskar7.* param, per the cmdline contract.
    let kernel_line = GOLDEN_BOOT_CMDLINE
        .lines()
        .find(|l| l.trim_start().starts_with("kernel "))
        .expect("golden boot script has a kernel line");
    let params = BootParams::parse(kernel_line).expect("golden kernel cmdline parses");
    assert_eq!(params.provider_id, "b7://contract-test/host-01");
    // Sanity: the ns/host the provider-id is built from parse too, so the assert
    // above is not passing on a partially-parsed line.
    assert_eq!(params.namespace, "contract-test");
    assert_eq!(params.host, "host-01");
}

/// The v4.5 inspect render parses as inspect mode, without a claim's parameters (§5).
#[test]
fn golden_inspect_boot_cmdline_parses_as_inspect_mode() {
    let kernel_line = GOLDEN_INSPECT_BOOT_CMDLINE
        .lines()
        .find(|l| l.trim_start().starts_with("kernel "))
        .expect("golden inspect boot script has a kernel line");
    let params = BootParams::parse(kernel_line).expect("golden inspect cmdline parses");
    assert_eq!(params.mode, BootMode::Inspect);
    assert_eq!(params.namespace, "contract-test");
    assert_eq!(params.host, "host-01");
    assert!(params.target.is_empty());
    assert!(params.target_digest.is_empty());
    assert!(params.provider_id.is_empty());
    assert_eq!(params.disk, DiskChoice::Smallest);
}

/// The v5 `Generic` render parses into the config drive layout with its hostname (§5).
#[test]
fn golden_generic_boot_cmdline_parses_as_the_generic_layout() {
    let kernel_line = GOLDEN_GENERIC_BOOT_CMDLINE
        .lines()
        .find(|l| l.trim_start().starts_with("kernel "))
        .expect("golden generic boot script has a kernel line");
    let params = BootParams::parse(kernel_line).expect("golden generic cmdline parses");
    assert_eq!(params.mode, BootMode::Provision);
    assert_eq!(
        params.layout,
        ImageLayout::Generic {
            hostname: "machine-01".into()
        }
    );
    assert_eq!(params.provider_id, "b7://contract-test/host-01");
}

/// Both claim renders carry the v5.2 power-off handoff; the inspect render has none (§5).
#[test]
fn golden_claim_boot_cmdlines_carry_the_power_off_handoff() {
    for (name, script, want) in [
        ("boot", GOLDEN_BOOT_CMDLINE, Handoff::PowerOff),
        ("generic", GOLDEN_GENERIC_BOOT_CMDLINE, Handoff::PowerOff),
        ("inspect", GOLDEN_INSPECT_BOOT_CMDLINE, Handoff::Reboot),
    ] {
        let kernel_line = script
            .lines()
            .find(|l| l.trim_start().starts_with("kernel "))
            .expect("golden boot script has a kernel line");
        let params = BootParams::parse(kernel_line).expect("golden kernel cmdline parses");
        assert_eq!(params.handoff, want, "{name}");
    }
}

/// The v5.3 render carries an `oci://` target the inspector accepts (§5, §8.3).
#[test]
fn golden_oci_boot_cmdline_parses_to_a_valid_reference() {
    let kernel_line = GOLDEN_OCI_BOOT_CMDLINE
        .lines()
        .find(|l| l.trim_start().starts_with("kernel "))
        .expect("golden oci boot script has a kernel line");
    let params = BootParams::parse(kernel_line).expect("golden oci cmdline parses");
    assert_eq!(params.mode, BootMode::Provision);
    assert_eq!(params.layout, ImageLayout::Kairos);
    let reference = OciReference::parse(&params.target).expect("valid reference");
    assert_eq!(reference.registry, "registry.example.invalid");
    assert_eq!(reference.repository, "images/kairos");
    assert_eq!(reference.tag.as_deref(), Some("v1"));
    assert!(Sha256Digest::parse(&params.target_digest).is_ok());
}

/// The v5.4 render carries all four disk requirements, with the model encoded (section 5.1).
#[test]
fn golden_disk_requirements_boot_cmdline_parses() {
    let kernel_line = GOLDEN_DISK_REQUIREMENTS_BOOT_CMDLINE
        .lines()
        .find(|l| l.trim_start().starts_with("kernel "))
        .expect("golden disk requirements boot script has a kernel line");
    let params = BootParams::parse(kernel_line).expect("golden disk requirements cmdline parses");
    assert_eq!(params.mode, BootMode::Provision);
    assert_eq!(
        params.disk,
        DiskChoice::Matching(DiskRequirements {
            min_size_gb: Some(400),
            max_size_gb: Some(2000),
            disk_type: Some("NVMe"),
            model: Some("ACME SSD*".into()),
        })
    );
}

/// The Kairos render still parses to the `COS_OEM` layout (§5: absent means `kairos`).
#[test]
fn golden_boot_cmdline_is_the_kairos_layout() {
    let kernel_line = GOLDEN_BOOT_CMDLINE
        .lines()
        .find(|l| l.trim_start().starts_with("kernel "))
        .expect("golden boot script has a kernel line");
    let params = BootParams::parse(kernel_line).expect("golden kernel cmdline parses");
    assert_eq!(params.layout, ImageLayout::Kairos);
}

/// What the inspector writes for `Generic` is what the config drive fixture pins (§9.5).
#[test]
fn config_drive_matches_the_golden_artifact() {
    let fixture: serde_json::Value =
        serde_json::from_str(GOLDEN_CONFIG_DRIVE_ARTIFACT).expect("decode config drive fixture");

    let provider_id = format!(
        "b7://{}/{}",
        fixture["namespace"].as_str().unwrap(),
        fixture["host"].as_str().unwrap()
    );
    let meta: serde_json::Value = serde_json::from_slice(&config_drive::meta_data(
        &provider_id,
        fixture["machine"].as_str().unwrap(),
    ))
    .expect("meta-data is JSON, so YAML");
    assert_eq!(meta, fixture["files"]["metaData"]["content"]);

    let part = &fixture["partition"];
    assert_eq!(part["label"], CONFIG_DRIVE_LABEL);
    assert_eq!(part["gptName"], CONFIG_DRIVE_LABEL);
    assert_eq!(part["filesystem"], "vfat");
    assert_eq!(part["placement"], "end");
    assert_eq!(
        part["sizeMiB"].as_u64().unwrap() * MIB,
        CONFIG_DRIVE_MIN_BYTES
    );
    assert!(
        CONFIG_DRIVE_MIN_BYTES + CONFIG_DRIVE_ALIGN_BYTES
            <= part["maxSizeMiB"].as_u64().unwrap() * MIB
    );
    assert_eq!(
        part["alignmentMiB"].as_u64().unwrap() * MIB,
        CONFIG_DRIVE_ALIGN_BYTES
    );
    assert_eq!(
        part["gptType"].as_str().unwrap().to_lowercase(),
        guid_string(&BASIC_DATA_TYPE_GUID)
    );
    assert_eq!(part["mbrType"], format!("{MBR_FAT16_LBA_TYPE:#04x}"));
    assert_eq!(part["mountOptions"], serde_json::json!(MOUNT_OPTIONS));

    let files = &fixture["files"];
    assert_eq!(files["userData"]["path"], format!("/{USER_DATA_FILENAME}"));
    assert_eq!(files["metaData"]["path"], format!("/{META_DATA_FILENAME}"));
    assert_eq!(
        files["networkConfig"]["path"],
        format!("/{NETWORK_CONFIG_FILENAME}")
    );
}
