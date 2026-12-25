//! The identifiers in a SCSI disk's vital product data (VPD) pages, as the kernel
//! exposes them in `device/vpd_pg83` and `device/vpd_pg89`.

use std::ops::Range;

use super::rule_text::{collapse_whitespace, is_plain, replace};

/// Bytes before the content of a page, and before the identifier of a designator.
const HEADER_LEN: usize = 4;

/// Device Identification page: a list of designators.
const DEVICE_ID_PAGE: u8 = 0x83;
/// `scsi_id` reads 254 bytes, and its versions differ in how they end a longer page.
const MAX_DEVICE_ID_LEN: usize = 250;
/// Non-zero in the pre-SPC-3 layout of the page, which has no designators.
const PRE_SPC3_BYTE: usize = 6;
const CODE_SET_MASK: u8 = 0x0f;
const CODE_SET_BINARY: u8 = 1;
const ASSOCIATION_MASK: u8 = 0x30;
const ASSOCIATION_LUN: u8 = 0;
const TYPE_MASK: u8 = 0x0f;
const TYPE_NAA: u8 = 3;

const NAA_EXTENDED: u8 = 2;
const NAA_LOCAL: u8 = 3;
const NAA_REGISTERED: u8 = 5;
const NAA_REGISTERED_EXTENDED: u8 = 6;
/// The formats `scsi_id` prefers; without one it takes the first NAA identifier.
const PREFERRED_NAA: [u8; 2] = [NAA_REGISTERED_EXTENDED, NAA_REGISTERED];

/// ATA Information page: a header, then the drive's IDENTIFY DEVICE data.
const ATA_INFO_PAGE: u8 = 0x89;
const ATA_COMMAND_BYTE: usize = 56;
const ATA_IDENTIFY_DEVICE: u8 = 0xec;
const IDENTIFY_BYTES: Range<usize> = 60..572;
const SERIAL_WORDS: Range<usize> = 10..20;
const MODEL_WORDS: Range<usize> = 27..47;
const WWN_WORDS: Range<usize> = 108..112;

/// The names in a drive's IDENTIFY DEVICE data.
pub(super) struct AtaIdentity {
    /// `<model>_<serial>` as `ata_id` writes it; `None` when either is blank.
    pub(super) model_serial: Option<String>,
    /// The World Wide Name in hex; `None` when the drive has none.
    pub(super) wwn: Option<String>,
}

/// One entry of the Device Identification page.
struct Designator<'a> {
    code_set: u8,
    association: u8,
    kind: u8,
    id: &'a [u8],
}

/// The NAA identifier `scsi_id` picks for the disk, in hex. `None` when the page has
/// none, or is laid out in a way `scsi_id` versions disagree on.
pub(super) fn lun_naa(raw: &[u8]) -> Option<String> {
    let page = declared_page(raw, DEVICE_ID_PAGE)?;
    if page.len() > MAX_DEVICE_ID_LEN || *page.get(PRE_SPC3_BYTE)? != 0 {
        return None;
    }
    let mut ids = designators(page)?;
    ids.retain(|d| d.association == ASSOCIATION_LUN && d.kind == TYPE_NAA);
    if ids.iter().any(|d| d.code_set != CODE_SET_BINARY) {
        return None;
    }
    let id = PREFERRED_NAA
        .iter()
        .find_map(|format| ids.iter().find(|d| naa_format(d.id) == Some(*format)))
        .or_else(|| ids.first())?
        .id;
    (Some(id.len()) == naa_len(naa_format(id)?)).then(|| hex(id))
}

/// The identity in the ATA Information page. `None` unless it carries IDENTIFY DEVICE data.
pub(super) fn ata_identity(raw: &[u8]) -> Option<AtaIdentity> {
    let page = declared_page(raw, ATA_INFO_PAGE)?;
    if *page.get(ATA_COMMAND_BYTE)? != ATA_IDENTIFY_DEVICE {
        return None;
    }
    let identify = page.get(IDENTIFY_BYTES)?;
    let model = ata_text(identify, MODEL_WORDS);
    let serial = ata_text(identify, SERIAL_WORDS);
    let wwn = ata_bytes(identify, WWN_WORDS);
    Some(AtaIdentity {
        model_serial: model.zip(serial).map(|(m, s)| format!("{m}_{s}")),
        wwn: (naa_format(&wwn) == Some(NAA_REGISTERED)).then(|| hex(&wwn)),
    })
}

/// `raw` cut to the length in its header; `None` for another page or a short one.
fn declared_page(raw: &[u8], code: u8) -> Option<&[u8]> {
    let header: &[u8; HEADER_LEN] = raw.first_chunk()?;
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[1] != code {
        return None;
    }
    raw.get(..HEADER_LEN + len)
}

/// The page's designators; `None` when one runs past its end.
fn designators(page: &[u8]) -> Option<Vec<Designator<'_>>> {
    let mut rest = page.get(HEADER_LEN..)?;
    let mut found = Vec::new();
    while !rest.is_empty() {
        let header: &[u8; HEADER_LEN] = rest.first_chunk()?;
        let end = HEADER_LEN + usize::from(header[3]);
        found.push(Designator {
            code_set: header[0] & CODE_SET_MASK,
            association: header[1] & ASSOCIATION_MASK,
            kind: header[1] & TYPE_MASK,
            id: rest.get(HEADER_LEN..end)?,
        });
        rest = &rest[end..];
    }
    Some(found)
}

/// The NAA format of an identifier: its first hex digit.
fn naa_format(id: &[u8]) -> Option<u8> {
    id.first().map(|b| b >> 4)
}

/// How many bytes an identifier of an NAA format has; `None` for a reserved format.
fn naa_len(format: u8) -> Option<usize> {
    match format {
        NAA_EXTENDED | NAA_LOCAL | NAA_REGISTERED => Some(8),
        NAA_REGISTERED_EXTENDED => Some(16),
        _ => None,
    }
}

/// A text field of the IDENTIFY data, up to a NUL, with `ata_id`'s replacements.
fn ata_text(identify: &[u8], words: Range<usize>) -> Option<String> {
    let mut bytes = ata_bytes(identify, words);
    bytes.truncate(bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len()));
    let value = String::from_utf8(bytes).ok()?;
    let text = collapse_whitespace(&value);
    is_plain(&text).then(|| replace(&text))
}

/// Words of the IDENTIFY data in reading order: each word holds its high byte second.
fn ata_bytes(identify: &[u8], words: Range<usize>) -> Vec<u8> {
    identify[words.start * 2..words.end * 2]
        .chunks_exact(2)
        .flat_map(|word| [word[1], word[0]])
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{ata_page, device_id_page, Sata};
    use super::*;

    const BINARY: u8 = CODE_SET_BINARY;
    const ASCII: u8 = 2;
    const NAA: u8 = TYPE_NAA;
    const T10_VENDOR: u8 = 1;
    const EUI64: u8 = 2;
    const TARGET_PORT: u8 = 0x10;
    const TARGET_DEVICE: u8 = 0x20;

    const REGISTERED: [u8; 8] = [0x50, 0, 0xc5, 0, 0, 0, 0, 0x01];
    const EXTENDED: [u8; 16] = [0x60, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    #[test]
    fn naa_of_a_sas_disk_is_the_luns_not_the_ports() {
        let mut port = REGISTERED;
        port[7] = 0x02;
        let mut target = REGISTERED;
        target[7] = 0x03;
        let page = device_id_page(&[
            (BINARY, TARGET_PORT | NAA, &port),
            (BINARY, TARGET_DEVICE | NAA, &target),
            (BINARY, NAA, &REGISTERED),
        ]);
        assert_eq!(lun_naa(&page).as_deref(), Some("5000c50000000001"));
    }

    #[test]
    fn a_registered_extended_naa_is_preferred_and_keeps_its_extension() {
        let page = device_id_page(&[
            (ASCII, T10_VENDOR, b"VENDOR  id"),
            (BINARY, NAA, &REGISTERED),
            (BINARY, NAA, &EXTENDED),
        ]);
        assert_eq!(
            lun_naa(&page).as_deref(),
            Some("600102030405060708090a0b0c0d0e0f")
        );
    }

    #[test]
    fn another_naa_format_is_taken_only_without_a_preferred_one() {
        let local = [0x30, 0, 0, 0, 0, 0, 0, 0x07];
        let page = device_id_page(&[(BINARY, NAA, &local)]);
        assert_eq!(lun_naa(&page).as_deref(), Some("3000000000000007"));
        let page = device_id_page(&[(BINARY, NAA, &local), (BINARY, NAA, &REGISTERED)]);
        assert_eq!(lun_naa(&page).as_deref(), Some("5000c50000000001"));
    }

    #[test]
    fn a_page_without_a_usable_naa_has_no_name() {
        let mut long = vec![(BINARY, NAA, &REGISTERED[..])];
        long.extend(std::iter::repeat_n((ASCII, T10_VENDOR, &EXTENDED[..]), 12));
        let mut pre_spc3 = device_id_page(&[(BINARY, NAA, &REGISTERED)]);
        pre_spc3[PRE_SPC3_BYTE] = 0x48;
        let mut truncated = device_id_page(&[(BINARY, NAA, &REGISTERED)]);
        truncated.pop();
        let mut overrun = device_id_page(&[(BINARY, NAA, &REGISTERED)]);
        overrun[7] = 9;
        let mut other_page = device_id_page(&[(BINARY, NAA, &REGISTERED)]);
        other_page[1] = 0x80;
        for (what, page) in [
            ("empty", Vec::new()),
            ("no designators", device_id_page(&[])),
            (
                "EUI-64 only",
                device_id_page(&[(BINARY, EUI64, &REGISTERED)]),
            ),
            ("ASCII NAA", device_id_page(&[(ASCII, NAA, b"50000001")])),
            (
                "short NAA",
                device_id_page(&[(BINARY, NAA, &REGISTERED[..4])]),
            ),
            ("reserved NAA", device_id_page(&[(BINARY, NAA, &[0x90; 8])])),
            ("too long for scsi_id", device_id_page(&long)),
            ("pre-SPC-3", pre_spc3),
            ("truncated", truncated),
            ("designator past the end", overrun),
            ("another page", other_page),
        ] {
            assert_eq!(lun_naa(&page), None, "{what}");
        }
    }

    #[test]
    fn ata_identity_unswaps_trims_and_replaces() {
        let page = ata_page(&Sata {
            model: "TEST  DISK (A) 960GB",
            serial: "    WD-0001",
            wwn: Some(0x5000_0000_0000_00ab),
        });
        let id = ata_identity(&page).expect("identity");
        assert_eq!(
            id.model_serial.as_deref(),
            Some("TEST_DISK__A__960GB_WD-0001")
        );
        assert_eq!(id.wwn.as_deref(), Some("50000000000000ab"));
    }

    #[test]
    fn a_blank_serial_or_a_foreign_wwn_gives_no_name() {
        let blank = Sata {
            model: "TESTDISK",
            serial: "",
            wwn: Some(0x1000_0000_0000_0001),
        };
        let id = ata_identity(&ata_page(&blank)).expect("identity");
        assert_eq!(id.model_serial, None);
        assert_eq!(id.wwn, None);
    }

    #[test]
    fn a_page_without_identify_device_data_is_refused() {
        let sata = Sata {
            model: "TESTDISK",
            serial: "SN1",
            wwn: None,
        };
        let mut packet = ata_page(&sata);
        packet[ATA_COMMAND_BYTE] = 0xa1;
        assert!(ata_identity(&packet).is_none());
        let mut short = ata_page(&sata);
        short.truncate(300);
        assert!(ata_identity(&short).is_none());
    }
}
