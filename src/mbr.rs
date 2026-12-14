//! Edit the MBR of the target disk for the `Generic` layout (contract v5 §9.5):
//! add the `CIDATA` partition in a free primary slot at the end of the disk, and
//! remove it again on a failed deploy.
//!
//! Only the four primary records at LBA 0 are read and changed. An extended
//! partition is a primary record like any other, so the space it spans counts as
//! used and its logical partitions are never touched. A disk whose MBR carries a
//! protective record (type `0xEE`) is a GPT disk, which [`crate::gpt`] handles.
//!
//! MBR addresses at most 2^32 sectors (2 TiB with 512-byte sectors). On a larger
//! disk the partition could not sit at the end, and `growpart` could not use the
//! rest, so [`MbrTable::read`] refuses it ([`MbrError::DiskTooLarge`]).
//!
//! Everything here works over any `Read + Write + Seek`, so it is unit-tested
//! against in-memory disks. Opening the device and checking its identity is the
//! caller's job ([`crate::config_drive`]).
//!
//! ## Secret hygiene (§9)
//! Partition tables are not secret. [`MbrError`] carries no device contents.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::gpt::Placed;

/// The MBR is the first 512 bytes of LBA 0, whatever the logical block size.
const MBR_LEN: usize = 512;
/// Offset of the first of the four primary partition records.
const FIRST_RECORD: usize = 446;
/// Byte length of one partition record.
const RECORD_LEN: usize = 16;
/// The number of primary partition records.
const PRIMARY_SLOTS: usize = 4;
/// Offset of the boot signature `0x55 0xAA`.
const SIGNATURE_OFFSET: usize = 510;
/// The boot signature that marks a valid MBR.
const SIGNATURE: [u8; 2] = [0x55, 0xAA];
/// The record type of a GPT protective MBR.
const PROTECTIVE_TYPE: u8 = 0xEE;
/// The record type of an unused slot.
const EMPTY_TYPE: u8 = 0x00;
/// The largest disk MBR can address, in sectors.
const MAX_ADDRESSABLE_LBAS: u64 = 1 << 32;
/// The CHS value that says "use the LBA fields": the largest CHS address.
const CHS_LBA_ONLY: [u8; 3] = [0xFE, 0xFF, 0xFF];

// Record field offsets.
const REC_CHS_FIRST: usize = 1;
const REC_TYPE: usize = 4;
const REC_CHS_LAST: usize = 5;
const REC_START_LBA: usize = 8;
const REC_SIZE_LBAS: usize = 12;

/// Why the MBR could not be read or changed. Carries no device contents.
#[derive(Debug, thiserror::Error)]
pub enum MbrError {
    /// Reading or writing the disk failed.
    #[error("MBR I/O")]
    Io(#[from] std::io::Error),
    /// LBA 0 has no `0x55AA` boot signature.
    #[error("the image has no MBR")]
    NoMbr,
    /// The MBR is a GPT protective MBR, so the disk is a GPT disk.
    #[error("the image's MBR is a GPT protective MBR")]
    Protective,
    /// The disk has more sectors than MBR can address.
    #[error("the disk is larger than an MBR image can address")]
    DiskTooLarge,
    /// There is not enough free space after the image's last partition.
    #[error("no free space at the end of the disk for the config drive")]
    NoSpace,
    /// All four primary slots are in use.
    #[error("the MBR has no free primary slot for the config drive")]
    NoFreeSlot,
}

/// What [`MbrTable::add_partition`] creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewPrimary {
    /// The partition type byte.
    pub part_type: u8,
    /// The smallest size, in bytes.
    pub min_bytes: u64,
    /// The alignment of the first LBA, in bytes.
    pub align_bytes: u64,
}

/// A disk's MBR as read from LBA 0.
#[derive(Clone, Debug)]
pub struct MbrTable {
    block_size: u64,
    disk_lbas: u64,
    mbr: Vec<u8>,
}

impl MbrTable {
    /// Read the MBR of `dev`, a disk of `disk_bytes` with `block_size`-byte
    /// logical blocks.
    pub fn read<D: Read + Seek>(
        dev: &mut D,
        block_size: u64,
        disk_bytes: u64,
    ) -> Result<Self, MbrError> {
        let mut mbr = vec![0u8; MBR_LEN];
        dev.seek(SeekFrom::Start(0))?;
        dev.read_exact(&mut mbr)?;
        if mbr[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 2] != SIGNATURE {
            return Err(MbrError::NoMbr);
        }
        let table = MbrTable {
            block_size,
            disk_lbas: disk_bytes / block_size,
            mbr,
        };
        if (0..PRIMARY_SLOTS).any(|i| table.record(i)[REC_TYPE] == PROTECTIVE_TYPE) {
            return Err(MbrError::Protective);
        }
        // A filesystem written straight to the disk (a superfloppy) also ends in 0x55AA; it is no table.
        if !(0..PRIMARY_SLOTS).any(|i| is_used(table.record(i))) {
            return Err(MbrError::NoMbr);
        }
        if table.disk_lbas > MAX_ADDRESSABLE_LBAS {
            return Err(MbrError::DiskTooLarge);
        }
        Ok(table)
    }

    fn record(&self, slot: usize) -> &[u8] {
        let at = FIRST_RECORD + slot * RECORD_LEN;
        &self.mbr[at..at + RECORD_LEN]
    }

    fn record_mut(&mut self, slot: usize) -> &mut [u8] {
        let at = FIRST_RECORD + slot * RECORD_LEN;
        &mut self.mbr[at..at + RECORD_LEN]
    }

    /// The last LBA any used record spans, or 0 (the MBR itself) without one.
    fn last_used_lba(&self) -> u64 {
        (0..PRIMARY_SLOTS)
            .map(|i| self.record(i))
            .filter(|r| is_used(r))
            .map(|r| start_lba(r) + size_lbas(r) - 1)
            .max()
            .unwrap_or(0)
    }

    /// Add `part` in the first free primary slot, ending at the last sector of
    /// the disk and starting at the highest `align_bytes` boundary that leaves it
    /// at least `min_bytes`.
    pub fn add_partition(&mut self, part: &NewPrimary) -> Result<Placed, MbrError> {
        let bs = self.block_size;
        let min_lbas = part.min_bytes.div_ceil(bs);
        let align = (part.align_bytes / bs).max(1);
        let latest_start = self
            .disk_lbas
            .checked_sub(min_lbas)
            .ok_or(MbrError::NoSpace)?;
        let first_lba = latest_start - latest_start % align;
        if first_lba <= self.last_used_lba() {
            return Err(MbrError::NoSpace);
        }
        let last_lba = self.disk_lbas - 1;

        let slot = (0..PRIMARY_SLOTS)
            .find(|&i| self.record(i)[REC_TYPE] == EMPTY_TYPE)
            .ok_or(MbrError::NoFreeSlot)?;
        // read() refused a disk over 2^32 sectors, so both values fit in 32 bits.
        let start = u32::try_from(first_lba).map_err(|_| MbrError::DiskTooLarge)?;
        let size = u32::try_from(last_lba - first_lba + 1).map_err(|_| MbrError::DiskTooLarge)?;
        let record = self.record_mut(slot);
        record.fill(0);
        record[REC_CHS_FIRST..REC_CHS_FIRST + 3].copy_from_slice(&CHS_LBA_ONLY);
        record[REC_TYPE] = part.part_type;
        record[REC_CHS_LAST..REC_CHS_LAST + 3].copy_from_slice(&CHS_LBA_ONLY);
        record[REC_START_LBA..REC_START_LBA + 4].copy_from_slice(&start.to_le_bytes());
        record[REC_SIZE_LBAS..REC_SIZE_LBAS + 4].copy_from_slice(&size.to_le_bytes());
        Ok(Placed {
            number: slot as u32 + 1,
            first_lba,
            last_lba,
        })
    }

    /// Clear primary slot `number` (1-based). A number outside 1..=4 is a no-op.
    pub fn remove_partition(&mut self, number: u32) {
        let Some(slot) = (number as usize).checked_sub(1) else {
            return;
        };
        if slot < PRIMARY_SLOTS {
            self.record_mut(slot).fill(0);
        }
    }

    /// Write the MBR back to LBA 0 of `dev`.
    pub fn write<D: Write + Seek>(&self, dev: &mut D) -> Result<(), MbrError> {
        dev.seek(SeekFrom::Start(0))?;
        dev.write_all(&self.mbr)?;
        dev.flush()?;
        Ok(())
    }
}

/// Whether a partition record describes a partition: a type and a size.
fn is_used(record: &[u8]) -> bool {
    record[REC_TYPE] != EMPTY_TYPE && size_lbas(record) > 0
}

fn start_lba(record: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(
        record[REC_START_LBA..REC_START_LBA + 4]
            .try_into()
            .expect("4 bytes"),
    ))
}

fn size_lbas(record: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(
        record[REC_SIZE_LBAS..REC_SIZE_LBAS + 4]
            .try_into()
            .expect("4 bytes"),
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    const MIB: u64 = 1 << 20;
    /// The Linux partition type.
    const LINUX: u8 = 0x83;
    /// An extended partition (CHS) type.
    const EXTENDED: u8 = 0x05;
    /// FAT16 with LBA, the config drive's type.
    const FAT16_LBA: u8 = 0x0E;

    /// A `disk_bytes` disk whose MBR holds `parts` as `(type, first, last)` LBAs in slots 1, 2, ...
    pub(crate) fn disk_with_mbr(disk_bytes: u64, parts: &[(u8, u64, u64)]) -> Vec<u8> {
        let mut disk = vec![0u8; disk_bytes as usize];
        for (i, (kind, first, last)) in parts.iter().enumerate() {
            let at = FIRST_RECORD + i * RECORD_LEN;
            let r = &mut disk[at..at + RECORD_LEN];
            r[REC_TYPE] = *kind;
            r[REC_START_LBA..REC_START_LBA + 4].copy_from_slice(&(*first as u32).to_le_bytes());
            r[REC_SIZE_LBAS..REC_SIZE_LBAS + 4]
                .copy_from_slice(&((last - first + 1) as u32).to_le_bytes());
        }
        disk[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 2].copy_from_slice(&SIGNATURE);
        disk
    }

    fn cidata() -> NewPrimary {
        NewPrimary {
            part_type: FAT16_LBA,
            min_bytes: 8 * MIB,
            align_bytes: MIB,
        }
    }

    #[test]
    fn adds_the_partition_at_the_end_in_the_first_free_slot() {
        for bs in [512u64, 4096] {
            let size = 64 * MIB;
            let mut disk = disk_with_mbr(size, &[(LINUX, MIB / bs, (32 * MIB) / bs - 1)]);
            let mut dev = Cursor::new(&mut disk);

            let mut table = MbrTable::read(&mut dev, bs, size).unwrap();
            let placed = table.add_partition(&cidata()).unwrap();
            table.write(&mut dev).unwrap();

            let disk_lbas = size / bs;
            assert_eq!(placed.number, 2);
            assert_eq!(placed.last_lba, disk_lbas - 1, "ends at the last sector");
            assert_eq!(placed.first_lba % (MIB / bs), 0, "aligned start");
            assert_eq!((placed.last_lba - placed.first_lba + 1) * bs, 8 * MIB);

            let reread = MbrTable::read(&mut dev, bs, size).unwrap();
            let r = reread.record(1);
            assert_eq!(r[REC_TYPE], FAT16_LBA);
            assert_eq!(start_lba(r), placed.first_lba);
            assert_eq!(start_lba(r) + size_lbas(r) - 1, disk_lbas - 1);
            assert_eq!(
                reread.record(0)[REC_TYPE],
                LINUX,
                "the image's slot is untouched"
            );
        }
    }

    #[test]
    fn a_signature_without_a_used_slot_is_no_mbr() {
        let mut superfloppy = disk_with_mbr(4 * MIB, &[]);
        assert!(matches!(
            MbrTable::read(&mut Cursor::new(&mut superfloppy), 512, 4 * MIB),
            Err(MbrError::NoMbr)
        ));
        let mut typed_but_empty = disk_with_mbr(4 * MIB, &[]);
        typed_but_empty[FIRST_RECORD + REC_TYPE] = LINUX;
        assert!(matches!(
            MbrTable::read(&mut Cursor::new(&mut typed_but_empty), 512, 4 * MIB),
            Err(MbrError::NoMbr)
        ));
    }

    #[test]
    fn an_extended_partition_counts_as_used_space() {
        let size = 64 * MIB;
        let mut disk = disk_with_mbr(
            size,
            &[(LINUX, 2048, 4095), (EXTENDED, 4096, (size / 512) - 1)],
        );
        let mut table = MbrTable::read(&mut Cursor::new(&mut disk), 512, size).unwrap();
        assert!(matches!(
            table.add_partition(&cidata()),
            Err(MbrError::NoSpace)
        ));
    }

    #[test]
    fn refuses_when_the_image_fills_the_disk() {
        let size = 64 * MIB;
        let mut disk = disk_with_mbr(size, &[(LINUX, 2048, (size / 512) - 2048)]);
        let mut table = MbrTable::read(&mut Cursor::new(&mut disk), 512, size).unwrap();
        assert!(matches!(
            table.add_partition(&cidata()),
            Err(MbrError::NoSpace)
        ));
    }

    #[test]
    fn refuses_when_every_primary_slot_is_used() {
        let size = 64 * MIB;
        let mut disk = disk_with_mbr(
            size,
            &[
                (LINUX, 2048, 4095),
                (LINUX, 4096, 6143),
                (LINUX, 6144, 8191),
                (LINUX, 8192, 10239),
            ],
        );
        let mut table = MbrTable::read(&mut Cursor::new(&mut disk), 512, size).unwrap();
        assert!(matches!(
            table.add_partition(&cidata()),
            Err(MbrError::NoFreeSlot)
        ));
    }

    #[test]
    fn refuses_a_disk_larger_than_mbr_can_address() {
        // Only LBA 0 is read, so a small buffer stands in for the large disk.
        let mut disk = disk_with_mbr(MIB, &[(LINUX, 2048, 4095)]);
        let too_large = (MAX_ADDRESSABLE_LBAS + 1) * 512;
        assert!(matches!(
            MbrTable::read(&mut Cursor::new(&mut disk), 512, too_large),
            Err(MbrError::DiskTooLarge)
        ));
    }

    #[test]
    fn places_the_partition_on_the_largest_addressable_disk() {
        let mut disk = disk_with_mbr(MIB, &[(LINUX, 2048, 4095)]);
        let largest = MAX_ADDRESSABLE_LBAS * 512;
        let mut table = MbrTable::read(&mut Cursor::new(&mut disk), 512, largest).unwrap();
        let placed = table.add_partition(&cidata()).unwrap();
        assert_eq!(placed.last_lba, MAX_ADDRESSABLE_LBAS - 1);
        let r = table.record(1);
        assert_eq!(start_lba(r) + size_lbas(r), MAX_ADDRESSABLE_LBAS);
    }

    #[test]
    fn defers_a_protective_mbr_and_refuses_a_missing_one() {
        let mut gpt = disk_with_mbr(MIB, &[(PROTECTIVE_TYPE, 1, 2047)]);
        assert!(matches!(
            MbrTable::read(&mut Cursor::new(&mut gpt), 512, MIB),
            Err(MbrError::Protective)
        ));
        let mut blank = vec![0u8; MIB as usize];
        assert!(matches!(
            MbrTable::read(&mut Cursor::new(&mut blank), 512, MIB),
            Err(MbrError::NoMbr)
        ));
    }

    #[test]
    fn remove_restores_the_record() {
        let size = 64 * MIB;
        let mut disk = disk_with_mbr(size, &[(LINUX, 2048, 4095)]);
        let before = disk[..MBR_LEN].to_vec();
        let mut dev = Cursor::new(&mut disk);
        let mut table = MbrTable::read(&mut dev, 512, size).unwrap();
        let placed = table.add_partition(&cidata()).unwrap();
        table.write(&mut dev).unwrap();

        let mut table = MbrTable::read(&mut dev, 512, size).unwrap();
        table.remove_partition(placed.number);
        table.remove_partition(0);
        table.remove_partition(5);
        table.write(&mut dev).unwrap();
        assert_eq!(&dev.get_ref()[..MBR_LEN], &before[..]);
    }
}
