//! The partition table of a freshly-written `Generic` image: a GPT ([`crate::gpt`])
//! or an MBR ([`crate::mbr`]), anything else refused (contract v5 §9.5 step 1).
//!
//! LBA 0 decides: an MBR without a protective record is an MBR disk; a
//! protective MBR, or none at all, leaves the disk to the GPT reader.
//!
//! ## Secret hygiene (§9)
//! Partition tables are not secret. [`TableError`] carries no device contents.

use std::io::{Read, Seek, Write};

use crate::gpt::{GptError, GptTable};
use crate::mbr::{MbrError, MbrTable};

/// Why the partition table could not be read or changed. Carries no device contents.
#[derive(Debug, thiserror::Error)]
pub enum TableError {
    /// The image has neither a GPT nor an MBR.
    #[error("the image has neither a GPT nor an MBR partition table")]
    NoTable,
    /// Reading or changing the GPT failed.
    #[error(transparent)]
    Gpt(#[from] GptError),
    /// Reading or changing the MBR failed.
    #[error(transparent)]
    Mbr(#[from] MbrError),
}

/// A disk's partition table.
#[derive(Clone, Debug)]
pub enum PartitionTable {
    /// A GUID partition table.
    Gpt(GptTable),
    /// A DOS (MBR) partition table, primary slots only.
    Mbr(MbrTable),
}

impl PartitionTable {
    /// Read the partition table of `dev`, a disk of `disk_bytes` with
    /// `block_size`-byte logical blocks.
    pub fn read<D: Read + Seek>(
        dev: &mut D,
        block_size: u64,
        disk_bytes: u64,
    ) -> Result<Self, TableError> {
        match MbrTable::read(dev, block_size, disk_bytes) {
            Ok(mbr) => return Ok(PartitionTable::Mbr(mbr)),
            Err(MbrError::Protective | MbrError::NoMbr) => {}
            Err(e) => return Err(e.into()),
        }
        match GptTable::read(dev, block_size, disk_bytes) {
            Ok(gpt) => Ok(PartitionTable::Gpt(gpt)),
            Err(GptError::NoGpt) => Err(TableError::NoTable),
            Err(e) => Err(e.into()),
        }
    }

    /// Clear entry `number` (1-based). A number outside the table is a no-op.
    pub fn remove_partition(&mut self, number: u32) {
        match self {
            PartitionTable::Gpt(gpt) => gpt.remove_partition(number),
            PartitionTable::Mbr(mbr) => mbr.remove_partition(number),
        }
    }

    /// Write the table back to `dev`.
    pub fn write<D: Write + Seek>(&self, dev: &mut D) -> Result<(), TableError> {
        match self {
            PartitionTable::Gpt(gpt) => gpt.write(dev)?,
            PartitionTable::Mbr(mbr) => mbr.write(dev)?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpt::tests::disk_with_image;
    use crate::mbr::tests::disk_with_mbr;
    use std::io::Cursor;

    const MIB: u64 = 1 << 20;

    #[test]
    fn a_protective_mbr_goes_the_gpt_way() {
        let mut disk = disk_with_image(512, 32 * MIB, 64 * MIB, &[(2048, 4096)]);
        let table = PartitionTable::read(&mut Cursor::new(&mut disk), 512, 64 * MIB).unwrap();
        assert!(matches!(table, PartitionTable::Gpt(_)));
    }

    #[test]
    fn a_plain_mbr_goes_the_mbr_way() {
        let mut disk = disk_with_mbr(4 * MIB, &[(0x83, 2048, 4095)]);
        let table = PartitionTable::read(&mut Cursor::new(&mut disk), 512, 4 * MIB).unwrap();
        assert!(matches!(table, PartitionTable::Mbr(_)));
    }

    #[test]
    fn neither_table_is_refused() {
        let mut blank = vec![0u8; 4 * MIB as usize];
        assert!(matches!(
            PartitionTable::read(&mut Cursor::new(&mut blank), 512, 4 * MIB),
            Err(TableError::NoTable)
        ));
    }

    #[test]
    fn a_superfloppy_has_no_table() {
        let mut disk = crate::mbr::tests::disk_with_mbr(4 * MIB, &[]);
        assert!(matches!(
            PartitionTable::read(&mut Cursor::new(&mut disk), 512, 4 * MIB),
            Err(TableError::NoTable)
        ));
    }

    #[test]
    fn a_protective_mbr_without_a_gpt_is_refused() {
        let mut disk = disk_with_mbr(4 * MIB, &[(0xEE, 1, 8191)]);
        assert!(matches!(
            PartitionTable::read(&mut Cursor::new(&mut disk), 512, 4 * MIB),
            Err(TableError::NoTable)
        ));
    }
}
